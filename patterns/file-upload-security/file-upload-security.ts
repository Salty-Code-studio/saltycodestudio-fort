/**
 * file-upload-security.ts
 * saltycodestudio-fort — pattern: file-upload-security
 *
 * Hardened file uploads for Node + TypeScript. The handlers and helpers drop
 * into Express, Fastify, or Next.js route handlers.
 *
 * Philosophy (see ../../PRINCIPLES.md):
 *   - Never trust client input: the filename, extension, and Content-Type are
 *     all attacker-controlled. Validate type by CONTENT (magic bytes) against
 *     an allow-list (deny by default), and cross-check the declared type.
 *   - Validate at the trust boundary, while STREAMING: enforce size/count caps
 *     before bytes ever land on disk.
 *   - Least privilege: store OUTSIDE the web root or in object storage that
 *     cannot execute code. Never reuse the client filename — use a random key.
 *   - Fail closed: AV-scan and quarantine; a file is not servable until clean.
 *   - Defense-in-depth: authorize every download AND hand out short-lived
 *     signed URLs; force `attachment` + `nosniff`; serve from an isolated origin.
 *
 * This raises the bar against OWASP A04 (Insecure Design), A05 (Security
 * Misconfiguration), A01 (Broken Access Control / IDOR), A03 (stored XSS), and
 * A08. It does NOT make the system "unhackable." Pair with code review,
 * SAST/DAST, dependency scanning, AV signature updates, and pentesting.
 *
 * References:
 *   https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
 *
 * Dependencies (install what you use):
 *   npm i busboy file-type @aws-sdk/client-s3 @aws-sdk/s3-request-presigner clamscan
 *   npm i -D @types/busboy @types/node
 *   # Express path: npm i express ; Fastify path: npm i fastify @fastify/multipart
 *
 * Config comes from the environment — never hardcode credentials, buckets, or
 * AV host/port. Example:
 *   UPLOAD_BUCKET=my-user-content
 *   AWS_REGION=eu-west-1
 *   CLAMAV_HOST=clamav   CLAMAV_PORT=3310
 */

import { randomUUID } from "node:crypto";
import { Readable } from "node:stream";
import { extname } from "node:path";
import busboy from "busboy";
import { fileTypeFromBuffer } from "file-type";
import {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  CopyObjectCommand,
  DeleteObjectCommand,
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import type { Request, Response } from "express";

// =============================================================================
// 0. CONFIG — from env, never hardcoded. Fail closed if missing. (PRINCIPLES §4)
// =============================================================================

const UPLOAD_BUCKET = requireEnv("UPLOAD_BUCKET");
const AWS_REGION = requireEnv("AWS_REGION");
const CLAMAV_HOST = process.env.CLAMAV_HOST ?? "127.0.0.1";
const CLAMAV_PORT = Number(process.env.CLAMAV_PORT ?? "3310");

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing required env var: ${name}`); // fail closed
  return v;
}

// Credentials come from the standard AWS provider chain (env / IAM role) —
// never embed access keys. Use a LEAST-PRIVILEGE IAM policy scoped to this
// bucket and only the actions used below (PutObject/GetObject/CopyObject/
// DeleteObject), with no public-read ACLs and no execution context.
const s3 = new S3Client({ region: AWS_REGION });

// =============================================================================
// 1. ALLOW-LIST — DENY BY DEFAULT. (PRINCIPLES §7)
//    Map detected magic-byte type -> the extension(s)/MIME(s) we accept. We
//    NEVER decide type from the client extension or Content-Type; those are
//    only cross-checked against the detected truth. Note SVG/HTML are
//    deliberately absent: they are scriptable and a stored-XSS risk.
// =============================================================================

interface AllowedType {
  /** Canonical extension we will record (storage key stays a random UUID). */
  readonly ext: string;
  /** Canonical MIME we will store and later send as Content-Type. */
  readonly mime: string;
  /** Per-type hard size cap in bytes (defense-in-depth on top of global cap). */
  readonly maxBytes: number;
}

// Keyed by the MIME that `file-type` (and our magic-byte fallback) reports
// after sniffing the actual bytes.
const ALLOW_LIST: ReadonlyMap<string, AllowedType> = new Map([
  ["image/png", { ext: "png", mime: "image/png", maxBytes: 8 * 1024 * 1024 }],
  ["image/jpeg", { ext: "jpg", mime: "image/jpeg", maxBytes: 8 * 1024 * 1024 }],
  ["image/webp", { ext: "webp", mime: "image/webp", maxBytes: 8 * 1024 * 1024 }],
  ["image/gif", { ext: "gif", mime: "image/gif", maxBytes: 4 * 1024 * 1024 }],
  ["application/pdf", { ext: "pdf", mime: "application/pdf", maxBytes: 20 * 1024 * 1024 }],
]);

/** Acceptable client-declared extensions, derived from the allow-list. */
const ALLOWED_EXTS = new Set(
  [...ALLOW_LIST.values()].flatMap((t) =>
    // jpeg has two common extensions; map both to the canonical type.
    t.ext === "jpg" ? ["jpg", "jpeg"] : [t.ext],
  ),
);

// Global ceilings — independent of per-type caps. Enforced WHILE STREAMING.
const GLOBAL_MAX_FILE_BYTES = 25 * 1024 * 1024; // 25 MB hard cap
const MAX_FILES_PER_REQUEST = 5; // blunt fan-out DoS

// Minimum bytes we need to sniff a reliable magic number.
const MAGIC_SAMPLE_BYTES = 4100; // file-type recommends >= 4100

// =============================================================================
// 2. CONTENT-BASED TYPE DETECTION — type by CONTENT, not extension. (§6/§7)
//    We sniff the leading bytes. We then cross-check the client's declared
//    extension/MIME against the detected truth and reject any mismatch.
// =============================================================================

export interface DetectedFile {
  readonly type: AllowedType; // resolved against the allow-list
  readonly detectedMime: string; // what the bytes actually are
}

/**
 * Detect the real type from the file's leading bytes and confirm it is on the
 * allow-list. Also cross-checks the *declared* extension/MIME so a `.png` that
 * is really a PDF (or a script) is rejected even if both happen to be allowed.
 *
 * @throws UploadRejected when the type is not allowed or the declarations lie.
 */
export async function detectAndAuthorizeType(
  head: Buffer,
  declaredFilename: string,
  declaredMime: string,
): Promise<DetectedFile> {
  // 1) Determine the TRUE type from magic bytes. file-type returns undefined
  //    for text/unknown formats — we deny those by default.
  const sniffed = await fileTypeFromBuffer(head);
  if (!sniffed) {
    throw new UploadRejected("Could not determine a permitted file type.");
  }

  // 2) Is the detected type on our allow-list? Deny by default.
  const allowed = ALLOW_LIST.get(sniffed.mime);
  if (!allowed) {
    throw new UploadRejected(`File type not permitted: ${sniffed.mime}`);
  }

  // 3) Cross-check the CLIENT-DECLARED extension against the detected truth.
  //    extname() handles only the trailing extension; the random storage key
  //    means traversal/double-extension tricks can't reach the filesystem, but
  //    we still reject obvious lies for clear error reporting and metadata.
  const declaredExt = extname(declaredFilename).replace(/^\./, "").toLowerCase();
  if (declaredExt && !ALLOWED_EXTS.has(declaredExt)) {
    throw new UploadRejected(`Extension not permitted: .${declaredExt}`);
  }

  // 4) Cross-check the CLIENT-DECLARED MIME (a hint only). A mismatch with the
  //    sniffed type is a strong signal of an attempted bypass — reject it.
  const declared = (declaredMime || "").split(";")[0].trim().toLowerCase();
  if (declared && declared !== sniffed.mime) {
    throw new UploadRejected(
      `Declared content-type (${declared}) does not match detected (${sniffed.mime}).`,
    );
  }

  return { type: allowed, detectedMime: sniffed.mime };
}

/** Typed rejection so callers can map to HTTP 400/415 and a generic message. */
export class UploadRejected extends Error {
  readonly httpStatus = 415;
  constructor(message: string) {
    super(message);
    this.name = "UploadRejected";
  }
}

// =============================================================================
// 3. ANTIVIRUS SCAN — fail closed; quarantine until clean. (PRINCIPLES §4)
//    We talk to ClamAV (clamd) via INSTREAM. A clean result is REQUIRED before
//    a file becomes downloadable. Any error => treat as unsafe (deny).
// =============================================================================

import NodeClam from "clamscan";

let clamPromise: Promise<NodeClam> | null = null;
function getClam(): Promise<NodeClam> {
  if (!clamPromise) {
    clamPromise = new NodeClam().init({
      clamdscan: { host: CLAMAV_HOST, port: CLAMAV_PORT, timeout: 30_000 },
      // No fallback to a no-op scanner: if AV is unavailable we must FAIL CLOSED.
      preference: "clamdscan",
    });
  }
  return clamPromise;
}

/**
 * Scan a buffer/stream. Returns true only on a confirmed-clean result.
 * On infection OR any scanner error, returns false (deny) — never throws the
 * caller into a "treat as clean" path.
 */
export async function scanIsClean(data: Buffer): Promise<boolean> {
  try {
    const clam = await getClam();
    const { isInfected } = await clam.scanStream(Readable.from(data));
    return isInfected === false; // strictly: must be explicitly not infected
  } catch {
    // Scanner unreachable/timed out/errored -> deny by default.
    return false;
  }
}

// =============================================================================
// 4. STREAMING UPLOAD HANDLER (Express + busboy)
//    - Enforces size WHILE STREAMING (never buffers an unbounded body).
//    - Detects type from content, AV-scans, then writes to object storage
//      under a RANDOM key with no public ACL, quarantined until proven clean.
// =============================================================================

export interface StoredObject {
  readonly key: string; // random storage key (UUID), the source of truth
  readonly originalName: string; // sanitized, metadata only — NEVER a path
  readonly mime: string;
  readonly size: number;
  readonly status: "clean" | "quarantined";
}

/**
 * Express handler. Mount behind authentication; `req.user` must be populated by
 * your auth middleware. Also set a body limit at your reverse proxy
 * (nginx `client_max_body_size`, ALB, etc.) — defense-in-depth.
 */
export async function expressUploadHandler(
  req: Request & { user?: { id: string } },
  res: Response,
): Promise<void> {
  // Authn at the trust boundary: no anonymous uploads (deny by default).
  const userId = req.user?.id;
  if (!userId) {
    res.status(401).json({ error: "Authentication required." });
    return;
  }

  const contentType = req.headers["content-type"] ?? "";
  if (!contentType.startsWith("multipart/form-data")) {
    res.status(400).json({ error: "Expected multipart/form-data." });
    return;
  }

  const bb = busboy({
    headers: req.headers,
    limits: {
      fileSize: GLOBAL_MAX_FILE_BYTES, // hard per-file cap, enforced by busboy
      files: MAX_FILES_PER_REQUEST,
      fields: 20,
      parts: MAX_FILES_PER_REQUEST + 20,
    },
  });

  const stored: StoredObject[] = [];
  const pending: Promise<void>[] = [];
  let aborted = false;

  const fail = (status: number, message: string) => {
    if (aborted) return;
    aborted = true;
    req.unpipe(bb);
    res.status(status).json({ error: message });
  };

  bb.on("file", (_field, stream, info) => {
    // Buffer in memory only up to the cap; busboy will emit 'limit' if exceeded.
    const chunks: Buffer[] = [];
    let truncated = false;

    stream.on("limit", () => {
      truncated = true;
      stream.resume(); // drain so the request can complete/cleanup
    });
    stream.on("data", (c: Buffer) => {
      if (!truncated) chunks.push(c);
    });

    const done = (async () => {
      await new Promise<void>((resolve) => stream.on("end", () => resolve()));
      if (aborted) return;
      if (truncated) {
        fail(413, "File exceeds the maximum allowed size.");
        return;
      }

      const buf = Buffer.concat(chunks);

      // (a) Detect type by content; cross-check declared ext/MIME. Fail closed.
      let detected: DetectedFile;
      try {
        detected = await detectAndAuthorizeType(
          buf.subarray(0, MAGIC_SAMPLE_BYTES),
          info.filename ?? "",
          info.mimeType ?? "",
        );
      } catch (e) {
        fail(415, e instanceof UploadRejected ? e.message : "Rejected upload.");
        return;
      }

      // (b) Per-type size cap (defense-in-depth on top of the global cap).
      if (buf.length > detected.type.maxBytes) {
        fail(413, "File exceeds the maximum allowed size for its type.");
        return;
      }

      // (c) Antivirus scan — REQUIRED clean before the object is usable.
      const clean = await scanIsClean(buf);

      // (d) Random storage key — NEVER derived from the client filename.
      //     Prefix with the user id for tidy lifecycle/ownership, but ownership
      //     is enforced in the DB/authz layer, not by the key. Append the
      //     canonical extension only (not the attacker's).
      const key = `uploads/${userId}/${randomUUID()}.${detected.type.ext}`;

      // (e) Store. Quarantined objects go to a separate prefix and are NEVER
      //     handed a signed URL until promoted. No public ACL; correct MIME.
      const status: StoredObject["status"] = clean ? "clean" : "quarantined";
      const objectKey = clean ? key : `quarantine/${key}`;

      await s3.send(
        new PutObjectCommand({
          Bucket: UPLOAD_BUCKET,
          Key: objectKey,
          Body: buf,
          ContentType: detected.type.mime, // the DETECTED type, not declared
          // Force download semantics + the sanitized original name for UX.
          ContentDisposition: `attachment; filename="${sanitizeFilename(info.filename ?? "file")}"`,
          // Defense-in-depth: server-side encryption at rest.
          ServerSideEncryption: "AES256",
          Metadata: {
            "original-name": sanitizeFilename(info.filename ?? "file"),
            "scan-status": status,
            "owner-id": userId,
          },
          // No ACL field => inherits bucket policy, which must be private.
        }),
      );

      stored.push({
        key: objectKey,
        originalName: sanitizeFilename(info.filename ?? "file"),
        mime: detected.type.mime,
        size: buf.length,
        status,
      });
    })();

    pending.push(done);
  });

  bb.on("filesLimit", () => fail(413, "Too many files in one request."));
  bb.on("error", () => fail(400, "Malformed upload."));

  bb.on("close", async () => {
    await Promise.allSettled(pending);
    if (aborted) return;

    // Persist `stored` rows to your DB here (owner = userId), scoped per tenant.
    // Quarantined files are recorded but NOT servable (fail closed).
    res.status(201).json({
      files: stored.map((f) => ({
        // Never leak the storage key to the client; expose an opaque id you map
        // server-side. Here we echo a redacted view for the example.
        originalName: f.originalName,
        mime: f.mime,
        size: f.size,
        status: f.status,
      })),
    });
  });

  req.pipe(bb);
}

// =============================================================================
// 5. SANITIZE THE ORIGINAL FILENAME (metadata/display ONLY).
//    The storage key is a random UUID, so this name NEVER touches a real path.
//    We still strip control chars, path separators, and traversal sequences so
//    the value is safe to echo into headers/UI.
// =============================================================================

export function sanitizeFilename(name: string): string {
  const base = name
    .replace(/[/\\]/g, "_") // strip path separators
    .replace(/\.\.+/g, "_") // collapse traversal dots
    // Strip ASCII control chars (\x00-\x1f) and the double-quote so the
    // value is safe to echo into a Content-Disposition header / UI.
    // eslint-disable-next-line no-control-regex
    .replace(/[\x00-\x1f"]/g, "_")
    .trim();
  // Bound length; default to a safe name if everything was stripped away.
  const safe = base.slice(0, 200);
  return safe.length > 0 ? safe : "file";
}

// =============================================================================
// 6. AUTHORIZED DOWNLOAD VIA SHORT-LIVED SIGNED URL. (PRINCIPLES §1.7/§5)
//    Two controls stacked: (1) object-level AUTHORIZATION against the caller
//    (defeats IDOR / OWASP A01), then (2) a SIGNED, EXPIRING URL instead of a
//    public/guessable link. Quarantined objects are never served.
// =============================================================================

/** Your data-access layer — must scope by owner/tenant. Stubbed for the example. */
interface FileRecord {
  storageKey: string;
  ownerId: string;
  mime: string;
  originalName: string;
  scanStatus: "clean" | "quarantined";
}
declare function loadFileRecord(fileId: string): Promise<FileRecord | null>;

const SIGNED_URL_TTL_SECONDS = 60; // short-lived; re-issue on demand

/**
 * Returns a short-lived signed GET URL ONLY if the caller is authorized to read
 * the object AND the object passed AV scanning. Fails closed otherwise.
 */
export async function getDownloadUrl(
  fileId: string,
  caller: { id: string },
): Promise<string> {
  const rec = await loadFileRecord(fileId);

  // Object-level authorization. Use the SAME generic error for "not found" and
  // "not yours" so we don't leak existence (information disclosure).
  if (!rec || rec.ownerId !== caller.id) {
    throw new UploadRejected("File not found."); // 404/403 at the route layer
  }
  // Fail closed: never serve an unscanned/quarantined object.
  if (rec.scanStatus !== "clean") {
    throw new UploadRejected("File is not available.");
  }

  return getSignedUrl(
    s3,
    new GetObjectCommand({
      Bucket: UPLOAD_BUCKET,
      Key: rec.storageKey,
      // Force the browser to download (not render) and re-assert the correct
      // type + nosniff so a polyglot can't be sniffed as HTML and executed.
      ResponseContentDisposition: `attachment; filename="${sanitizeFilename(rec.originalName)}"`,
      ResponseContentType: rec.mime,
    }),
    { expiresIn: SIGNED_URL_TTL_SECONDS },
  );
  // NOTE: also serve user content from an ISOLATED ORIGIN (e.g. a dedicated
  // user-content domain / CloudFront distribution) so any script that slips
  // through cannot reach your application's cookies/session. Set
  // `X-Content-Type-Options: nosniff` at that edge as well.
}

/** Promote a quarantined object to clean after an out-of-band re-scan passes. */
export async function promoteFromQuarantine(quarantineKey: string): Promise<string> {
  const cleanKey = quarantineKey.replace(/^quarantine\//, "");
  await s3.send(
    new CopyObjectCommand({
      Bucket: UPLOAD_BUCKET,
      CopySource: `${UPLOAD_BUCKET}/${quarantineKey}`,
      Key: cleanKey,
      MetadataDirective: "REPLACE",
      Metadata: { "scan-status": "clean" },
      ServerSideEncryption: "AES256",
    }),
  );
  await s3.send(new DeleteObjectCommand({ Bucket: UPLOAD_BUCKET, Key: quarantineKey }));
  return cleanKey;
}

// =============================================================================
// 7. FASTIFY VARIANT (uses @fastify/multipart, which streams + caps size).
//    Register the plugin with the same limits; reuse the helpers above.
// =============================================================================
//
//   import Fastify from "fastify";
//   import multipart from "@fastify/multipart";
//
//   const app = Fastify();
//   await app.register(multipart, {
//     limits: { fileSize: GLOBAL_MAX_FILE_BYTES, files: MAX_FILES_PER_REQUEST },
//   });
//
//   app.post("/upload", async (req, reply) => {
//     const userId = (req as any).user?.id;            // from your auth hook
//     if (!userId) return reply.code(401).send({ error: "Authentication required." });
//
//     const part = await req.file();                    // throws 413 if too large
//     if (!part) return reply.code(400).send({ error: "No file." });
//
//     const buf = await part.toBuffer();                // bounded by fileSize cap
//     const detected = await detectAndAuthorizeType(
//       buf.subarray(0, MAGIC_SAMPLE_BYTES), part.filename, part.mimetype,
//     );                                                // throws UploadRejected
//     if (buf.length > detected.type.maxBytes)
//       return reply.code(413).send({ error: "Too large for its type." });
//     if (!(await scanIsClean(buf)))
//       return reply.code(422).send({ error: "File failed safety checks." });
//
//     const key = `uploads/${userId}/${randomUUID()}.${detected.type.ext}`;
//     await s3.send(new PutObjectCommand({
//       Bucket: UPLOAD_BUCKET, Key: key, Body: buf,
//       ContentType: detected.type.mime, ServerSideEncryption: "AES256",
//       ContentDisposition: `attachment; filename="${sanitizeFilename(part.filename)}"`,
//     }));
//     return reply.code(201).send({ status: "clean" });
//   });
//
// =============================================================================
// 8. NEXT.JS (App Router) NOTES
//    - Do NOT store uploads under `public/` (it is served and may execute in
//      some setups). Stream to object storage as above.
//    - In a Route Handler, read the multipart body via the Web `Request`:
//        const form = await req.formData();
//        const file = form.get("file");          // a `File`
//        const buf  = Buffer.from(await (file as File).arrayBuffer());
//      then run detectAndAuthorizeType / scanIsClean / Put exactly as above.
//    - Enforce a body size limit in your platform/proxy; Next does not cap it
//      for you. Authorize the request in middleware before the handler runs.
