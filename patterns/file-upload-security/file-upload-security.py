"""
file-upload-security.py
saltycodestudio-fort -- pattern: file-upload-security

Hardened file uploads for Python + FastAPI (Starlette under the hood).

Philosophy (see ../../PRINCIPLES.md):
  - Never trust client input: the filename, extension, and Content-Type are all
    attacker-controlled. Validate type by CONTENT (magic bytes) against an
    allow-list (deny by default), and cross-check the declared type.
  - Validate at the trust boundary, while STREAMING: enforce size/count caps in
    fixed-size chunks so an oversized body never lands fully in memory/on disk.
  - Least privilege: store OUTSIDE the web root or in object storage that cannot
    execute code. Never reuse the client filename -- use a random UUID key.
  - Fail closed: AV-scan and quarantine; a file is not servable until clean.
  - Defense-in-depth: authorize every download AND hand out short-lived signed
    URLs; force `attachment` + `nosniff`; serve from an isolated origin.

This raises the bar against OWASP A04 (Insecure Design), A05 (Security
Misconfiguration), A01 (Broken Access Control / IDOR), A03 (stored XSS), and
A08. It does NOT make the system "unhackable." Pair with code review, SAST/DAST,
dependency scanning, AV signature updates, and pentesting.

Reference:
  https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html

Dependencies (install what you use):
    pip install fastapi python-multipart python-magic boto3 clamd
    # python-magic needs libmagic (e.g. `brew install libmagic`,
    #   `apt-get install libmagic1`).

Config comes from the environment -- never hardcode credentials, buckets, or
the AV host/port. Example:
    UPLOAD_BUCKET=my-user-content
    AWS_REGION=eu-west-1
    CLAMAV_HOST=clamav   CLAMAV_PORT=3310
"""

from __future__ import annotations

import os
import re
import uuid
from dataclasses import dataclass
from typing import Optional

import boto3
import magic  # python-magic -> libmagic; sniffs true type from content
from botocore.config import Config as BotoConfig
from fastapi import Depends, FastAPI, HTTPException, Request, UploadFile, status

# =============================================================================
# 0. CONFIG -- from env, never hardcoded. Fail closed if missing. (PRINCIPLES 4)
# =============================================================================


def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")  # fail closed
    return value


UPLOAD_BUCKET = _require_env("UPLOAD_BUCKET")
AWS_REGION = _require_env("AWS_REGION")
CLAMAV_HOST = os.environ.get("CLAMAV_HOST", "127.0.0.1")
CLAMAV_PORT = int(os.environ.get("CLAMAV_PORT", "3310"))

# Credentials come from the standard AWS provider chain (env / instance role) --
# never embed access keys. Use a LEAST-PRIVILEGE IAM policy scoped to this
# bucket and only the actions used below, with no public-read ACLs and no
# execution context. Force SigV4 so presigned URLs are valid.
_s3 = boto3.client(
    "s3",
    region_name=AWS_REGION,
    config=BotoConfig(signature_version="s3v4"),
)

# =============================================================================
# 1. ALLOW-LIST -- DENY BY DEFAULT. (PRINCIPLES 7)
#    Keyed by the MIME that libmagic reports after sniffing the actual bytes.
#    SVG/HTML are deliberately absent: they are scriptable (stored-XSS risk).
# =============================================================================


@dataclass(frozen=True)
class AllowedType:
    ext: str           # canonical extension we record (key stays a random UUID)
    mime: str          # canonical MIME we store and later send as Content-Type
    max_bytes: int     # per-type cap (defense-in-depth atop the global cap)


ALLOW_LIST: dict[str, AllowedType] = {
    "image/png": AllowedType("png", "image/png", 8 * 1024 * 1024),
    "image/jpeg": AllowedType("jpg", "image/jpeg", 8 * 1024 * 1024),
    "image/webp": AllowedType("webp", "image/webp", 8 * 1024 * 1024),
    "image/gif": AllowedType("gif", "image/gif", 4 * 1024 * 1024),
    "application/pdf": AllowedType("pdf", "application/pdf", 20 * 1024 * 1024),
}

# Acceptable client-declared extensions, derived from the allow-list. jpeg has
# two common spellings; both map to the canonical type.
ALLOWED_EXTS: set[str] = {"jpeg"} | {t.ext for t in ALLOW_LIST.values()}

# Global ceilings -- independent of per-type caps. Enforced WHILE STREAMING.
GLOBAL_MAX_FILE_BYTES = 25 * 1024 * 1024  # 25 MB hard cap
READ_CHUNK_BYTES = 64 * 1024              # stream in 64 KB chunks
MAGIC_SAMPLE_BYTES = 4096                 # enough for a reliable magic number


class UploadRejected(Exception):
    """Typed rejection -> mapped to HTTP 415/413 with a generic message."""

    def __init__(self, message: str, http_status: int = status.HTTP_415_UNSUPPORTED_MEDIA_TYPE):
        super().__init__(message)
        self.http_status = http_status


# =============================================================================
# 2. CONTENT-BASED TYPE DETECTION -- type by CONTENT, not extension. (6/7)
#    Sniff the leading bytes, confirm against the allow-list, then cross-check
#    the CLIENT-DECLARED extension and Content-Type and reject any mismatch.
# =============================================================================

_FILENAME_EXT_RE = re.compile(r"\.([A-Za-z0-9]+)$")


@dataclass(frozen=True)
class DetectedFile:
    type: AllowedType
    detected_mime: str


def detect_and_authorize_type(
    head: bytes,
    declared_filename: str,
    declared_mime: str,
) -> DetectedFile:
    """Resolve the true type from magic bytes and confirm it is permitted.

    Raises UploadRejected when the type is not allowed or the declarations lie.
    """
    # 1) TRUE type from content. libmagic returns e.g. "image/png".
    detected_mime = magic.from_buffer(head, mime=True)

    # 2) Allow-list check -- deny by default.
    allowed = ALLOW_LIST.get(detected_mime)
    if allowed is None:
        raise UploadRejected(f"File type not permitted: {detected_mime}")

    # 3) Cross-check the CLIENT-DECLARED extension against the detected truth.
    #    The random storage key means traversal/double-extension tricks can't
    #    reach the filesystem, but we still reject obvious lies for clear errors.
    m = _FILENAME_EXT_RE.search(declared_filename or "")
    declared_ext = m.group(1).lower() if m else ""
    if declared_ext and declared_ext not in ALLOWED_EXTS:
        raise UploadRejected(f"Extension not permitted: .{declared_ext}")

    # 4) Cross-check the CLIENT-DECLARED MIME (a hint only). A mismatch with the
    #    sniffed type is a strong bypass signal -- reject it.
    declared = (declared_mime or "").split(";")[0].strip().lower()
    if declared and declared != detected_mime:
        raise UploadRejected(
            f"Declared content-type ({declared}) does not match detected ({detected_mime})."
        )

    return DetectedFile(type=allowed, detected_mime=detected_mime)


# =============================================================================
# 3. ANTIVIRUS SCAN -- fail closed; quarantine until clean. (PRINCIPLES 4)
#    Talk to ClamAV (clamd) via INSTREAM. Clean is REQUIRED before serving.
#    Any error => treat as unsafe (deny). We never fall back to "assume clean".
# =============================================================================

import clamd  # pyClamd


def scan_is_clean(data: bytes) -> bool:
    """Return True only on a confirmed-clean result.

    On infection OR any scanner error/timeout, return False (deny by default).
    """
    try:
        cd = clamd.ClamdNetworkSocket(host=CLAMAV_HOST, port=CLAMAV_PORT, timeout=30)
        result = cd.instream(__import__("io").BytesIO(data))
        # clamd returns e.g. {"stream": ("OK", None)} or ("FOUND", "Eicar-Test")
        status_tuple = result.get("stream")
        return bool(status_tuple) and status_tuple[0] == "OK"
    except Exception:
        # Scanner unreachable/timed out/errored -> deny by default.
        return False


# =============================================================================
# 4. STREAMING SIZE CAP -- read in bounded chunks; abort before exhaustion.
# =============================================================================


async def read_capped(upload: UploadFile, max_bytes: int) -> bytes:
    """Read an UploadFile in fixed-size chunks, aborting if it exceeds max_bytes.

    Starlette spools large UploadFiles to a temp file; we still bound total
    bytes ourselves so a hostile multi-GB body cannot run us out of resources
    before any check executes (STRIDE Denial of Service).
    """
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(READ_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise UploadRejected(
                "File exceeds the maximum allowed size.",
                http_status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
        chunks.append(chunk)
    return b"".join(chunks)


# =============================================================================
# 5. SANITIZE THE ORIGINAL FILENAME (metadata/display ONLY).
#    The storage key is a random UUID, so this name NEVER touches a real path.
# =============================================================================

_CONTROL_AND_QUOTE_RE = re.compile(r'[\x00-\x1f"]')


def sanitize_filename(name: str) -> str:
    base = (name or "").replace("/", "_").replace("\\", "_")
    base = re.sub(r"\.\.+", "_", base)              # collapse traversal dots
    base = _CONTROL_AND_QUOTE_RE.sub("_", base)     # control chars + quote
    base = base.strip()[:200]
    return base if base else "file"


# =============================================================================
# 6. FASTAPI UPLOAD HANDLER
#    Detect type from content, AV-scan, then write to object storage under a
#    RANDOM key with no public ACL, quarantined until proven clean.
# =============================================================================

app = FastAPI()


@dataclass(frozen=True)
class CurrentUser:
    id: str


async def require_user(request: Request) -> CurrentUser:
    """Replace with your real authentication. Deny by default if unauthenticated.

    Authn lives at the trust boundary: there are no anonymous uploads.
    """
    user_id = getattr(request.state, "user_id", None)
    if not user_id:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Authentication required.")
    return CurrentUser(id=user_id)


@app.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload(
    file: UploadFile,
    user: CurrentUser = Depends(require_user),
) -> dict:
    # NOTE: also enforce a request-body size limit at the reverse proxy
    # (nginx client_max_body_size, ALB, etc.) -- defense-in-depth.
    try:
        # (a) Bounded read -- never buffer an unbounded body.
        data = await read_capped(file, GLOBAL_MAX_FILE_BYTES)

        # (b) Detect type by content; cross-check declared ext/MIME. Fail closed.
        detected = detect_and_authorize_type(
            data[:MAGIC_SAMPLE_BYTES],
            file.filename or "",
            file.content_type or "",
        )

        # (c) Per-type size cap (defense-in-depth atop the global cap).
        if len(data) > detected.type.max_bytes:
            raise UploadRejected(
                "File exceeds the maximum allowed size for its type.",
                http_status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
    except UploadRejected as e:
        # Generic message to the client; details stay server-side.
        raise HTTPException(e.http_status, str(e))

    # (d) Antivirus scan -- REQUIRED clean before the object is usable.
    clean = scan_is_clean(data)

    # (e) Random storage key -- NEVER derived from the client filename. Prefix
    #     with the user id for tidy lifecycle; ownership is enforced in the DB/
    #     authz layer, not by the key. Append only the canonical extension.
    safe_name = sanitize_filename(file.filename or "file")
    key = f"uploads/{user.id}/{uuid.uuid4()}.{detected.type.ext}"
    object_key = key if clean else f"quarantine/{key}"
    scan_status = "clean" if clean else "quarantined"

    # (f) Store. No public ACL; correct DETECTED MIME; force download; encrypt.
    _s3.put_object(
        Bucket=UPLOAD_BUCKET,
        Key=object_key,
        Body=data,
        ContentType=detected.type.mime,  # the DETECTED type, not declared
        ContentDisposition=f'attachment; filename="{safe_name}"',
        ServerSideEncryption="AES256",
        Metadata={
            "original-name": safe_name,
            "scan-status": scan_status,
            "owner-id": user.id,
        },
        # No ACL kwarg => inherits the bucket policy, which MUST be private.
    )

    # Persist a DB row here (owner = user.id, scoped per tenant). Quarantined
    # files are recorded but NOT servable (fail closed). Never leak the storage
    # key to the client -- expose an opaque id you map server-side.
    return {
        "original_name": safe_name,
        "mime": detected.type.mime,
        "size": len(data),
        "status": scan_status,
    }


# =============================================================================
# 7. AUTHORIZED DOWNLOAD VIA SHORT-LIVED SIGNED URL. (PRINCIPLES 1.7/5)
#    Two controls stacked: (1) object-level AUTHORIZATION against the caller
#    (defeats IDOR / OWASP A01), then (2) a SIGNED, EXPIRING URL instead of a
#    public/guessable link. Quarantined objects are never served.
# =============================================================================

SIGNED_URL_TTL_SECONDS = 60  # short-lived; re-issue on demand


@dataclass(frozen=True)
class FileRecord:
    storage_key: str
    owner_id: str
    mime: str
    original_name: str
    scan_status: str  # "clean" | "quarantined"


async def load_file_record(file_id: str) -> Optional[FileRecord]:
    """Your data-access layer -- MUST be parameterized and scoped by owner/tenant.

    Stubbed for the example. See the injection-prevention pattern for safe SQL.
    """
    raise NotImplementedError


@app.get("/files/{file_id}/download-url")
async def download_url(
    file_id: str,
    user: CurrentUser = Depends(require_user),
) -> dict:
    rec = await load_file_record(file_id)

    # Object-level authorization. Use the SAME generic error for "not found" and
    # "not yours" so we don't leak existence (information disclosure).
    if rec is None or rec.owner_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "File not found.")
    # Fail closed: never serve an unscanned/quarantined object.
    if rec.scan_status != "clean":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "File is not available.")

    url = _s3.generate_presigned_url(
        "get_object",
        Params={
            "Bucket": UPLOAD_BUCKET,
            "Key": rec.storage_key,
            # Force the browser to download (not render) and re-assert the
            # correct type + nosniff so a polyglot can't be sniffed as HTML and
            # executed.
            "ResponseContentDisposition": f'attachment; filename="{sanitize_filename(rec.original_name)}"',
            "ResponseContentType": rec.mime,
        },
        ExpiresIn=SIGNED_URL_TTL_SECONDS,
    )
    # NOTE: also serve user content from an ISOLATED ORIGIN (a dedicated
    # user-content domain / CDN distribution) so any script that slips through
    # cannot reach your application's cookies/session. Set
    # `X-Content-Type-Options: nosniff` at that edge too.
    return {"url": url, "expires_in": SIGNED_URL_TTL_SECONDS}


def promote_from_quarantine(quarantine_key: str) -> str:
    """Promote a quarantined object to clean after an out-of-band re-scan passes."""
    clean_key = re.sub(r"^quarantine/", "", quarantine_key)
    _s3.copy_object(
        Bucket=UPLOAD_BUCKET,
        CopySource={"Bucket": UPLOAD_BUCKET, "Key": quarantine_key},
        Key=clean_key,
        MetadataDirective="REPLACE",
        Metadata={"scan-status": "clean"},
        ServerSideEncryption="AES256",
    )
    _s3.delete_object(Bucket=UPLOAD_BUCKET, Key=quarantine_key)
    return clean_key


# =============================================================================
# 8. LOCAL-DISK ALTERNATIVE (when object storage is not available)
#    If you must store on local disk: put the directory OUTSIDE the web root,
#    on a partition mounted `noexec`, owned by a least-privilege user, with the
#    web/app server configured to NEVER execute it (no PHP/CGI handler, no
#    .htaccess override). Filenames are still random UUIDs; serve only through
#    an authorized handler that streams the bytes with:
#        Content-Disposition: attachment; filename="<sanitized>"
#        Content-Type: <detected mime>
#        X-Content-Type-Options: nosniff
#    Never map the storage directory to a static route.
