/**
 * ssrf-prevention.ts — Hardened, SSRF-resistant outbound HTTP fetch for Node.js.
 *
 * Part of saltycodestudio-fort. See README.md and ../../PRINCIPLES.md.
 *
 * Threat: Server-Side Request Forgery (OWASP A10:2021 / API7:2023, CWE-918).
 * When the server fetches a URL an attacker can influence, the attacker can
 * steer it at the cloud metadata service (169.254.169.254 -> IAM credential
 * theft), at loopback/private/link-local internal services, or at dangerous
 * schemes (file://, gopher://). This module fails closed and layers controls:
 *
 *   1. Parse + scheme allowlist (https by default), reject embedded creds/ports.
 *   2. Optional host allowlist (prefer this when the use case allows it).
 *   3. Resolve DNS ourselves and validate EVERY resolved IP against the full
 *      set of private/loopback/link-local/reserved ranges (IPv4 + IPv6,
 *      including IPv4-mapped IPv6 and 169.254.169.254 / fd00:ec2::254).
 *   4. PIN the validated IP for the actual TCP connection (defeats DNS
 *      rebinding TOCTOU) while still sending the original Host/SNI.
 *   5. Do NOT auto-follow redirects; follow manually with a hop cap and
 *      re-validate every hop.
 *   6. Tight timeouts + response-size cap; never reflect raw upstream output.
 *
 * Application checks are defense-in-depth. The primary control is at the
 * network layer: default-deny egress firewall + IMDSv2 with hop limit 1.
 *
 * Runtime: Node 18+ (uses the bundled `undici`). No third-party deps required.
 * Usable from Express, Fastify, and Next.js route handlers — see the bottom.
 */

import { Agent, type Dispatcher } from 'undici';
import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import { isIP } from 'node:net';

// ---------------------------------------------------------------------------
// Configuration (secure-by-default; tighten per deployment via env).
// ---------------------------------------------------------------------------

export interface GuardOptions {
  /** Allowed URL schemes. Default: https only. Add 'http:' only if you must. */
  allowedSchemes?: string[];
  /**
   * Optional exact-match host allowlist. When provided, ONLY these hostnames
   * may be fetched (deny by default). Strongly preferred when the use case
   * permits a fixed set of destinations.
   */
  allowedHosts?: string[];
  /** Allowed ports. Default: 443 (and 80 if http is allowed). */
  allowedPorts?: number[];
  /** Max redirects to follow manually (each re-validated). Default: 3. */
  maxRedirects?: number;
  /** Per-request timeout in ms (connect + headers). Default: 5000. */
  timeoutMs?: number;
  /** Max response body bytes to read. Default: 5 MiB. */
  maxResponseBytes?: number;
}

const DEFAULTS: Required<Omit<GuardOptions, 'allowedHosts'>> = {
  allowedSchemes: ['https:'],
  allowedPorts: [443],
  maxRedirects: 3,
  timeoutMs: 5000,
  maxResponseBytes: 5 * 1024 * 1024,
};

/** Thrown when a URL is blocked. Message is safe to log, NOT to echo raw to clients. */
export class SsrfBlockedError extends Error {
  constructor(
    message: string,
    public readonly reason: string,
  ) {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

// ---------------------------------------------------------------------------
// Layer 3 — IP classification. Deny by default: anything not provably a
// normal, public, global-unicast address is rejected.
// ---------------------------------------------------------------------------

/** Parse an IPv4 dotted-quad into a 32-bit unsigned integer, or null. */
function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    // Reject non-decimal / leading-zero / out-of-range octets explicitly so we
    // do not accept alternate encodings (octal "0177", etc.) as "valid".
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = value * 256 + n;
  }
  return value >>> 0;
}

function inRange4(ip: number, cidrBase: string, prefix: number): boolean {
  const base = ipv4ToInt(cidrBase)!;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ip & mask) === (base & mask);
}

/**
 * Returns true if the IPv4 address is unsafe to connect to from a user-driven
 * fetch. Sourced from the IANA IPv4 Special-Purpose Address Registry.
 */
function isUnsafeIPv4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  if (n === null) return true; // unparseable -> fail closed
  const blocked: Array<[string, number]> = [
    ['0.0.0.0', 8], // "this host"
    ['10.0.0.0', 8], // private
    ['100.64.0.0', 10], // carrier-grade NAT
    ['127.0.0.0', 8], // loopback
    ['169.254.0.0', 16], // link-local — INCLUDES 169.254.169.254 (cloud IMDS)
    ['172.16.0.0', 12], // private
    ['192.0.0.0', 24], // IETF protocol assignments
    ['192.0.2.0', 24], // TEST-NET-1 (documentation)
    ['192.88.99.0', 24], // 6to4 relay anycast (deprecated)
    ['192.168.0.0', 16], // private
    ['198.18.0.0', 15], // benchmarking
    ['198.51.100.0', 24], // TEST-NET-2
    ['203.0.113.0', 24], // TEST-NET-3
    ['224.0.0.0', 4], // multicast
    ['240.0.0.0', 4], // reserved (includes 255.255.255.255 broadcast)
  ];
  return blocked.some(([base, prefix]) => inRange4(n, base, prefix));
}

/**
 * Returns true if the IPv6 address is unsafe. Normalizes IPv4-mapped/compatible
 * forms back to IPv4 and re-checks, so ::ffff:169.254.169.254 cannot slip
 * through. Conservatively allows only global unicast (2000::/3) that is not in
 * a reserved sub-range.
 */
function isUnsafeIPv6(ip: string): boolean {
  const lower = ip.toLowerCase();

  // Unwrap IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible / NAT64 forms.
  const mapped = lower.match(/(?:::ffff:|::ffff:0:|64:ff9b::)((?:\d{1,3}\.){3}\d{1,3})$/);
  if (mapped) return isUnsafeIPv4(mapped[1]);
  // Also handle ::ffff:hhhh:hhhh (hex) by expanding the low 32 bits.
  const hexMapped = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMapped) {
    const hi = parseInt(hexMapped[1], 16);
    const lo = parseInt(hexMapped[2], 16);
    const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    return isUnsafeIPv4(v4);
  }

  if (lower === '::' || lower === '::1') return true; // unspecified / loopback
  if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb'))
    return true; // fe80::/10 link-local (includes IPv6 IMDS neighbours)
  if (/^f[cd]/.test(lower)) return true; // fc00::/7 unique-local (incl. fd00:ec2::254)
  if (/^ff/.test(lower)) return true; // ff00::/8 multicast
  if (lower.startsWith('2001:db8')) return true; // documentation
  if (lower.startsWith('2001:0:') || lower.startsWith('2001:')) {
    // 2001::/23 IETF protocol block (Teredo 2001:0::/32, etc.) — be strict.
    if (lower.startsWith('2001:0:') || lower.startsWith('2001:db8')) return true;
  }

  // Only addresses in the global unicast block 2000::/3 are considered safe.
  const first = parseInt(lower.split(':')[0] || '0', 16);
  const isGlobalUnicast = first >= 0x2000 && first <= 0x3fff;
  return !isGlobalUnicast; // anything outside global unicast -> unsafe (fail closed)
}

/** True if this literal IP (v4 or v6) is unsafe to connect to. */
export function isUnsafeIp(ip: string): boolean {
  const family = isIP(ip);
  if (family === 4) return isUnsafeIPv4(ip);
  if (family === 6) return isUnsafeIPv6(ip);
  return true; // not an IP at all -> fail closed
}

// ---------------------------------------------------------------------------
// Layers 1 & 2 — Parse, scheme/host/port allowlist. Returns the validated URL.
// ---------------------------------------------------------------------------

function validateUrlShape(rawUrl: string, opts: Required<Omit<GuardOptions, 'allowedHosts'>> & Pick<GuardOptions, 'allowedHosts'>): URL {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new SsrfBlockedError('URL did not parse', 'unparseable');
  }

  if (!opts.allowedSchemes.includes(url.protocol)) {
    throw new SsrfBlockedError(`scheme ${url.protocol} not allowed`, 'scheme');
  }
  // Embedded credentials (https://user:pass@host) are a parser-confusion vector.
  if (url.username || url.password) {
    throw new SsrfBlockedError('embedded credentials not allowed', 'userinfo');
  }

  const port = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80;
  if (!opts.allowedPorts.includes(port)) {
    throw new SsrfBlockedError(`port ${port} not allowed`, 'port');
  }

  if (opts.allowedHosts && opts.allowedHosts.length > 0) {
    const host = url.hostname.toLowerCase();
    if (!opts.allowedHosts.map((h) => h.toLowerCase()).includes(host)) {
      throw new SsrfBlockedError(`host ${host} not in allowlist`, 'host-allowlist');
    }
  }

  // If the host is a bare IP literal, validate it immediately (no DNS needed).
  if (isIP(url.hostname) !== 0 && isUnsafeIp(stripBrackets(url.hostname))) {
    throw new SsrfBlockedError('host resolves to a blocked IP range', 'ip-literal');
  }

  return url;
}

function stripBrackets(host: string): string {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

// ---------------------------------------------------------------------------
// Layers 3 & 4 — Resolve DNS, validate every IP, and PIN one safe IP for the
// connection. Pinning is what defeats DNS rebinding: undici connects to the
// exact IP we approved, not whatever DNS says at connect time.
// ---------------------------------------------------------------------------

async function resolveAndPin(hostname: string): Promise<string> {
  const bare = stripBrackets(hostname);

  // If it is already a literal IP, it was validated in validateUrlShape.
  if (isIP(bare) !== 0) return bare;

  let records: { address: string; family: number }[];
  try {
    records = await dns.lookup(bare, { all: true, verbatim: true });
  } catch {
    throw new SsrfBlockedError('DNS resolution failed', 'dns');
  }
  if (records.length === 0) throw new SsrfBlockedError('no DNS records', 'dns-empty');

  // Deny by default: EVERY resolved address must be safe, and we pin the first
  // safe one. (If any record is unsafe we reject the whole host — a hostname
  // that resolves to both a public and an internal IP is a rebinding signal.)
  for (const rec of records) {
    if (isUnsafeIp(rec.address)) {
      throw new SsrfBlockedError(`host resolves to blocked IP ${rec.address}`, 'resolved-ip');
    }
  }
  return records[0].address;
}

/**
 * Build an undici Agent whose `connect` hook always dials the pinned IP, while
 * preserving the original servername for TLS SNI / certificate validation and
 * the Host header (set by the caller). This is the IP-pinning that closes the
 * DNS-rebinding TOCTOU window.
 */
function pinnedAgent(pinnedIp: string, servername: string, timeoutMs: number): Agent {
  return new Agent({
    connectTimeout: timeoutMs,
    connect(options, callback) {
      const family = isIP(pinnedIp);
      const common = {
        host: pinnedIp, // <-- always connect to the validated IP
        port: Number(options.port),
        family: family === 6 ? 6 : 4,
        timeout: timeoutMs,
      };
      try {
        if (String(options.protocol).startsWith('https')) {
          const socket = tls.connect({
            ...common,
            servername, // SNI uses the real hostname so the cert still validates
            ALPNProtocols: ['http/1.1'],
            rejectUnauthorized: true,
          });
          socket.once('secureConnect', () => callback(null, socket));
          socket.once('error', (err) => callback(err, null));
        } else {
          const socket = net.connect(common);
          socket.once('connect', () => callback(null, socket));
          socket.once('error', (err) => callback(err, null));
        }
      } catch (err) {
        callback(err as Error, null);
      }
    },
  });
}

// ---------------------------------------------------------------------------
// Layers 5 & 6 — Public API: guardedFetch. Manual redirect handling with
// per-hop re-validation, timeouts, and a response-size cap.
// ---------------------------------------------------------------------------

export interface GuardedResponse {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
  finalUrl: string;
}

export async function guardedFetch(rawUrl: string, options: GuardOptions = {}): Promise<GuardedResponse> {
  const opts = {
    ...DEFAULTS,
    ...options,
    allowedSchemes: options.allowedSchemes ?? DEFAULTS.allowedSchemes,
    allowedPorts:
      options.allowedPorts ??
      (options.allowedSchemes?.includes('http:') ? [80, 443] : DEFAULTS.allowedPorts),
  };

  let currentUrl = rawUrl;

  for (let hop = 0; hop <= opts.maxRedirects; hop++) {
    const url = validateUrlShape(currentUrl, opts); // Layers 1 & 2 (re-run per hop)
    const pinnedIp = await resolveAndPin(url.hostname); // Layers 3 & 4 (re-run per hop)
    const agent = pinnedAgent(pinnedIp, stripBrackets(url.hostname), opts.timeoutMs);

    // We use undici's request via fetch's dispatcher. The global `fetch` in
    // Node accepts a `dispatcher` option (typed loosely here for portability).
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeoutMs);

    let res: Response;
    try {
      res = await fetch(url.toString(), {
        method: 'GET',
        redirect: 'manual', // Layer 5: never auto-follow
        signal: controller.signal,
        headers: {
          // Original Host is implied by the URL; the agent connects to the IP.
          Accept: '*/*',
          // Do NOT forward inbound auth/cookies here.
        },
        // @ts-expect-error -- Node's fetch accepts `dispatcher` (undici).
        dispatcher: agent as Dispatcher,
      });
    } catch (err) {
      throw new SsrfBlockedError('outbound request failed', 'fetch-error');
    } finally {
      clearTimeout(timer);
      await agent.close().catch(() => {});
    }

    // Layer 5: handle redirects ourselves so each Location is re-validated.
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location) throw new SsrfBlockedError('redirect without Location', 'redirect');
      if (hop === opts.maxRedirects) throw new SsrfBlockedError('too many redirects', 'redirect-limit');
      currentUrl = new URL(location, url).toString(); // resolve relative, loop re-validates
      continue;
    }

    // Layer 6: cap the response body size while reading.
    const body = await readCapped(res, opts.maxResponseBytes);
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => (headers[k] = v));
    return { status: res.status, headers, body, finalUrl: url.toString() };
  }

  throw new SsrfBlockedError('redirect handling exhausted', 'redirect-exhausted');
}

async function readCapped(res: Response, maxBytes: number): Promise<Buffer> {
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new SsrfBlockedError('response exceeds size cap', 'size-cap');
      }
      chunks.push(value);
    }
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c)));
}

// ---------------------------------------------------------------------------
// Framework adapters (illustrative). Note: SSRF blocks must return a GENERIC
// error to the client — never echo the upstream URL, body, or block reason, or
// you hand the attacker a blind-SSRF oracle. Log the detail server-side only.
// ---------------------------------------------------------------------------

/* Express:
 *
 *   import express from 'express';
 *   import { guardedFetch, SsrfBlockedError } from './ssrf-prevention';
 *
 *   const ALLOWED = (process.env.SSRF_ALLOWED_HOSTS ?? '').split(',').filter(Boolean);
 *   const app = express();
 *   app.use(express.json());
 *
 *   app.post('/api/fetch-preview', async (req, res) => {
 *     const url = req.body?.url;
 *     if (typeof url !== 'string') return res.status(400).json({ error: 'url required' });
 *     try {
 *       const r = await guardedFetch(url, {
 *         allowedHosts: ALLOWED.length ? ALLOWED : undefined, // prefer an allowlist
 *         maxResponseBytes: 1 * 1024 * 1024,
 *       });
 *       res.json({ status: r.status, bytes: r.body.length }); // do not reflect raw body
 *     } catch (err) {
 *       if (err instanceof SsrfBlockedError) {
 *         console.warn('[ssrf] blocked', { url, reason: err.reason }); // server-side only
 *         return res.status(400).json({ error: 'requested URL is not allowed' }); // generic
 *       }
 *       return res.status(502).json({ error: 'upstream fetch failed' });
 *     }
 *   });
 */

/* Fastify:
 *
 *   fastify.post('/api/fetch-preview', async (req, reply) => {
 *     const { url } = req.body as { url?: string };
 *     if (typeof url !== 'string') return reply.code(400).send({ error: 'url required' });
 *     try {
 *       const r = await guardedFetch(url, { allowedHosts: ALLOWED });
 *       return { status: r.status, bytes: r.body.length };
 *     } catch (err) {
 *       if (err instanceof SsrfBlockedError) {
 *         req.log.warn({ url, reason: err.reason }, 'ssrf blocked');
 *         return reply.code(400).send({ error: 'requested URL is not allowed' });
 *       }
 *       return reply.code(502).send({ error: 'upstream fetch failed' });
 *     }
 *   });
 */

/* Next.js (App Router, app/api/fetch-preview/route.ts):
 *
 *   import { NextRequest, NextResponse } from 'next/server';
 *   import { guardedFetch, SsrfBlockedError } from '@/lib/ssrf-prevention';
 *   export const runtime = 'nodejs'; // REQUIRED: needs node:dns/net/tls + undici
 *
 *   export async function POST(req: NextRequest) {
 *     const { url } = await req.json();
 *     if (typeof url !== 'string') return NextResponse.json({ error: 'url required' }, { status: 400 });
 *     try {
 *       const r = await guardedFetch(url, { allowedHosts: process.env.SSRF_ALLOWED_HOSTS?.split(',') });
 *       return NextResponse.json({ status: r.status, bytes: r.body.length });
 *     } catch (err) {
 *       if (err instanceof SsrfBlockedError) {
 *         console.warn('[ssrf] blocked', err.reason);
 *         return NextResponse.json({ error: 'requested URL is not allowed' }, { status: 400 });
 *       }
 *       return NextResponse.json({ error: 'upstream fetch failed' }, { status: 502 });
 *     }
 *   }
 */
