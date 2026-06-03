/**
 * secure-headers-csp.ts
 * ---------------------------------------------------------------------------
 * Strict, defense-in-depth HTTP security headers for Node services.
 *
 * Stack:  node-ts. Primary integration: Express via `helmet`.
 *         Fastify and Next.js adapters are shown at the bottom.
 *
 * Security philosophy applied here:
 *   - secure-by-default  : headers set globally as middleware, not per-route.
 *   - deny-by-default     : CSP starts at `default-src 'none'`; Permissions-Policy
 *                           features are all `()` (empty allowlist = denied).
 *   - least privilege     : each directive only allows what that resource needs.
 *   - fail-closed         : a missing/short nonce throws; we never downgrade to a
 *                           permissive policy.
 *   - never trust client  : the nonce is server-generated per response with a
 *                           CSPRNG; nothing from the request influences the policy.
 *
 * This raises the bar against XSS, clickjacking, MIME-sniffing, SSL-stripping,
 * and referrer/feature leakage. It is NOT a substitute for output encoding,
 * input validation, or HttpOnly/SameSite cookies — it is a layer behind them.
 *
 * Refs:
 *   OWASP Secure Headers Project  https://owasp.org/www-project-secure-headers/
 *   OWASP CSP Cheat Sheet         https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
 *   OWASP Top 10 2021 A05         https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
 *
 * Install:  npm i helmet express
 * ---------------------------------------------------------------------------
 */

import { randomBytes } from 'node:crypto';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import helmet from 'helmet';

/** A nonce shorter than this provides too little entropy to be unguessable. */
const MIN_NONCE_BYTES = 16; // 128 bits, per OWASP CSP guidance.

/** Augment Express's locals so templates/typing can read the per-request nonce. */
declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Locals {
      /** Base64 CSP nonce, unique per response. Reference as `nonce-${cspNonce}`. */
      cspNonce: string;
    }
  }
}

/**
 * Generate a fresh, cryptographically-random nonce for a single response.
 *
 * Must be unique per response and produced by a CSPRNG. `randomBytes` is the
 * CSPRNG; `Math.random()` is NOT and must never be used here.
 */
export function generateCspNonce(byteLength: number = MIN_NONCE_BYTES): string {
  if (byteLength < MIN_NONCE_BYTES) {
    // fail-closed: refuse to mint a weak nonce rather than silently weaken CSP.
    throw new Error(
      `CSP nonce must be >= ${MIN_NONCE_BYTES} bytes; got ${byteLength}`,
    );
  }
  return randomBytes(byteLength).toString('base64');
}

/**
 * Middleware: attach a per-request CSP nonce to `res.locals.cspNonce`.
 * Run this BEFORE the helmet middleware so the CSP directive can read it.
 */
export const attachCspNonce: RequestHandler = (
  _req: Request,
  res: Response,
  next: NextFunction,
): void => {
  res.locals.cspNonce = generateCspNonce();
  next();
};

export interface SecureHeadersOptions {
  /**
   * Roll-out switch. Defaults to `false` (ENFORCING `Content-Security-Policy`)
   * because a "secure baseline" must be secure-by-default — a report-only
   * default would leave the entire XSS/clickjacking defense inert for anyone who
   * calls this with no arguments.
   *
   * During an initial roll-out on an existing app, OPT IN to `true`
   * (`Content-Security-Policy-Report-Only`) together with `reportUri` so a strict
   * policy cannot silently break the app; flip back to `false` once violation
   * reports are clean. Do not leave report-only on in production.
   */
  reportOnly?: boolean;
  /**
   * Optional endpoint that receives CSP violation reports. Strongly recommended
   * during roll-out so you can observe breakage before enforcing.
   */
  reportUri?: string;
  /**
   * Extra origins your app genuinely needs (e.g. an API host, a fonts CDN).
   * Keep this list as small as possible (least privilege). Do NOT add `*`.
   */
  connectSrc?: string[];
  imgSrc?: string[];
  styleSrc?: string[];
  fontSrc?: string[];
  /**
   * Who may frame this site. Default `'none'` (clickjacking-proof). Provide an
   * explicit origin allowlist only if embedding is a real requirement.
   */
  frameAncestors?: string[];
  /** Enable HSTS. Only meaningful on HTTPS; default true. */
  hsts?: boolean;
  /**
   * Add the HSTS `preload` directive. IRREVERSIBLE for the max-age window:
   * enable ONLY after verifying every subdomain can serve HTTPS.
   */
  hstsPreload?: boolean;
}

/**
 * Build the full helmet middleware stack with our strict baseline.
 *
 * Usage (Express):
 *   app.use(attachCspNonce);
 *   app.use(secureHeaders({ reportOnly: true, reportUri: '/csp-report' }));
 *   // ...then in your template: <script nonce="<%= cspNonce %>"> ... </script>
 */
export function secureHeaders(options: SecureHeadersOptions = {}): RequestHandler[] {
  const {
    reportOnly = false, // secure-by-default: ENFORCE. Opt into report-only only for roll-out.
    reportUri,
    connectSrc = [],
    imgSrc = [],
    styleSrc = [],
    fontSrc = [],
    frameAncestors = ["'none'"],
    hsts = true,
    hstsPreload = false,
  } = options;

  // Reads the nonce that `attachCspNonce` placed on the response. If it is
  // missing, fail closed — do not emit a policy without a usable nonce.
  const nonce = (_req: Request, res: Response): string => {
    const value = res.locals.cspNonce;
    if (typeof value !== 'string' || value.length === 0) {
      throw new Error(
        'CSP nonce missing on res.locals — register attachCspNonce before secureHeaders().',
      );
    }
    return `'nonce-${value}'`;
  };

  const cspMiddleware = helmet.contentSecurityPolicy({
    useDefaults: false, // we specify everything explicitly; no surprises.
    reportOnly,
    directives: {
      // deny-by-default: nothing is allowed unless a more specific directive permits it.
      defaultSrc: ["'none'"],

      // Scripts: nonce + strict-dynamic. `strict-dynamic` lets a nonced script
      // load its own dependencies, so we don't whitelist CDNs by host (which is
      // bypassable). The trailing `https:` is the CSP2 fallback for browsers that
      // honor the nonce but not `strict-dynamic`; CSP3 browsers ignore it once
      // `strict-dynamic` is present.
      //
      // We deliberately do NOT add `'unsafe-inline'`. It is ignored by any
      // browser that understands nonces (CSP2+), so it adds nothing for modern
      // clients — but on a truly ancient CSP1-only browser (which predates nonce
      // support) it would be HONORED, re-opening inline XSS. That contradicts the
      // README's own DON'T rule. Omitting it fails safe: CSP1 browsers simply get
      // no inline-script execution rather than a wide-open allowance.
      scriptSrc: [nonce, "'strict-dynamic'", "https:"],
      // Block <object>/<embed>/<applet> plugin injection entirely.
      objectSrc: ["'none'"],
      // Block <base href> hijacking of relative script/resource paths.
      baseUri: ["'none'"],
      // Forms may only post back to same origin (prevents data exfil via forms).
      formAction: ["'self'"],
      // Clickjacking defense (CSP-native; see also X-Frame-Options below).
      frameAncestors,
      // No nested frames unless explicitly needed.
      frameSrc: ["'none'"],
      // Styles: 'self' plus any explicit hosts. We avoid 'unsafe-inline' here;
      // prefer external stylesheets or per-style hashes/nonces if you must inline.
      styleSrc: ["'self'", ...styleSrc],
      imgSrc: ["'self'", 'data:', ...imgSrc],
      fontSrc: ["'self'", ...fontSrc],
      connectSrc: ["'self'", ...connectSrc],
      // Disallow the page from being a worker/manifest source unless extended.
      workerSrc: ["'self'"],
      manifestSrc: ["'self'"],
      // Upgrade any accidental http subresource to https.
      upgradeInsecureRequests: [],
      // Where to send violation reports (modern + legacy directive).
      ...(reportUri ? { reportUri: [reportUri] } : {}),
    },
  });

  const restMiddleware: RequestHandler = (
    _req: Request,
    res: Response,
    next: NextFunction,
  ): void => {
    // X-Content-Type-Options: stop MIME sniffing (executing data as script).
    res.setHeader('X-Content-Type-Options', 'nosniff');

    // Legacy clickjacking defense for browsers without frame-ancestors support.
    // Use SAMEORIGIN only if you actually self-embed; default to DENY.
    res.setHeader('X-Frame-Options', frameAncestors.includes("'self'") ? 'SAMEORIGIN' : 'DENY');

    // Referrer-Policy: send origin only to other origins; full URL only same-origin.
    // Avoids leaking path/query (which may hold tokens/PII) to third parties.
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

    // Permissions-Policy: deny-by-default for powerful features. Empty `()`
    // allowlist disables the feature for ALL origins, including same-origin.
    // Add `(self)` to a feature only when the app genuinely uses it.
    res.setHeader(
      'Permissions-Policy',
      [
        'accelerometer=()',
        'autoplay=()',
        'camera=()',
        'display-capture=()',
        'encrypted-media=()',
        'fullscreen=()',
        'geolocation=()',
        'gyroscope=()',
        'magnetometer=()',
        'microphone=()',
        'midi=()',
        'payment=()',
        'usb=()',
        'interest-cohort=()', // opt out of Topics/FLoC tracking.
      ].join(', '),
    );

    // Cross-Origin isolation hardening (limits side-channel / data theft surface).
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');

    // Don't advertise the framework/version (least information disclosure).
    res.removeHeader('X-Powered-By');

    next();
  };

  const handlers: RequestHandler[] = [cspMiddleware, restMiddleware];

  if (hsts) {
    // HSTS is applied via helmet; it is only honored by browsers over HTTPS.
    // Terminate TLS at/above this app, or only mount this in production behind TLS.
    handlers.push(
      helmet.strictTransportSecurity({
        maxAge: 63072000, // 2 years in seconds (OWASP-recommended long max-age).
        includeSubDomains: true,
        preload: hstsPreload, // see SecureHeadersOptions: irreversible — opt in carefully.
      }),
    );
  }

  return handlers;
}

/* ---------------------------------------------------------------------------
 * Express usage
 * ---------------------------------------------------------------------------
 *   import express from 'express';
 *   import { attachCspNonce, secureHeaders } from './secure-headers-csp';
 *
 *   const app = express();
 *   app.use(attachCspNonce);                       // 1) mint nonce first
 *   app.use(secureHeaders({                         // 2) apply headers globally
 *     reportOnly: process.env.NODE_ENV !== 'production' ? true : false,
 *     reportUri: '/csp-report',
 *     hstsPreload: false,
 *   }));
 *
 *   // In your view layer, reference the nonce on every inline script:
 *   //   <script nonce="<%= cspNonce %>">/* trusted inline */</script>
 * ---------------------------------------------------------------------------
 */

/* ---------------------------------------------------------------------------
 * Fastify adapter
 * ---------------------------------------------------------------------------
 * Fastify can't run Express middleware arrays directly. Wrap with a hook:
 *
 *   import Fastify from 'fastify';
 *   import { generateCspNonce } from './secure-headers-csp';
 *
 *   const app = Fastify();
 *   app.addHook('onRequest', async (req, reply) => {
 *     const nonce = generateCspNonce();
 *     (req as any).cspNonce = nonce; // expose to templates
 *     reply.header(
 *       'Content-Security-Policy',
 *       [
 *         "default-src 'none'",
 *         `script-src 'nonce-${nonce}' 'strict-dynamic' https: 'unsafe-inline'`,
 *         "object-src 'none'",
 *         "base-uri 'none'",
 *         "frame-ancestors 'none'",
 *         "form-action 'self'",
 *         "style-src 'self'",
 *         "img-src 'self' data:",
 *         "connect-src 'self'",
 *         "upgrade-insecure-requests",
 *       ].join('; '),
 *     );
 *     reply.header('X-Content-Type-Options', 'nosniff');
 *     reply.header('X-Frame-Options', 'DENY');
 *     reply.header('Referrer-Policy', 'strict-origin-when-cross-origin');
 *     reply.header('Strict-Transport-Security',
 *       'max-age=63072000; includeSubDomains');
 *   });
 *
 * (Or use @fastify/helmet, which wraps the same helmet config used above.)
 * ---------------------------------------------------------------------------
 */

/* ---------------------------------------------------------------------------
 * Next.js adapter (App Router middleware)
 * ---------------------------------------------------------------------------
 * In `middleware.ts` at the project root. Next regenerates the nonce per
 * request and you read it in a Server Component via `headers()`.
 *
 *   import { NextResponse, type NextRequest } from 'next/server';
 *
 *   export function middleware(request: NextRequest) {
 *     const nonce = Buffer.from(crypto.randomUUID()).toString('base64');
 *     const csp = [
 *       "default-src 'none'",
 *       `script-src 'nonce-${nonce}' 'strict-dynamic' https: 'unsafe-inline'`,
 *       "object-src 'none'",
 *       "base-uri 'none'",
 *       "frame-ancestors 'none'",
 *       "form-action 'self'",
 *       "style-src 'self' 'unsafe-inline'", // Next injects some inline styles
 *       "img-src 'self' data: blob:",
 *       "connect-src 'self'",
 *       "upgrade-insecure-requests",
 *     ].join('; ');
 *
 *     const requestHeaders = new Headers(request.headers);
 *     requestHeaders.set('x-nonce', nonce); // read in components via headers()
 *
 *     const response = NextResponse.next({ request: { headers: requestHeaders } });
 *     response.headers.set('Content-Security-Policy', csp);
 *     response.headers.set('X-Content-Type-Options', 'nosniff');
 *     response.headers.set('X-Frame-Options', 'DENY');
 *     response.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
 *     response.headers.set('Strict-Transport-Security',
 *       'max-age=63072000; includeSubDomains');
 *     return response;
 *   }
 *
 *   export const config = { matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'] };
 * ---------------------------------------------------------------------------
 */
