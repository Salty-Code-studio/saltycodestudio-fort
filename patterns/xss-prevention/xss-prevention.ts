/**
 * xss-prevention.ts
 * ---------------------------------------------------------------------------
 * Defense-in-depth Cross-Site Scripting (XSS) prevention for Node services.
 *
 * Stack:  node-ts. Usable in Express / Fastify / Next.js (route handlers,
 *         Server Components, API routes). The React helper is framework-React.
 *
 * What this file provides:
 *   1. Contextual output encoders        (HTML body / attribute / JS / URL / CSS)
 *   2. A URL-scheme allow-list           (kills javascript:/data:/vbscript:)
 *   3. Server-side HTML sanitization     (DOMPurify + jsdom, deny-by-default)
 *   4. A safe React render helper        (avoids dangerouslySetInnerHTML)
 *   5. Safe JSON-in-HTML embedding       (for hydration/state injection)
 *   6. A per-response CSP nonce backstop (see secure-headers-csp pattern)
 *
 * Security philosophy applied here:
 *   - primary control     : encode untrusted data for its EXACT output context.
 *   - secure-by-default   : the default render path is text, never raw HTML.
 *   - deny-by-default     : the sanitizer allow-lists tags/attrs; all else dropped.
 *   - least privilege     : URL schemes are allow-listed, not block-listed.
 *   - fail-closed         : if the sanitizer/DOM is unavailable, we throw rather
 *                           than emit unsanitized HTML.
 *   - never trust client  : request AND stored data are treated as hostile; we
 *                           sanitize/encode at OUTPUT, not just on input.
 *
 * This raises the bar against reflected, stored, and DOM-based XSS. It is NOT a
 * substitute for a strict CSP, HttpOnly/SameSite cookies, or input validation —
 * it is the primary layer those controls sit behind.
 *
 * Refs:
 *   OWASP XSS Prevention Cheat Sheet      https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
 *   OWASP DOM XSS Prevention Cheat Sheet  https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html
 *   OWASP Top 10 2021 A03 (Injection)     https://owasp.org/Top10/A03_2021-Injection/
 *   DOMPurify                             https://github.com/cure53/DOMPurify
 *
 * Install:  npm i dompurify jsdom
 *           npm i -D @types/dompurify @types/jsdom
 * ---------------------------------------------------------------------------
 */

import { randomBytes } from 'node:crypto';

/* ===========================================================================
 * 1. CONTEXTUAL OUTPUT ENCODING  (the primary XSS control)
 *
 * There is NO universal "escape". The right transform depends on WHERE the
 * value lands. Pick the encoder by context. (OWASP XSS Prevention, Rules 1-5.)
 * Prefer your framework's auto-escaping for the common HTML-text case; these
 * helpers are for the places you assemble strings by hand (emails, headers,
 * server-rendered templates without a templating engine, inline scripts).
 * =========================================================================== */

/**
 * HTML body / element-content context:  <div>HERE</div>
 *
 * Encodes the five characters that can break out of element content or start a
 * tag/entity. This is the encoding most frameworks apply automatically.
 */
export function encodeForHtml(input: unknown): string {
  return String(input).replace(/[&<>"']/g, (ch) => {
    switch (ch) {
      case '&':
        return '&amp;';
      case '<':
        return '&lt;';
      case '>':
        return '&gt;';
      case '"':
        return '&quot;';
      case "'":
        return '&#x27;'; // &apos; is not defined in HTML4; use the numeric ref.
      default:
        return ch;
    }
  });
}

/**
 * HTML attribute context:  <a title="HERE">
 *
 * ALWAYS quote your attributes. Within a quoted attribute we must encode the
 * quote characters and the HTML metacharacters. For UNQUOTED attributes there
 * is no safe encoding short of an aggressive allow-list, so we also encode a
 * broader set of characters defensively. Prefer quoting + this encoder.
 */
export function encodeForHtmlAttribute(input: unknown): string {
  return String(input).replace(/[^a-zA-Z0-9,._-]/g, (ch) => {
    const code = ch.codePointAt(0) ?? 0;
    // Encode as a numeric HTML entity; safe inside quoted attributes and
    // resilient if a developer forgot the quotes (least surprise).
    return `&#x${code.toString(16)};`;
  });
}

/**
 * JavaScript string-literal context:  <script>var x = "HERE";</script>
 *
 * Encode so the value cannot terminate the string, start a new statement, or
 * (critically) close the enclosing </script> tag. We hex-encode the dangerous
 * characters. This does NOT make it safe to inject CODE — only a DATA value
 * inside a quoted string. Never place untrusted data into a JS code position.
 */
export function encodeForJsString(input: unknown): string {
  return String(input).replace(/[^a-zA-Z0-9]/g, (ch) => {
    const code = ch.codePointAt(0) ?? 0;
    if (code < 256) {
      return `\\x${code.toString(16).padStart(2, '0')}`;
    }
    return `\\u${code.toString(16).padStart(4, '0')}`;
  });
}

/**
 * URL query-parameter / path-segment context:  <a href="/p?q=HERE">
 *
 * Use the platform encoder. encodeURIComponent escapes everything that is not
 * an unreserved URL character, which is correct for a single component.
 */
export function encodeForUrlComponent(input: unknown): string {
  return encodeURIComponent(String(input));
}

/**
 * CSS value context:  <div style="width: HEREpx">  or a stylesheet value.
 *
 * CSS allows backslash hex escapes. We allow-list safe characters and escape
 * the rest. Note: putting untrusted data into `url()`, `expression()`, or a
 * full property name is unsafe even with this — restrict to simple values.
 */
export function encodeForCss(input: unknown): string {
  return String(input).replace(/[^a-zA-Z0-9]/g, (ch) => {
    const code = ch.codePointAt(0) ?? 0;
    return `\\${code.toString(16)} `; // trailing space terminates the hex escape.
  });
}

/* ===========================================================================
 * 2. URL-SCHEME ALLOW-LIST  (deny-by-default)
 *
 * `javascript:`, `data:text/html`, and `vbscript:` URLs execute script when
 * used in href/src/etc. Block-listing is bypassable (whitespace, casing, null
 * bytes, "java\tscript:"), so we ALLOW-LIST safe schemes and reject the rest.
 * =========================================================================== */

const SAFE_URL_SCHEMES = new Set(['http:', 'https:', 'mailto:', 'tel:']);

/**
 * Return a URL that is safe to place in an href/src, or '#' if it is not.
 * Relative URLs (no scheme, e.g. "/path", "image.png") are permitted.
 * Anything with a disallowed scheme (javascript:, data:, vbscript:) is denied.
 */
export function sanitizeUrl(rawUrl: unknown): string {
  // Strip control/whitespace chars FIRST. Browsers ignore tabs/newlines/null
  // bytes embedded inside a URL, so an obfuscated "java\\tscript:" would slip
  // past the scheme check below and be returned as a "relative" URL the browser
  // then executes as a javascript: scheme. Removing them up front closes that
  // bypass. (OWASP XSS Prevention Cheat Sheet, URL contexts.)
  const value = String(rawUrl)
    .replace(/[\u0000-\u0020\u007f]/g, '')
    .trim();

  // Allow relative URLs and fragment/query-only references (no scheme present).
  // A scheme is "<letter><letters/digits/+-.>*:" at the very start of the string.
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value);
  if (!hasScheme) {
    return value; // relative/fragment/query-only reference: safe in an href.
  }

  try {
    // Use the URL parser as the source of truth for the scheme; this normalizes
    // mixed casing and other tricks that a naive block-list would miss.
    const parsed = new URL(value);
    if (SAFE_URL_SCHEMES.has(parsed.protocol.toLowerCase())) {
      return parsed.toString();
    }
  } catch {
    // Unparseable -> treat as unsafe (fail-closed).
  }
  // Deny-by-default: a disallowed/unknown scheme becomes an inert anchor.
  return '#';
}

/* ===========================================================================
 * 3. SERVER-SIDE HTML SANITIZATION  (DOMPurify + jsdom, deny-by-default)
 *
 * Use this ONLY when a feature genuinely requires rendering user-supplied rich
 * HTML (a comment editor, a CMS body). For plain text, DO NOT come here — use
 * encodeForHtml / framework auto-escaping instead.
 *
 * DOMPurify is a maintained, allow-list sanitizer (cure53). We configure a
 * minimal allow-list and let it DROP everything else. Never hand-roll this.
 * =========================================================================== */

// Lazy import so consumers that never sanitize HTML don't pay for jsdom, and so
// a missing dependency surfaces as a clear, fail-closed error at call time.
type DOMPurifyInstance = {
  sanitize: (dirty: string, cfg?: Record<string, unknown>) => string;
};

let purifierSingleton: DOMPurifyInstance | null = null;

function getPurifier(): DOMPurifyInstance {
  if (purifierSingleton) return purifierSingleton;
  try {
    // Dynamic require keeps this file importable in environments that only use
    // the encoders. (Use a dynamic import() if your build targets pure ESM.)
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const { JSDOM } = require('jsdom') as typeof import('jsdom');
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const createDOMPurify = require('dompurify') as (
      win: unknown,
    ) => DOMPurifyInstance;
    const window = new JSDOM('').window;
    purifierSingleton = createDOMPurify(window as unknown);
    return purifierSingleton;
  } catch (err) {
    // fail-closed: if we cannot construct a real sanitizer, we must NOT return
    // the input unchanged. Callers should treat this as "render nothing".
    throw new Error(
      'HTML sanitizer unavailable (install `dompurify` and `jsdom`); ' +
        'refusing to render unsanitized HTML.',
      { cause: err as Error },
    );
  }
}

/**
 * A deliberately small, deny-by-default allow-list for user "rich text".
 * Widen ONLY with a concrete need, and never add script-bearing tags/attrs
 * (`script`, `style`, `iframe`, `object`, `embed`, `form`, `on*` handlers).
 */
const RICH_TEXT_CONFIG = {
  ALLOWED_TAGS: [
    'a', 'b', 'i', 'em', 'strong', 'u', 's', 'p', 'br', 'span',
    'ul', 'ol', 'li', 'blockquote', 'code', 'pre', 'h1', 'h2', 'h3',
  ],
  ALLOWED_ATTR: ['href', 'title', 'target', 'rel'],
  // Only http/https/mailto for links (DOMPurify's own scheme allow-list).
  ALLOWED_URI_REGEXP: /^(?:https?|mailto):/i,
  // Deny-by-default hardening:
  ALLOW_DATA_ATTR: false,
  ALLOW_UNKNOWN_PROTOCOLS: false,
  ADD_ATTR: [], // do NOT add event handlers here.
  FORBID_TAGS: ['style', 'script', 'iframe', 'object', 'embed', 'form'],
  FORBID_ATTR: ['style', 'srcset'],
  // Return a string; keep the document fragment internal to DOMPurify.
  RETURN_DOM: false,
  RETURN_DOM_FRAGMENT: false,
} as const;

/**
 * Sanitize untrusted HTML into a safe, allow-listed HTML string.
 *
 * IMPORTANT: call this at OUTPUT time (when rendering), treating stored data as
 * untrusted too — never trust that "it was clean when we saved it".
 *
 * The returned string is HTML that has had all non-allow-listed tags,
 * attributes, and unsafe URLs removed. It is intended to be the ONLY value you
 * ever feed to a raw-HTML sink, with no concatenation afterward.
 */
export function sanitizeUserHtml(dirtyHtml: unknown): string {
  const purifier = getPurifier();
  let clean = purifier.sanitize(String(dirtyHtml), RICH_TEXT_CONFIG);

  // Harden anchors that survived: force external links to drop referrer and
  // window.opener access (defense-in-depth against tab-nabbing / leakage).
  // DOMPurify removed unsafe schemes already; here we add safe rel attrs.
  clean = clean.replace(
    /<a\b([^>]*?)>/gi,
    (_m, attrs: string) =>
      `<a${attrs} rel="noopener noreferrer nofollow">`,
  );
  return clean;
}

/* ===========================================================================
 * 4. SAFE REACT RENDERING  (avoid dangerouslySetInnerHTML)
 *
 * In React, `{value}` is auto-escaped — that is the secure default and you
 * should use it for ~everything. The ONLY safe use of dangerouslySetInnerHTML
 * is with output that came directly from the sanitizer above. This helper makes
 * that the single, auditable choke point.
 * =========================================================================== */

/**
 * Build the props object for the ONE place you are allowed to inject HTML.
 * The value is sanitized here; there is no string concatenation afterward.
 *
 * Usage (React):
 *   import { dangerousSanitizedHtml } from './xss-prevention';
 *   // Default path — DO THIS for plain text (auto-escaped):
 *   //   <div>{comment.body}</div>
 *   // Rich-text path — only when a feature truly needs HTML:
 *   //   <div {...dangerousSanitizedHtml(comment.bodyHtml)} />
 *
 * Naming keeps the word "dangerous" so it stays greppable and reviewable; the
 * danger is contained because the value is sanitized at this single boundary.
 */
export function dangerousSanitizedHtml(dirtyHtml: unknown): {
  dangerouslySetInnerHTML: { __html: string };
} {
  return { dangerouslySetInnerHTML: { __html: sanitizeUserHtml(dirtyHtml) } };
}

/* ===========================================================================
 * 5. SAFE JSON-IN-HTML EMBEDDING  (server state -> inline <script>)
 *
 * Embedding `JSON.stringify(state)` directly in a <script> is a classic stored
 * XSS sink: a string containing "</script>" or "<!--" closes the script element
 * early. We escape the characters the HTML parser reacts to, plus the JS line
 * separators U+2028/U+2029 (which break JSON.parse in some engines).
 * =========================================================================== */

/**
 * Serialize a value for safe inclusion inside an inline <script> block, e.g.
 *   <script id="__STATE__" type="application/json" nonce="...">
 *     {{ safeJsonForHtml(state) }}
 *   </script>
 * then read it client-side with JSON.parse(document.getElementById('__STATE__').textContent).
 */
export function safeJsonForHtml(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    // U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR are valid in JSON
    // strings but are statement terminators in older JS engines; escape them.
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/* ===========================================================================
 * 6. CSP NONCE BACKSTOP  (see secure-headers-csp for the full policy)
 *
 * A strict CSP is the safety net: even if an injection slips past the encoders
 * above, the browser refuses to run inline/foreign script that lacks the nonce.
 * Generate a fresh, CSPRNG nonce PER RESPONSE; never reuse or derive it.
 * =========================================================================== */

const MIN_NONCE_BYTES = 16; // 128 bits, per OWASP CSP guidance.

/** Fresh per-response CSP nonce. Reference as `'nonce-<value>'` in the policy. */
export function generateCspNonce(byteLength: number = MIN_NONCE_BYTES): string {
  if (byteLength < MIN_NONCE_BYTES) {
    // fail-closed: refuse to mint a weak nonce.
    throw new Error(`CSP nonce must be >= ${MIN_NONCE_BYTES} bytes`);
  }
  return randomBytes(byteLength).toString('base64');
}

/* ---------------------------------------------------------------------------
 * Express usage (server-rendered template assembled by hand)
 * ---------------------------------------------------------------------------
 *   import express from 'express';
 *   import {
 *     encodeForHtml, encodeForHtmlAttribute, sanitizeUrl,
 *     sanitizeUserHtml, safeJsonForHtml, generateCspNonce,
 *   } from './xss-prevention';
 *
 *   const app = express();
 *
 *   app.get('/profile/:id', async (req, res) => {
 *     const user = await getUser(req.params.id);     // stored => still untrusted
 *     const nonce = generateCspNonce();
 *     res.setHeader(
 *       'Content-Security-Policy',
 *       `default-src 'none'; script-src 'nonce-${nonce}' 'strict-dynamic'; ` +
 *       `object-src 'none'; base-uri 'none'`,
 *     );
 *     res.type('html').send(
 *       `<!doctype html><html><body>` +
 *       // HTML body context -> encodeForHtml
 *       `<h1>Welcome, ${encodeForHtml(user.displayName)}</h1>` +
 *       // attribute context -> encodeForHtmlAttribute, and URL allow-list
 *       `<a href="${encodeForHtmlAttribute(sanitizeUrl(user.website))}">site</a>` +
 *       // rich-text (user HTML) -> sanitizeUserHtml ONLY
 *       `<div class="bio">${sanitizeUserHtml(user.bioHtml)}</div>` +
 *       // server state -> safeJsonForHtml inside a nonced script
 *       `<script type="application/json" id="s" nonce="${nonce}">` +
 *         `${safeJsonForHtml({ id: user.id })}</script>` +
 *       `</body></html>`,
 *     );
 *   });
 * ---------------------------------------------------------------------------
 */

/* ---------------------------------------------------------------------------
 * Fastify adapter
 * ---------------------------------------------------------------------------
 *   import Fastify from 'fastify';
 *   import { sanitizeUserHtml, generateCspNonce } from './xss-prevention';
 *
 *   const app = Fastify();
 *   app.get('/comment/:id', async (req, reply) => {
 *     const c = await getComment((req.params as { id: string }).id);
 *     const nonce = generateCspNonce();
 *     reply
 *       .header('Content-Security-Policy',
 *         `default-src 'none'; script-src 'nonce-${nonce}' 'strict-dynamic'; object-src 'none'`)
 *       .type('text/html')
 *       .send(`<article>${sanitizeUserHtml(c.bodyHtml)}</article>`);
 *   });
 * ---------------------------------------------------------------------------
 */

/* ---------------------------------------------------------------------------
 * Next.js notes (App Router / React Server Components)
 * ---------------------------------------------------------------------------
 *   // Default, secure path: auto-escaped. Use this for almost everything.
 *   export default function Bio({ text }: { text: string }) {
 *     return <p>{text}</p>;                 // React escapes `text`
 *   }
 *
 *   // Rich-text path: sanitize at the single choke point.
 *   import { dangerousSanitizedHtml } from '@/lib/xss-prevention';
 *   export function RichBio({ html }: { html: string }) {
 *     // sanitization happens inside dangerousSanitizedHtml; no concatenation.
 *     return <div className="prose" {...dangerousSanitizedHtml(html)} />;
 *   }
 *
 *   // For the global CSP + nonce backstop, see ../secure-headers-csp.
 *   // Consider enabling Trusted Types via CSP to lock down DOM sinks:
 *   //   require-trusted-types-for 'script';
 * ---------------------------------------------------------------------------
 */
