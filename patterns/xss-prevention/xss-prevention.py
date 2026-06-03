"""
xss-prevention.py
---------------------------------------------------------------------------
Defense-in-depth Cross-Site Scripting (XSS) prevention for FastAPI / Starlette.

Stack: python / fastapi / starlette / jinja2.

What this file provides:
  1. Contextual output encoders        (HTML body / attribute / JS / URL)
  2. A URL-scheme allow-list           (kills javascript:/data:/vbscript:)
  3. Autoescaped Jinja2 setup          (secure-by-default template rendering)
  4. Server-side HTML sanitization     (nh3 / ammonia, deny-by-default)
  5. Safe JSON-in-HTML embedding       (state injection into inline <script>)
  6. A CSP backstop header helper      (see secure-headers-csp pattern)

Security philosophy applied here:
  - primary control     : encode untrusted data for its EXACT output context.
  - secure-by-default   : Jinja2 autoescape is ON; the default path is escaped.
  - deny-by-default     : the sanitizer allow-lists tags/attrs; all else dropped.
  - least privilege     : URL schemes are allow-listed, not block-listed.
  - fail-closed         : if the sanitizer dependency is missing, we raise rather
                          than emit unsanitized HTML.
  - never trust client  : request AND stored data are treated as hostile; we
                          sanitize/encode at OUTPUT, not just on input.

This raises the bar against reflected, stored, and DOM-based XSS. It is NOT a
substitute for a strict CSP, HttpOnly/SameSite cookies, or input validation —
it is the primary layer those controls sit behind.

Refs:
  OWASP XSS Prevention Cheat Sheet  https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
  OWASP DOM XSS Prevention          https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html
  OWASP Top 10 2021 A03 (Injection) https://owasp.org/Top10/A03_2021-Injection/
  nh3 (Rust ammonia binding)        https://nh3.readthedocs.io/

Install:  pip install fastapi jinja2 markupsafe nh3
---------------------------------------------------------------------------
"""

from __future__ import annotations

import json
import re
import secrets
from urllib.parse import quote, urlsplit

from markupsafe import Markup, escape

# =============================================================================
# 1. CONTEXTUAL OUTPUT ENCODING  (the primary XSS control)
#
# There is NO universal "escape". The right transform depends on WHERE the value
# lands. Pick the encoder by context. (OWASP XSS Prevention, Rules 1-5.)
# Prefer Jinja2 autoescaping for the common HTML case (see section 3); these
# helpers are for strings you assemble by hand (emails, headers, JS literals).
# =============================================================================


def encode_for_html(value: object) -> str:
    """HTML body / element-content context:  <div>HERE</div>

    `markupsafe.escape` encodes &, <, >, ', and " — the characters that can
    break out of element content or start a tag. This is exactly what Jinja2
    applies automatically when autoescape is on.
    """
    return str(escape(value))


def encode_for_html_attribute(value: object) -> str:
    """HTML attribute context:  <a title="HERE">

    ALWAYS quote attributes. Within a quoted attribute, encode every character
    that is not a safe identifier character as a numeric HTML entity. This is
    resilient even if a developer forgets the quotes (defense-in-depth).
    """
    out: list[str] = []
    for ch in str(value):
        if ch.isalnum() or ch in ",._-":
            out.append(ch)
        else:
            out.append(f"&#x{ord(ch):x};")
    return "".join(out)


def encode_for_js_string(value: object) -> str:
    """JavaScript string-literal context:  <script>var x = "HERE";</script>

    Encode so the value cannot terminate the string, start a statement, or close
    the enclosing </script> tag. This makes a DATA value safe inside a quoted JS
    string; it does NOT make it safe to inject CODE. Never place untrusted data
    in a JS code position.
    """
    out: list[str] = []
    for ch in str(value):
        code = ord(ch)
        if ch.isalnum():
            out.append(ch)
        elif code < 256:
            out.append(f"\\x{code:02x}")
        else:
            out.append(f"\\u{code:04x}")
    return "".join(out)


def encode_for_url_component(value: object) -> str:
    """URL query-parameter / path-segment context:  /p?q=HERE

    `urllib.parse.quote` with an empty `safe` set escapes everything that is not
    an unreserved character, which is correct for a single URL component.
    """
    return quote(str(value), safe="")


# =============================================================================
# 2. URL-SCHEME ALLOW-LIST  (deny-by-default)
#
# javascript:, data:text/html, and vbscript: URLs execute script when used in
# href/src. Block-listing is bypassable (whitespace, casing, control chars), so
# we ALLOW-LIST safe schemes and reject everything else.
# =============================================================================

_SAFE_URL_SCHEMES = frozenset({"http", "https", "mailto", "tel"})
# Strip control/whitespace characters that can smuggle a scheme past a parser
# (e.g. "java\tscript:" or a leading newline).
_CONTROL_CHARS = re.compile(r"[\x00-\x20\x7f]")


def sanitize_url(raw_url: object) -> str:
    """Return a URL safe to place in href/src, or '#' if it is not.

    Relative URLs (no scheme) are permitted. Any disallowed scheme
    (javascript:, data:, vbscript:, ...) is denied -> '#' (fail-closed).
    """
    # Strip control/whitespace chars BEFORE parsing so they cannot smuggle a
    # disallowed scheme past urlsplit (e.g. "java\tscript:").
    value = _CONTROL_CHARS.sub("", str(raw_url)).strip()

    parts = urlsplit(value)
    if not parts.scheme:
        # Relative URL / fragment / query-only reference: allowed.
        return value
    if parts.scheme.lower() in _SAFE_URL_SCHEMES:
        return value
    # Deny-by-default: a disallowed/unknown scheme becomes an inert anchor.
    return "#"


# =============================================================================
# 3. AUTOESCAPED JINJA2  (secure-by-default template rendering)
#
# Jinja2's autoescape is the secure default path. Use `{{ value }}` and let it
# escape. The vulnerabilities live in the escape hatches: `{% autoescape false %}`
# and the `|safe` filter. Treat those as code smells requiring review.
# =============================================================================


def build_jinja_environment(template_dir: str = "templates"):
    """Construct a Jinja2 Environment with autoescape forced ON.

    `select_autoescape` enables escaping for .html/.htm/.xml templates. We also
    register a `safe_url` filter so templates can do `{{ link | safe_url }}`
    instead of reaching for the dangerous `|safe`.
    """
    from jinja2 import Environment, FileSystemLoader, select_autoescape

    env = Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=select_autoescape(
            enabled_extensions=("html", "htm", "xml"),
            default_for_string=True,  # secure-by-default for render_template_string
        ),
    )
    env.filters["safe_url"] = sanitize_url
    # `sanitize_user_html` returns Markup, so templates can render trusted,
    # already-sanitized rich text with `{{ body | clean_html }}` (no |safe).
    env.filters["clean_html"] = sanitize_user_html
    return env


# =============================================================================
# 4. SERVER-SIDE HTML SANITIZATION  (nh3 / ammonia, deny-by-default)
#
# Use this ONLY when a feature genuinely requires rendering user-supplied rich
# HTML (a comment editor, a CMS body). For plain text, DO NOT come here — use
# encode_for_html / Jinja2 autoescaping instead.
#
# `nh3` is the Python binding for Rust's `ammonia`, a maintained allow-list
# HTML sanitizer. We configure a minimal allow-list and let it DROP the rest.
# Never hand-roll a regex "sanitizer".
# =============================================================================

# Deliberately small, deny-by-default allow-list. Widen ONLY with a concrete
# need, and never add script-bearing tags (script/style/iframe/object/embed)
# or event-handler attributes (on*).
_ALLOWED_TAGS: frozenset[str] = frozenset(
    {
        "a", "b", "i", "em", "strong", "u", "s", "p", "br", "span",
        "ul", "ol", "li", "blockquote", "code", "pre", "h1", "h2", "h3",
    }
)
_ALLOWED_ATTRS: dict[str, set[str]] = {
    # NOTE: do NOT list "rel" here — `link_rel` (below) manages it, and nh3
    # rejects configs that set both. nh3 enforces this to prevent a user from
    # overriding the hardened rel value on a link.
    "a": {"href", "title", "target"},
}
# Only these URL schemes survive on links; everything else is stripped.
_ALLOWED_URL_SCHEMES: set[str] = {"http", "https", "mailto"}


def sanitize_user_html(dirty_html: object) -> "Markup":
    """Sanitize untrusted HTML into a safe, allow-listed HTML fragment.

    IMPORTANT: call this at OUTPUT time, treating stored data as untrusted too —
    never trust that "it was clean when we saved it".

    Returns a `markupsafe.Markup` so Jinja2 will render it WITHOUT re-escaping
    (it is already safe). The result is the ONLY value you should feed to a raw
    HTML sink. Fail-closed: if `nh3` is missing, we raise rather than return raw.
    """
    try:
        import nh3
    except ImportError as exc:  # fail-closed
        raise RuntimeError(
            "HTML sanitizer unavailable (`pip install nh3`); "
            "refusing to render unsanitized HTML."
        ) from exc

    clean = nh3.clean(
        str(dirty_html),
        tags=set(_ALLOWED_TAGS),
        attributes={tag: set(attrs) for tag, attrs in _ALLOWED_ATTRS.items()},
        url_schemes=set(_ALLOWED_URL_SCHEMES),
        # Force external links to drop referrer/opener access (tab-nabbing /
        # referrer-leak defense-in-depth). nh3 applies this to generated links.
        link_rel="noopener noreferrer nofollow",
        # Deny-by-default hardening: strip comments and any disallowed content
        # rather than escaping it into visible text.
        strip_comments=True,
    )
    return Markup(clean)  # noqa: S704 - value was just sanitized by nh3.


# =============================================================================
# 5. SAFE JSON-IN-HTML EMBEDDING  (server state -> inline <script>)
#
# Embedding `json.dumps(state)` directly in a <script> is a classic stored XSS
# sink: a string containing "</script>" or "<!--" closes the element early. We
# escape the characters the HTML parser reacts to, plus the JS line separators
# U+2028/U+2029 (which can break parsing in some engines).
# =============================================================================


def safe_json_for_html(value: object) -> "Markup":
    r"""Serialize a value for safe inclusion inside an inline <script> block.

    Usage in a template (with a CSP nonce on the script tag):
        <script type="application/json" id="__STATE__" nonce="{{ nonce }}">
          {{ safe_json_for_html(state) }}
        </script>
    Read client-side via:
        JSON.parse(document.getElementById('__STATE__').textContent)
    """
    encoded = json.dumps(value, ensure_ascii=False)
    # The two .replace() search targets at the end of this chain are the
    # REAL U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR code points
    # (they render blank in most editors). They are valid in JSON strings but
    # terminate statements in older JS engines, so we escape them to their
    # 6-char text forms (backslash-u-2028 / backslash-u-2029). REGRESSION
    # GUARD: those search targets must stay the actual separator code points
    # (U+2028 / U+2029), NOT a literal ASCII space (0x20) -- a space would
    # miss the XSS-relevant chars AND mangle every ordinary space in output.
    encoded = (
        encoded.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace(" ", "\\u2028")
        .replace(" ", "\\u2029")
    )
    return Markup(encoded)  # noqa: S704 - dangerous chars were just neutralized.


# =============================================================================
# 6. CSP BACKSTOP  (see secure-headers-csp for the full policy / middleware)
#
# A strict CSP is the safety net: even if an injection slips past the encoders
# above, the browser refuses to run inline/foreign script lacking the nonce.
# Generate a fresh, CSPRNG nonce PER RESPONSE; never reuse or derive it.
# =============================================================================

_MIN_NONCE_BYTES = 16  # 128 bits, per OWASP CSP guidance.


def generate_csp_nonce(byte_length: int = _MIN_NONCE_BYTES) -> str:
    """Fresh per-response CSP nonce. Reference as `'nonce-<value>'` in the policy.

    `secrets.token_urlsafe` is CSPRNG-backed; never use `random`.
    """
    if byte_length < _MIN_NONCE_BYTES:
        raise ValueError(f"CSP nonce must be >= {_MIN_NONCE_BYTES} bytes")
    return secrets.token_urlsafe(byte_length)


def csp_backstop_header(nonce: str) -> str:
    """A minimal strict CSP that backstops XSS. For the full header suite
    (HSTS, frame-ancestors, Permissions-Policy, report-only roll-out), use the
    `secure-headers-csp` pattern instead of this helper.
    """
    return "; ".join(
        (
            "default-src 'none'",
            f"script-src 'nonce-{nonce}' 'strict-dynamic'",
            "object-src 'none'",
            "base-uri 'none'",
            "style-src 'self'",
            "img-src 'self' data:",
            "connect-src 'self'",
            "frame-ancestors 'none'",
            "form-action 'self'",
            # Lock down DOM sinks in supporting browsers (Trusted Types).
            "require-trusted-types-for 'script'",
        )
    )


# ---------------------------------------------------------------------------
# FastAPI usage
# ---------------------------------------------------------------------------
#   from fastapi import FastAPI, Request
#   from fastapi.responses import HTMLResponse
#   from xss_prevention import (
#       encode_for_html, encode_for_html_attribute, sanitize_url,
#       sanitize_user_html, safe_json_for_html,
#       generate_csp_nonce, csp_backstop_header,
#   )
#
#   app = FastAPI()
#
#   @app.get("/profile/{user_id}", response_class=HTMLResponse)
#   async def profile(user_id: str) -> HTMLResponse:
#       user = await get_user(user_id)          # stored => still untrusted
#       nonce = generate_csp_nonce()
#       html = (
#           "<!doctype html><html><body>"
#           # HTML body context -> encode_for_html
#           f"<h1>Welcome, {encode_for_html(user.display_name)}</h1>"
#           # attribute context -> encode_for_html_attribute + URL allow-list
#           f'<a href="{encode_for_html_attribute(sanitize_url(user.website))}">site</a>'
#           # rich text (user HTML) -> sanitize_user_html ONLY
#           f'<div class="bio">{sanitize_user_html(user.bio_html)}</div>'
#           # server state -> safe_json_for_html inside a nonced script
#           f'<script type="application/json" id="s" nonce="{nonce}">'
#           f"{safe_json_for_html({'id': user.id})}</script>"
#           "</body></html>"
#       )
#       return HTMLResponse(
#           content=html,
#           headers={"Content-Security-Policy": csp_backstop_header(nonce)},
#       )
#
#   # Preferred for full pages: render with autoescaped Jinja2 templates.
#   #   env = build_jinja_environment("templates")
#   #   template = env.get_template("profile.html")
#   #   # In the template, {{ user.display_name }} is auto-escaped; use
#   #   # {{ user.bio_html | clean_html }} for sanitized rich text and
#   #   # {{ user.website | safe_url }} for href values. Avoid |safe on user data.
# ---------------------------------------------------------------------------
