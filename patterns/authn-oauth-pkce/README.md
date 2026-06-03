# Pattern: OAuth 2.0 / OIDC Authorization Code Flow **with PKCE**

> Secure social login and delegated authorization for web apps, SPAs, mobile, and
> server-side backends — hardened against authorization-code interception, CSRF,
> token-substitution, and replay.
>
> **Slug:** `authn-oauth-pkce` · **Category:** authentication / delegated authz
>
> This pattern raises the bar. It is *hardened best practice*, not a guarantee.
> No auth flow is "unhackable." Pair it with the surrounding program in the repo
> [`README.md`](../../README.md) disclaimer (audits, pentests, dependency
> scanning, monitoring).

---

## TL;DR

Use the **Authorization Code flow with PKCE** for *all* OAuth/OIDC clients —
public **and** confidential. Generate a fresh, random `code_verifier`,
`state`, and (for OIDC) `nonce` per request; bind them to the user's session;
exchange the code server-side; then **validate the ID token's signature, issuer,
audience, expiry, and nonce** before you trust a single claim. Fail closed at
every step.

Do **not** use the Implicit flow. It is deprecated by the OAuth Security BCP
([RFC 9700](https://datatracker.ietf.org/doc/html/rfc9700)) and OAuth 2.1.

---

## The threat — what can go wrong, and why it matters

OAuth delegates trust: you let a third party (Google, GitHub, Microsoft, an
enterprise IdP) vouch for who a user is, or grant your app access to a resource.
That delegation crosses several **trust boundaries** (browser → your server,
your server → the IdP, the IdP's redirect → your server). Every boundary is an
opportunity for an attacker. The classic, real-world failures:

| # | Threat | What the attacker does | STRIDE | OWASP |
|---|--------|------------------------|--------|-------|
| 1 | **Authorization-code interception** | On a public client (mobile/SPA) the `code` leaks via the redirect (logs, referrer, a malicious app registered for the same custom URI scheme, browser history). The attacker redeems it for tokens. | Spoofing / Info disclosure | A07; [RFC 7636 §1](https://datatracker.ietf.org/doc/html/rfc7636) |
| 2 | **CSRF / login CSRF** | Attacker initiates a flow, captures *their* code, and tricks the victim's browser into completing the callback — silently logging the victim into the **attacker's** account (or vice-versa), enabling data theft. | Tampering / Spoofing | A01; [OAuth CSRF](https://datatracker.ietf.org/doc/html/rfc6749#section-10.12) |
| 3 | **ID-token replay / forgery** | Attacker replays or forges an ID token, or substitutes a token minted for a *different* client (the "audience") or by a *different* issuer. | Spoofing | A07; [OIDC §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) |
| 4 | **Open redirect / mix-up** | A loosely-matched `redirect_uri` or an unverified `iss` lets the attacker bounce the code to themselves or confuse which IdP responded. | Tampering | A01 / A10 SSRF-adjacent; [RFC 9700 §4.1](https://datatracker.ietf.org/doc/html/rfc9700) |
| 5 | **Token leakage** | Access/refresh tokens land in URLs, logs, `localStorage` (XSS-readable), or are over-scoped, widening blast radius on any leak. | Info disclosure | A07 |
| 6 | **Code injection / replay** | A stolen `code` is replayed; without PKCE binding and single-use enforcement it can be redeemed by anyone holding it. | Tampering | A07 |

**Why it matters:** a broken OAuth flow is a full account-takeover primitive. It
does not leak *some* data — it lets an attacker *become the user*. This is
OWASP **A07:2021 Identification and Authentication Failures** and **A01:2021
Broken Access Control** territory.

---

## The secure approach (the controls, mapped to the threats)

Defense-in-depth: no single control is trusted. Each layer below assumes the one
in front of it can fail.

### 1. PKCE on every client — *closes threat 1 & 6*
**Proof Key for Code Exchange** ([RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636)).
Per authorization request the client generates a high-entropy random
`code_verifier`, derives `code_challenge = BASE64URL(SHA-256(verifier))`, and
sends the challenge (with `code_challenge_method=S256`) on the authorize call.
At token exchange it sends the original `verifier`. The IdP recomputes the hash
and rejects any mismatch. A stolen code is therefore **useless without the
verifier**, which never leaves your server's session store.

- Always use `S256`. Never use the `plain` method (offers no protection if the
  challenge leaks alongside the code).
- OAuth 2.1 and the Security BCP recommend PKCE for **confidential clients too** —
  it defends against code injection even when a client secret exists.

### 2. `state` parameter bound to the session — *closes threat 2 & 4*
Generate a cryptographically random, single-use `state`, store it server-side
keyed to the user's session, send it on the authorize call, and **require an
exact constant-time match** on callback. This binds the callback to the browser
that *started* the flow and defeats CSRF / login-CSRF. (With modern PKCE the
`code_verifier` also provides CSRF protection, but `state` is defense-in-depth
and still required by the spec for the callback binding.)

### 3. `nonce` validated in the ID token (OIDC) — *closes threat 3*
For OpenID Connect, generate a random `nonce`, send it on the authorize call,
store it in the session, and confirm the `nonce` claim in the returned ID token
matches **exactly**. This binds the ID token to *this* authentication and stops
replay of a previously-issued token.

### 4. Full ID-token validation — *closes threat 3*
Before trusting any claim, validate the ID token per
[OIDC Core §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation):
- **Signature** against the IdP's published JWKS (fetched from the discovery
  document, cached with rotation/`kid` support). Reject `alg: none`. Pin
  expected algorithms (e.g. `RS256`/`ES256`) — never let the token dictate the
  algorithm.
- **`iss`** equals the issuer from discovery, exactly.
- **`aud`** contains *your* client_id (reject tokens minted for other clients —
  defeats token substitution).
- **`exp` / `iat` / `nbf`** within a small clock-skew tolerance.
- **`nonce`** matches the stored value.
- (`azp` when present must equal your client_id.)

### 5. Exact `redirect_uri` allow-listing — *closes threat 4*
Register exact, fully-qualified redirect URIs at the IdP (no wildcards, no
open paths). Deny-by-default. The same exact URI must be sent on authorize and
token exchange.

### 6. Confidential-client exchange + hardened token storage — *closes threat 5*
- Do the **code-for-token exchange on the server**, never in the browser. The
  client secret (confidential clients) lives only server-side, in a secrets
  manager / env — never in client code or a repo.
- Persist tokens **server-side** in the session store. To the browser, expose
  only an opaque session cookie: `HttpOnly`, `Secure`, `SameSite=Lax`,
  `__Host-` prefix, scoped `Path=/`. Tokens must **never** touch `localStorage`
  or a JS-readable cookie (that turns any XSS into token theft).
- Request **least-privilege scopes** — only what the feature needs.
- Verify `iss` on the callback (RFC 9700 mix-up defense) when the IdP returns it.

### 7. Fail closed everywhere
Missing/mismatched `state`, missing `code`, an IdP `error`, a failed signature,
an unreachable JWKS endpoint, an expired `code_verifier` session — **all deny
the login**. An error path must never fall through to an authenticated session.

---

## DO

- **DO** use Authorization Code + PKCE (`S256`) for every client type.
- **DO** generate `code_verifier`, `state`, and `nonce` with a CSPRNG
  (`crypto.randomBytes` / `secrets.token_urlsafe`), fresh per request.
- **DO** bind `state`, `nonce`, and `code_verifier` to the **server-side
  session** and give them a short TTL.
- **DO** compare `state` (and other secrets) with a **constant-time** comparison.
- **DO** exchange the code **server-side** over TLS; keep client secrets in a
  secrets manager.
- **DO** validate the ID token fully: signature (via JWKS), `iss`, `aud`, `exp`,
  `nonce`, pinned `alg`.
- **DO** register and send **exact** `redirect_uri` values.
- **DO** store tokens server-side; expose only a hardened, `HttpOnly` session
  cookie to the browser.
- **DO** request the **minimum** scopes.
- **DO** rotate refresh tokens (use refresh-token rotation + reuse detection if
  the IdP supports it) and revoke on logout.
- **DO** log auth success/failure and authz denials (without logging tokens).

## DON'T

- **DON'T** use the **Implicit flow** or the Resource-Owner-Password-Credentials
  grant. Both are removed/deprecated in OAuth 2.1 and RFC 9700.
- **DON'T** use `code_challenge_method=plain`. S256 only.
- **DON'T** skip `state` because "PKCE already covers it" — keep both
  (defense-in-depth) and bind to the session.
- **DON'T** trust **any** ID-token claim before validating signature, `iss`,
  `aud`, `exp`, and `nonce`.
- **DON'T** let the token choose its own `alg`; never accept `alg: none`.
- **DON'T** put tokens in URLs, `localStorage`, `sessionStorage`, or
  JS-readable cookies.
- **DON'T** hardcode client secrets, or commit them. Env / secrets manager only.
- **DON'T** use wildcard or substring `redirect_uri` matching.
- **DON'T** decode a JWT and use its claims without verifying — decoding ≠
  verifying.
- **DON'T** compare `state`/secrets with `==` (timing side-channel); use a
  constant-time compare.

---

## Common mistakes (seen in real codebases)

1. **"We have a client secret, so we don't need PKCE."** Wrong — PKCE also
   defends against code injection for confidential clients; OAuth 2.1 wants it
   everywhere.
2. **Decoding the ID token instead of verifying it.** `jwt.decode(token)` /
   `base64` splitting gives you attacker-controlled claims. You must verify the
   signature against the JWKS and check `iss`/`aud`/`exp`/`nonce`.
3. **Storing `state`/`verifier` in a client-readable cookie or hidden field.**
   That hands the attacker the very binding secret. Keep them server-side.
4. **Reusing one `state`/`nonce` across requests, or not expiring them.** Each
   must be single-use and short-lived.
5. **Accepting any `aud`.** A token minted for another client is then accepted —
   token substitution / confused-deputy.
6. **Tokens in `localStorage` for "convenience."** Any XSS now exfiltrates them.
   Server-side session + `HttpOnly` cookie instead.
7. **Wildcard `redirect_uri`** (`https://app.example.com/*`) → open redirect →
   code interception.
8. **Failing open** — e.g. JWKS fetch fails and the code "just continues."
   Fail closed.
9. **`state == returnedState` with `==`.** Timing-unsafe; use constant-time.
10. **Over-broad scopes** (`offline_access`, admin scopes) requested "just in
    case," widening blast radius on leak — violates least privilege.

---

## How to verify it works

- **Tamper test:** change one character of `state` on the callback → login must
  be denied.
- **Replay test:** redeem the same `code` twice → second redemption must fail
  (single-use, enforced by IdP + your session check).
- **Audience test:** feed an ID token minted for a different client_id → must be
  rejected on `aud`.
- **Nonce test:** replay an old ID token (different `nonce`) → rejected.
- **No-PKCE test:** attempt token exchange without the `code_verifier` → IdP
  rejects.
- **Secret hygiene:** grep the bundle/repo for the client secret and tokens →
  must be absent from client code, logs, and URLs.

---

## OWASP & spec references

- [OWASP Top 10 — A07:2021 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
- [OWASP Top 10 — A01:2021 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP Cheat Sheet — OAuth 2.0 / Authorization](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html)
- [OWASP Cheat Sheet — JSON Web Token for Java/validation guidance](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [OWASP Cheat Sheet — Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP ASVS — V3 Session, V51/V52 OAuth & OIDC](https://owasp.org/www-project-application-security-verification-standard/)
- [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)
- [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749) ·
  [RFC 6750 — Bearer tokens](https://datatracker.ietf.org/doc/html/rfc6750)
- [RFC 9700 — OAuth 2.0 Security Best Current Practice](https://datatracker.ietf.org/doc/html/rfc9700)
- [OAuth 2.1 (draft)](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1)
- [OpenID Connect Core 1.0 — §3.1 Authorization Code Flow & §3.1.3.7 ID Token Validation](https://openid.net/specs/openid-connect-core-1_0.html)

---

## Files in this pattern

- [`authn-oauth-pkce.ts`](./authn-oauth-pkce.ts) — TypeScript (Node, framework-
  agnostic core usable from Express / Fastify / Next.js Route Handlers).
- [`authn-oauth-pkce.py`](./authn-oauth-pkce.py) — Python (FastAPI).
- [`meta.json`](./meta.json) — machine-readable metadata.

> The snippets are illustrative reference implementations: read them, understand
> them, adapt the storage/session/IdP wiring to your stack. They favor clarity
> and correctness over framework cleverness, and they fail closed by default.
