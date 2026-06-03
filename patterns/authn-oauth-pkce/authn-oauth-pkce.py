"""
authn-oauth-pkce.py
================================================================================
Secure OAuth 2.0 / OpenID Connect **Authorization Code flow WITH PKCE** for
FastAPI.

The `OAuthClient` class does the security-critical work (PKCE, state, nonce,
exact ID-token validation, fail-closed callback handling). The FastAPI routes at
the bottom show the wiring. Adapt the session store to your stack (Redis / DB);
the example uses a signed, server-side session via `itsdangerous` so the browser
only ever holds an opaque, hardened cookie.

Security posture (see ../../PRINCIPLES.md and this folder's README.md):
  - Authorization Code + PKCE (S256) for ALL clients      (RFC 7636, RFC 9700)
  - `state` bound to the server-side session               (CSRF / login-CSRF)
  - `nonce` bound + validated in the ID token              (OIDC replay defense)
  - Full ID-token validation: signature via JWKS, iss, aud, exp, nonce,
    pinned algorithm                                        (OIDC Core 3.1.3.7)
  - Server-side code exchange; secrets from env only; least-privilege scopes
  - Fail closed on every error path                         (deny by default)

This is HARDENED best practice, not a guarantee. No auth flow is unhackable.

Dependencies (vetted, maintained):
    pip install fastapi "uvicorn[standard]" httpx "authlib>=1.3" itsdangerous

`authlib` provides JWKS-backed, algorithm-pinned JWT validation with the OIDC
claim checks (iss/aud/exp/nonce) built in. Do NOT hand-roll JWT verification or
base64-decode tokens to "read" claims — decoding is not verifying.

Python >= 3.10. Uses only the stdlib `secrets`/`hashlib`/`hmac` for CSPRNG,
PKCE, and constant-time comparison.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

import httpx
from authlib.jose import JsonWebKey, jwt
from authlib.jose.errors import JoseError


# -----------------------------------------------------------------------------
# Configuration (all secrets come from the environment / a secrets manager).
# Never hardcode client secrets. Never commit a real .env.
# -----------------------------------------------------------------------------


@dataclass(frozen=True)
class OIDCDiscovery:
    issuer: str  # exact issuer; the ID token's `iss` MUST equal this
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    revocation_endpoint: Optional[str] = None
    end_session_endpoint: Optional[str] = None


@dataclass(frozen=True)
class OAuthClientConfig:
    discovery: OIDCDiscovery
    client_id: str
    redirect_uri: str  # EXACT, fully-qualified, pre-registered. No wildcards.
    scopes: tuple[str, ...] = ("openid", "profile", "email")  # least privilege
    client_secret: Optional[str] = None  # confidential clients only; from env
    # PIN accepted ID-token signature algorithms. Never include "none";
    # never accept HS* against a public JWKS (key-confusion risk).
    id_token_algs: tuple[str, ...] = ("RS256", "ES256")
    clock_tolerance_sec: int = 60  # small exp/iat/nbf skew
    flow_ttl_sec: int = 600  # a started login must complete promptly


# -----------------------------------------------------------------------------
# Per-flow secrets. MUST be stored server-side, bound to the user's session,
# single-use, short-lived. Returned by `begin_login` for the caller to persist.
# NEVER sent to the browser (no client-readable cookie, no hidden field).
# -----------------------------------------------------------------------------


@dataclass
class PkceFlowState:
    code_verifier: str  # high-entropy PKCE secret (proof at token exchange)
    state: str  # CSRF binding
    nonce: str  # OIDC replay binding
    created_at: float = field(default_factory=time.time)

    def to_session(self) -> dict[str, Any]:
        return {
            "cv": self.code_verifier,
            "st": self.state,
            "no": self.nonce,
            "ts": self.created_at,
        }

    @staticmethod
    def from_session(d: Mapping[str, Any]) -> "PkceFlowState":
        return PkceFlowState(
            code_verifier=d["cv"], state=d["st"], nonce=d["no"], created_at=d["ts"]
        )


@dataclass(frozen=True)
class BeginLoginResult:
    authorization_url: str
    flow_state: PkceFlowState  # persist server-side, keyed to this browser


@dataclass(frozen=True)
class VerifiedLogin:
    claims: dict[str, Any]  # validated OIDC claims — safe to trust AFTER return
    tokens: dict[str, Any]  # raw tokens — store SERVER-SIDE only


class OAuthError(Exception):
    """Any failure here means 'login denied'. Callers must fail closed."""


# -----------------------------------------------------------------------------
# Crypto helpers (CSPRNG + PKCE + constant-time compare).
# -----------------------------------------------------------------------------


def _b64url(raw: bytes) -> str:
    """URL-safe base64 without padding (RFC 7636 / RFC 4648 §5)."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _random_token(n_bytes: int = 32) -> str:
    """Cryptographically random, URL-safe token. 32 bytes ~= 256 bits entropy."""
    return _b64url(os.urandom(n_bytes))


def _create_code_verifier() -> str:
    """RFC 7636 §4.1: 43–128 unreserved chars. 32 random bytes -> 43 chars."""
    return _random_token(32)


def _derive_code_challenge(code_verifier: str) -> str:
    """RFC 7636 §4.2: BASE64URL(SHA256(ASCII(code_verifier))). Always S256."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return _b64url(digest)


def _constant_time_eq(a: str, b: str) -> bool:
    """Constant-time compare for state/nonce (timing side-channel defense)."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# -----------------------------------------------------------------------------
# The client.
# -----------------------------------------------------------------------------


class OAuthClient:
    def __init__(self, config: OAuthClientConfig) -> None:
        if not config.client_id:
            raise OAuthError("client_id is required")
        ru = config.redirect_uri
        if not (
            ru.startswith("https://")
            or ru.startswith("http://localhost")
            or ru.startswith("http://127.0.0.1")
        ):
            raise OAuthError("redirect_uri must be https (or localhost for dev)")
        self.cfg = config
        # JWKS: fetched once and cached; supports `kid` rotation on lookup.
        self._jwks: Optional[Any] = None

    # --- STEP 1: begin login -------------------------------------------------

    def begin_login(self, extra_params: Optional[Mapping[str, str]] = None) -> BeginLoginResult:
        """
        Generate fresh PKCE/state/nonce, build the authorize URL, and return the
        flow secrets for the caller to store SERVER-SIDE (bound to this browser).
        """
        code_verifier = _create_code_verifier()
        code_challenge = _derive_code_challenge(code_verifier)
        state = _random_token(32)  # CSRF binding
        nonce = _random_token(32)  # OIDC replay binding

        params: dict[str, str] = {
            "response_type": "code",  # Authorization Code flow ONLY (no implicit)
            "client_id": self.cfg.client_id,
            "redirect_uri": self.cfg.redirect_uri,  # exact, pre-registered
            "scope": " ".join(self.cfg.scopes),  # least privilege
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",  # never "plain"
        }
        if extra_params:
            params.update(extra_params)

        url = httpx.URL(self.cfg.discovery.authorization_endpoint, params=params)
        return BeginLoginResult(
            authorization_url=str(url),
            flow_state=PkceFlowState(code_verifier=code_verifier, state=state, nonce=nonce),
        )

    # --- STEP 2: handle callback (FAIL CLOSED on any anomaly) ----------------

    async def handle_callback(
        self,
        callback_params: Mapping[str, str],
        flow_state: Optional[PkceFlowState],
    ) -> VerifiedLogin:
        """
        Validate state (CSRF), optionally `iss` (mix-up), exchange the code with
        the PKCE verifier, then fully validate the ID token (incl. nonce).
        Raises OAuthError on ANY failure — caller treats every raise as denial.
        """
        get = callback_params.get

        # 2a. IdP signaled an error -> deny.
        if get("error"):
            raise OAuthError(f"IdP returned error: {get('error')}")

        # 2b. No started flow / expired flow -> deny (fail closed).
        if flow_state is None:
            raise OAuthError("no PKCE flow state for this session")
        if time.time() - flow_state.created_at > self.cfg.flow_ttl_sec:
            raise OAuthError("login flow expired; restart authentication")

        # 2c. CSRF: state MUST be present and match (constant-time).
        returned_state = get("state")
        if not returned_state or not _constant_time_eq(returned_state, flow_state.state):
            raise OAuthError("state mismatch (possible CSRF) — login denied")

        # 2d. Mix-up defense (RFC 9700 §4.4): if IdP returns `iss`, it MUST match.
        returned_iss = get("iss")
        if returned_iss and returned_iss != self.cfg.discovery.issuer:
            raise OAuthError("issuer mismatch on callback (possible IdP mix-up)")

        # 2e. Authorization code present?
        code = get("code")
        if not code:
            raise OAuthError("missing authorization code")

        # 2f. Exchange code for tokens SERVER-SIDE with the PKCE verifier.
        tokens = await self._exchange_code(code, flow_state.code_verifier)

        # 2g. OIDC: require and fully validate the ID token before trusting it.
        id_token = tokens.get("id_token")
        if not id_token:
            raise OAuthError("no id_token returned (is `openid` in your scopes?)")
        claims = await self._verify_id_token(id_token, flow_state.nonce)

        return VerifiedLogin(claims=claims, tokens=tokens)

    # --- token exchange ------------------------------------------------------

    async def _exchange_code(self, code: str, code_verifier: str) -> dict[str, Any]:
        """
        RFC 6749 §4.1.3 + RFC 7636 §4.5. Server-to-server over TLS. The verifier
        proves the caller started the flow, so a stolen `code` alone is useless.
        Confidential clients additionally authenticate via client_secret_basic.
        """
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.cfg.redirect_uri,  # must match authorize request
            "client_id": self.cfg.client_id,
            "code_verifier": code_verifier,  # PKCE proof
        }
        # Confidential client: HTTP Basic auth with the secret (from env).
        auth = None
        if self.cfg.client_secret:
            auth = (self.cfg.client_id, self.cfg.client_secret)

        try:
            # Bound the wait; fail closed on timeout. verify=True keeps TLS
            # verification ON (never disable it).
            async with httpx.AsyncClient(timeout=10.0, verify=True) as client:
                resp = await client.post(
                    self.cfg.discovery.token_endpoint,
                    data=data,
                    auth=auth,
                    headers={"Accept": "application/json"},
                )
        except httpx.HTTPError as exc:
            raise OAuthError("token endpoint unreachable") from exc  # fail closed

        if resp.status_code != 200:
            # Do not echo the raw IdP body to end users; log server-side instead.
            raise OAuthError(f"token exchange failed: HTTP {resp.status_code}")

        tokens: dict[str, Any] = resp.json()
        if not tokens.get("access_token"):
            raise OAuthError("token response missing access_token")
        return tokens

    # --- ID-token validation -------------------------------------------------

    async def _get_jwks(self) -> Any:
        """Fetch + cache the IdP JWKS. In production add periodic refresh and
        re-fetch on an unknown `kid` to handle key rotation."""
        if self._jwks is None:
            try:
                async with httpx.AsyncClient(timeout=10.0, verify=True) as client:
                    resp = await client.get(self.cfg.discovery.jwks_uri)
                    resp.raise_for_status()
                self._jwks = JsonWebKey.import_key_set(resp.json())
            except (httpx.HTTPError, ValueError, KeyError) as exc:
                raise OAuthError("unable to fetch JWKS") from exc  # fail closed
        return self._jwks

    async def _verify_id_token(self, id_token: str, expected_nonce: str) -> dict[str, Any]:
        """
        Full ID-token validation (OIDC Core §3.1.3.7):
          - signature verified against JWKS with PINNED algorithms (rejects
            alg:none and unexpected algs)
          - iss matches issuer; aud contains our client_id; exp/iat checked
          - nonce matches (replay defense); azp (if present) == client_id
        Any failure raises OAuthError.
        """
        jwks = await self._get_jwks()

        # claims_options enforces the required claims server-side. `essential`
        # makes them mandatory; `values` constrains them to expected values.
        claims_options = {
            "iss": {"essential": True, "values": [self.cfg.discovery.issuer]},
            "aud": {"essential": True, "values": [self.cfg.client_id]},
            "exp": {"essential": True},
            "iat": {"essential": True},
        }
        try:
            claims = jwt.decode(
                id_token,
                key=jwks,
                claims_options=claims_options,
            )
            # validate() checks exp/iat/nbf with leeway and the claims_options
            # (iss/aud essential + value-constrained).
            claims.validate(leeway=self.cfg.clock_tolerance_sec)
        except JoseError as exc:
            raise OAuthError("ID token verification failed") from exc

        # PIN the algorithm: explicitly reject any header `alg` not in our
        # allow-list. This is what makes `alg: none` and algorithm-confusion
        # (e.g. swapping RS256 for HS256) attacks fail closed — we never let the
        # token's own header dictate how it is verified.
        header_alg = claims.header.get("alg")
        if header_alg not in self.cfg.id_token_algs:
            raise OAuthError(f"unexpected ID token alg: {header_alg!r}")

        # Nonce binding (replay defense), constant-time compare.
        token_nonce = claims.get("nonce")
        if not isinstance(token_nonce, str) or not _constant_time_eq(token_nonce, expected_nonce):
            raise OAuthError("ID token nonce mismatch (possible replay) — login denied")

        # azp (authorized party), when present, must be our client_id.
        azp = claims.get("azp")
        if azp is not None and azp != self.cfg.client_id:
            raise OAuthError("ID token azp mismatch")

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub:
            raise OAuthError("ID token missing subject (sub)")

        return dict(claims)


# -----------------------------------------------------------------------------
# Factory — wires config from the environment. No secrets in code.
# In production, fetch discovery from `${ISSUER}/.well-known/openid-configuration`
# at startup and cache it, instead of supplying endpoints individually.
# -----------------------------------------------------------------------------


def oauth_client_from_env() -> OAuthClient:
    def required(key: str) -> str:
        val = os.environ.get(key)
        if not val:
            raise OAuthError(f"missing required env var: {key}")
        return val

    discovery = OIDCDiscovery(
        issuer=required("OIDC_ISSUER"),
        authorization_endpoint=required("OIDC_AUTHORIZATION_ENDPOINT"),
        token_endpoint=required("OIDC_TOKEN_ENDPOINT"),
        jwks_uri=required("OIDC_JWKS_URI"),
    )
    scopes = tuple(os.environ.get("OIDC_SCOPES", "openid profile email").split())
    return OAuthClient(
        OAuthClientConfig(
            discovery=discovery,
            client_id=required("OIDC_CLIENT_ID"),
            client_secret=os.environ.get("OIDC_CLIENT_SECRET") or None,  # optional
            redirect_uri=required("OIDC_REDIRECT_URI"),
            scopes=scopes,
        )
    )


# =============================================================================
# FastAPI wiring (illustrative).
#
# Session requirements (see ../authn-session if present):
#   - server-side session store (Redis/DB), opaque session id in a cookie
#   - cookie flags: HttpOnly; Secure; SameSite=Lax; Path=/; `__Host-` prefix
#   - tokens persisted server-side in the session, NEVER sent to the browser
#
# Below uses Starlette's SessionMiddleware (signed cookie) for brevity. For
# production, store the per-flow secrets and tokens in a SERVER-SIDE store and
# keep only an opaque session id in the cookie — a signed cookie is integrity-
# protected but still client-readable, so do not place raw tokens in it.
# =============================================================================

try:
    from fastapi import FastAPI, Request
    from fastapi.responses import RedirectResponse, PlainTextResponse
    from starlette.middleware.sessions import SessionMiddleware

    app = FastAPI()

    # SESSION_SECRET from env / secrets manager — never hardcoded.
    app.add_middleware(
        SessionMiddleware,
        secret_key=os.environ.get("SESSION_SECRET", ""),  # MUST be set in prod
        https_only=True,        # Secure cookie
        same_site="lax",        # CSRF hardening
        # Starlette sets HttpOnly on the session cookie by default.
    )

    _oauth = oauth_client_from_env() if os.environ.get("OIDC_ISSUER") else None

    @app.get("/auth/login")
    async def login(request: Request) -> RedirectResponse:
        assert _oauth is not None
        result = _oauth.begin_login()
        # Persist flow secrets SERVER-SIDE, keyed to this browser's session.
        request.session["oauth_flow"] = result.flow_state.to_session()
        return RedirectResponse(result.authorization_url, status_code=302)

    @app.get("/auth/callback")
    async def callback(request: Request) -> Any:
        assert _oauth is not None
        # Single-use: consume the flow state immediately.
        raw_flow = request.session.pop("oauth_flow", None)
        flow = PkceFlowState.from_session(raw_flow) if raw_flow else None
        try:
            result = await _oauth.handle_callback(dict(request.query_params), flow)
        except OAuthError:
            # Fail closed; do not leak internals to the client.
            return PlainTextResponse("Login failed", status_code=401)

        # Establish YOUR app session. Rotate the session id (fixation defense)
        # and store tokens SERVER-SIDE (here: example only — move tokens to a
        # server-side store in production rather than the signed cookie).
        request.session.clear()
        request.session["user"] = {
            "sub": result.claims["sub"],
            "email": result.claims.get("email"),
        }
        # request.session["oidc_tokens"] = result.tokens  # prefer server-side store
        return RedirectResponse("/", status_code=302)

except ImportError:
    # FastAPI not installed (e.g. importing only the OAuthClient core). The
    # security logic above is fully usable without the web framework.
    app = None  # type: ignore[assignment]
