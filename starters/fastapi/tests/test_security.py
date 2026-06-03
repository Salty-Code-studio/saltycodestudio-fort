"""Behavioral security tests: auth, authz/ownership, CSRF, headers, errors."""

from __future__ import annotations

from app.api.deps import CSRF_COOKIE_NAME, SESSION_COOKIE_NAME

EMAIL_A = "alice@example.com"
EMAIL_B = "bob@example.com"
PASSWORD = "correct-horse-battery-staple"


def _register(client, email):
    return client.post("/auth/register", json={"email": email, "password": PASSWORD})


def _login_jwt(client, email):
    r = client.post("/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def test_health_ok(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_security_headers_present(client):
    r = client.get("/health")
    assert r.headers.get("content-security-policy")
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("x-frame-options") == "DENY"
    assert r.headers.get("x-correlation-id")


def test_register_and_me_via_jwt(client):
    assert _register(client, EMAIL_A).status_code == 201
    token = _login_jwt(client, EMAIL_A)
    r = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["email"] == EMAIL_A


def test_wrong_password_is_generic_401(client):
    _register(client, EMAIL_A)
    r = client.post("/auth/login", json={"email": EMAIL_A, "password": "wrong-password-xx"})
    assert r.status_code == 401
    assert r.json()["error"]["message"] == "invalid credentials"


def test_unknown_user_same_generic_401(client):
    r = client.post("/auth/login", json={"email": "nobody@example.com", "password": PASSWORD})
    assert r.status_code == 401
    assert r.json()["error"]["message"] == "invalid credentials"


def test_protected_route_requires_auth(client):
    assert client.get("/notes").status_code == 401


def test_refresh_token_cannot_be_used_as_access(client):
    _register(client, EMAIL_A)
    r = client.post("/auth/login", json={"email": EMAIL_A, "password": PASSWORD})
    refresh = r.json()["refresh_token"]
    # Using a refresh token as a bearer access token must fail.
    bad = client.get("/notes", headers={"Authorization": f"Bearer {refresh}"})
    assert bad.status_code == 401


def test_ownership_isolation_idor(client):
    _register(client, EMAIL_A)
    _register(client, EMAIL_B)
    token_a = _login_jwt(client, EMAIL_A)
    token_b = _login_jwt(client, EMAIL_B)

    created = client.post(
        "/notes",
        json={"title": "secret", "body": "alice only"},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert created.status_code == 201
    note_id = created.json()["id"]

    # Bob must NOT be able to read Alice's note -> 404 (existence hidden).
    r = client.get(f"/notes/{note_id}", headers={"Authorization": f"Bearer {token_b}"})
    assert r.status_code == 404

    # Bob's note list must be empty.
    assert client.get("/notes", headers={"Authorization": f"Bearer {token_b}"}).json() == []


def test_input_validation_rejects_bad_payload(client):
    _register(client, EMAIL_A)
    token = _login_jwt(client, EMAIL_A)
    # Extra field forbidden + missing title -> 422.
    r = client.post(
        "/notes",
        json={"title": "", "evil": "x"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 422


def test_weak_password_rejected_on_register(client):
    r = client.post("/auth/register", json={"email": EMAIL_A, "password": "short"})
    assert r.status_code == 422


def test_session_cookie_flow_and_csrf(client):
    _register(client, EMAIL_A)
    login = client.post("/auth/session/login", json={"email": EMAIL_A, "password": PASSWORD})
    assert login.status_code == 200
    # Cookies were set.
    assert SESSION_COOKIE_NAME in client.cookies
    assert CSRF_COOKIE_NAME in client.cookies
    csrf = client.cookies[CSRF_COOKIE_NAME]

    # Reading is allowed via session cookie without CSRF.
    assert client.get("/notes").status_code == 200

    # State change WITHOUT CSRF header must be rejected (403).
    no_csrf = client.post("/notes", json={"title": "x", "body": ""})
    assert no_csrf.status_code == 403

    # State change WITH valid CSRF header succeeds.
    with_csrf = client.post(
        "/notes",
        json={"title": "ok", "body": ""},
        headers={"X-CSRF-Token": csrf},
    )
    assert with_csrf.status_code == 201


def test_csrf_token_is_session_bound(client):
    # Two separate session logins -> two CSRF tokens. A token minted for one
    # session must NOT authorize a state change for another (no global token).
    _register(client, EMAIL_A)
    _register(client, EMAIL_B)

    client.post("/auth/session/login", json={"email": EMAIL_A, "password": PASSWORD})
    csrf_a = client.cookies[CSRF_COOKIE_NAME]

    # Switch the same client to user B's session (overwrites cookies).
    client.post("/auth/session/login", json={"email": EMAIL_B, "password": PASSWORD})

    # Replay A's CSRF token against B's session -> must be rejected (403).
    client.cookies.set(CSRF_COOKIE_NAME, csrf_a)
    replay = client.post(
        "/notes", json={"title": "x", "body": ""}, headers={"X-CSRF-Token": csrf_a}
    )
    assert replay.status_code == 403


def test_auth_routes_expose_rate_limit_headers(client):
    # Regression: the JWT auth routes must carry slowapi's X-RateLimit-* headers.
    # If the `response: Response` param is missing, slowapi raises and the route
    # 500s instead — silently disabling brute-force protection.
    _register(client, EMAIL_A)
    r = client.post("/auth/login", json={"email": EMAIL_A, "password": PASSWORD})
    assert r.status_code == 200
    assert r.headers.get("x-ratelimit-limit") is not None


def test_error_handler_hides_internals(client):
    # 404 on a non-existent route should be generic JSON, no stack trace.
    r = client.get("/does-not-exist")
    assert r.status_code == 404
    body = r.json()
    assert "error" in body
    assert "traceback" not in r.text.lower()
