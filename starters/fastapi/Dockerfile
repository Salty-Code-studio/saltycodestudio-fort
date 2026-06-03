# syntax=docker/dockerfile:1
# -----------------------------------------------------------------------------
# Hardened, minimal, multi-stage image. Runs as a NON-ROOT user.
# Security philosophy: least privilege, minimal attack surface, reproducible.
# OWASP refs: A05:2021 Security Misconfiguration, A06:2021 Vulnerable Components.
# -----------------------------------------------------------------------------

# ---- Builder: install deps into an isolated virtualenv ----
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Build tools needed only to compile wheels (argon2-cffi). Not shipped in final.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt ./
# For production, replace with a hash-pinned lockfile and `--require-hashes`.
RUN pip install --no-cache-dir -r requirements.txt

# ---- Runtime: copy only the venv + app; no compilers, no shell tools ----
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

# Create an unprivileged user/group. App never runs as root.
RUN groupadd --system --gid 10001 fort \
    && useradd --system --uid 10001 --gid fort --no-create-home --home /app fort

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=fort:fort app ./app

# Drop privileges.
USER 10001:10001

EXPOSE 8000

# Container-native healthcheck hits the unauthenticated liveness endpoint.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status==200 else 1)"]

# Bind to all interfaces INSIDE the container only; expose deliberately at runtime.
# --proxy-headers + --forwarded-allow-ips should be set when behind a trusted LB.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
