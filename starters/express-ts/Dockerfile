# syntax=docker/dockerfile:1.7

# ---------------------------------------------------------------------------
# Hardened multi-stage build. Principles:
#  - Minimal base (alpine), pinned by major version.
#  - Non-root runtime user (least privilege).
#  - Only production deps + compiled output in the final image (small attack
#    surface; no toolchain, no source, no dev deps).
#  - Read-only-friendly: app writes nothing to disk; run with --read-only.
#  - dumb-init as PID 1 for correct signal forwarding (graceful shutdown).
# ---------------------------------------------------------------------------

# ---- Stage 1: build ----
FROM node:20-alpine AS build
WORKDIR /app

# Install deps with a clean, reproducible install using the lockfile.
COPY package.json package-lock.json* ./
# `npm ci` requires a lockfile; fall back to `npm install` if absent on first run.
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi

COPY tsconfig.json ./
COPY src ./src
RUN npm run build

# Strip dev dependencies for the runtime image.
RUN npm prune --omit=dev

# ---- Stage 2: runtime ----
FROM node:20-alpine AS runtime
ENV NODE_ENV=production
WORKDIR /app

# Tini/dumb-init for proper signal handling -> graceful shutdown works.
RUN apk add --no-cache dumb-init

# Copy only what's needed to run. Ownership set to the unprivileged 'node' user
# that ships with the official image (uid 1000).
COPY --from=build --chown=node:node /app/node_modules ./node_modules
COPY --from=build --chown=node:node /app/dist ./dist
COPY --chown=node:node package.json ./

# Drop privileges. Never run as root.
USER node

EXPOSE 3000

# Container healthcheck hits the liveness endpoint.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD node -e "require('http').get('http://127.0.0.1:'+(process.env.PORT||3000)+'/health',r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"

ENTRYPOINT ["dumb-init", "--"]
CMD ["node", "dist/server.js"]
