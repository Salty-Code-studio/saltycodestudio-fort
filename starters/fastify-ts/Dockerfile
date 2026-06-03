# =============================================================================
# Multi-stage, minimal, NON-ROOT image.
# Security goals: least privilege (non-root, read-only-friendly), small attack
# surface (slim base, prod-only deps), no secrets baked in (use runtime env).
# =============================================================================

# ---- Stage 1: build ---------------------------------------------------------
FROM node:22-bookworm-slim AS build
WORKDIR /app

# Install deps with a clean, reproducible install (needs dev deps to compile TS).
COPY package.json package-lock.json* ./
RUN npm ci

COPY tsconfig.json ./
COPY src ./src
RUN npm run build

# Strip dev dependencies for the runtime layer.
RUN npm prune --omit=dev

# ---- Stage 2: runtime -------------------------------------------------------
FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production
# Bind to all interfaces inside the container (the host/orchestrator maps it).
ENV HOST=0.0.0.0
ENV PORT=3000
WORKDIR /app

# Drop privileges: run as the built-in unprivileged `node` user (uid 1000).
# Copy only what runtime needs: compiled JS + pruned node_modules + manifest.
COPY --chown=node:node --from=build /app/node_modules ./node_modules
COPY --chown=node:node --from=build /app/dist ./dist
COPY --chown=node:node package.json ./

USER node

EXPOSE 3000

# Container-level liveness probe hitting the unauthenticated /health route.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+ (process.env.PORT||3000) +'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

# Use the node binary directly (no shell) so SIGTERM reaches the process for
# graceful shutdown (PID 1 signal handling).
CMD ["node", "dist/server.js"]
