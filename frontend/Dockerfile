# syntax=docker/dockerfile:1.7
#
# TeamDynamics frontend image (Next.js standalone output).
#
# Build context is the repository root:
#   docker build -f frontend/Dockerfile -t teamdynamics-web \
#     --build-arg NEXT_PUBLIC_API_URL=https://teamdynamics.local .
#
# NEXT_PUBLIC_* values are inlined at build time, so they are build args.
# They are public by definition; never pass a secret here.

# ── Stage 1: install dependencies ──────────────────────────────────────
FROM node:25-alpine AS deps

WORKDIR /app

COPY frontend/package.json frontend/package-lock.json ./

RUN npm ci --no-audit --no-fund

# ── Stage 2: build ─────────────────────────────────────────────────────
FROM node:25-alpine AS builder

WORKDIR /app

ARG NEXT_PUBLIC_API_URL=http://localhost:8000
ARG NEXT_PUBLIC_GOOGLE_CLIENT_ID=""

ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL \
    NEXT_PUBLIC_GOOGLE_CLIENT_ID=$NEXT_PUBLIC_GOOGLE_CLIENT_ID \
    NEXT_TELEMETRY_DISABLED=1

COPY --from=deps /app/node_modules ./node_modules
COPY frontend/ ./

RUN npm run build

# ── Stage 3: runtime ───────────────────────────────────────────────────
FROM node:25-alpine AS runtime

ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0

RUN addgroup --system --gid 10001 nodejs \
    && adduser --system --uid 10001 --ingroup nodejs nextjs \
    && apk add --no-cache curl \
    && rm -rf /usr/local/lib/node_modules/npm \
              /usr/local/lib/node_modules/corepack \
              /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
              /usr/local/bin/yarn /usr/local/bin/yarnpkg /usr/local/bin/pnpm

# The standalone server is started with `node server.js`; npm, npx, corepack
# and the package managers are never used at runtime. Removing them drops the
# bundled npm dependency tree (tar, pacote, sigstore, cross-spawn, ip-address)
# from the shipped image, which is where most of its HIGH findings came from.

WORKDIR /app

# The standalone server bundles only the modules it needs.
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static
COPY --from=builder --chown=nextjs:nodejs /app/public ./public

USER 10001:10001

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT}/" > /dev/null || exit 1

CMD ["node", "server.js"]
