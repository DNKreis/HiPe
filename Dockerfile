# HiPe image: one Node process serves the API and the web UI.
# Node runs the backend TypeScript sources directly (type stripping): only the web UI is built.
# Build context: the repository root.
#
# The first two stages run on the build machine's platform: they only produce JavaScript and static files (no native
# module), so a multi-platform build does not emulate npm and Vite.

ARG NODE_IMAGE=node:26.15.1-alpine

# --- Web UI ---
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS frontend
WORKDIR /app
COPY package.json package-lock.json ./
COPY backend/package.json backend/package.json
COPY frontend/package.json frontend/package.json
COPY shared/package.json shared/package.json
RUN npm ci --workspace=frontend --workspace=shared --no-audit --no-fund
COPY shared shared
COPY frontend frontend
RUN npm run build --workspace=frontend

# --- Backend production dependencies, from the lockfile ---
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS deps
WORKDIR /app
COPY package.json package-lock.json ./
COPY backend/package.json backend/package.json
COPY frontend/package.json frontend/package.json
COPY shared/package.json shared/package.json
# No install scripts: none is needed, and some only send telemetry.
RUN npm ci --omit=dev --workspace=backend --ignore-scripts --no-audit --no-fund \
 && mkdir -p backend/node_modules shared/node_modules

# --- Runtime ---
FROM ${NODE_IMAGE}
ENV NODE_ENV=production
WORKDIR /app
# Packages npm could not hoist to the root (version conflicts between workspaces) stay next to their workspace.
COPY --from=deps /app/node_modules ./node_modules
COPY --from=deps /app/backend/node_modules ./backend/node_modules
COPY --from=deps /app/shared/node_modules ./shared/node_modules
COPY backend/package.json backend/package.json
COPY backend/src backend/src
COPY shared shared
COPY --from=frontend /app/frontend/dist frontend/dist

USER node
EXPOSE 3000 9102
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD wget -q --spider http://127.0.0.1:${HIPE_PORT:-3000}/health || exit 1
CMD ["node", "backend/src/server.ts"]
