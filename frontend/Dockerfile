# syntax=docker/dockerfile:1
# Build context: repository root.

FROM node:25-alpine AS build
WORKDIR /app/frontend
RUN corepack enable
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile
COPY frontend ./
RUN pnpm build

# Unprivileged nginx: runs as non-root on port 8080.
FROM nginxinc/nginx-unprivileged:1.31-alpine
# Pull the Alpine security fixes published after the base image was built (Trivy image scan).
USER root
RUN apk upgrade --no-cache
COPY frontend/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/frontend/dist /usr/share/nginx/html
# The base image already runs as nginx (uid 101); declared explicitly (Trivy DS-0002).
USER 101
EXPOSE 8080
# Trivy DS-0026. Port 8080 = app stands; 8443 = research TLS variant (security/lab/header-variants).
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \
    CMD ["sh", "-c", "curl -fsS -o /dev/null http://127.0.0.1:8080/ || curl -kfsS -o /dev/null https://127.0.0.1:8443/"]
