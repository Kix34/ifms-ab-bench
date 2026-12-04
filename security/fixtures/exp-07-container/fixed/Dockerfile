# syntax=docker/dockerfile:1
# Build context: repository root (needs ../proto). See docker-compose.yml.

FROM rust:1.98-slim-bookworm AS build
WORKDIR /src
ENV IFMS_PROTO_DIR=/src/proto
# Cargo features. EMPTY for the production image. The vulnerable lab sets
# CARGO_FEATURES=vuln-lab (docker-compose.lab.yml) — never use that for production.
ARG CARGO_FEATURES=""
COPY proto ./proto
COPY backend ./backend
WORKDIR /src/backend
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/backend/target \
    cargo build --release --locked ${CARGO_FEATURES:+--features "$CARGO_FEATURES"} \
    && mkdir -p /out/uploads \
    && cp target/release/ifms-backend target/release/seed /out/

# Distroless: no shell or package manager, runs as non-root (uid 65532).
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/ifms-backend /usr/local/bin/ifms-backend
COPY --from=build /out/seed /usr/local/bin/seed
# Upload storage: mount point of a named volume (a new volume inherits this ownership).
COPY --from=build --chown=65532:65532 /out/uploads /data/uploads
USER nonroot:nonroot
EXPOSE 50051
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD ["/usr/local/bin/ifms-backend", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/ifms-backend"]
