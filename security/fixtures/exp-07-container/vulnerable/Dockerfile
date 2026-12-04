# EXP-07 VULNERABLE (controlled fixture, never built or deployed): container-hardening
# anti-patterns for IaC/config scanning. Fixed version: ../fixed/Dockerfile (= backend/Dockerfile).
# Mutable "latest" base image with a full OS (shell, package manager).
FROM debian:latest
# Remote ADD: unverified download straight into the image.
ADD https://example.invalid/ifms-backend.tar.gz /opt/ifms/
RUN apt-get update && apt-get install -y curl
# Placeholder credential baked into the image layer (not a real secret).
ENV DATABASE_URL=postgres://ifms:changeme@postgres:5432/ifms
# SSH port exposed; no USER instruction -> the process runs as root; no HEALTHCHECK.
EXPOSE 22 50051
CMD /opt/ifms/ifms-backend
