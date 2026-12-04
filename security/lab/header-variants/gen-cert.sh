#!/usr/bin/env bash
# Generates a throwaway self-signed certificate for the localhost research lab (127.0.0.1:8443)
# into the docker volume "ifms_lab_tls". The key never touches the repository working tree.
# Valid 30 days; regenerate with --force. Lab only — never use for anything else.
set -euo pipefail
docker() { MSYS_NO_PATHCONV=1 command docker "$@"; }

IMAGE="alpine:3.20"
if docker volume inspect ifms_lab_tls >/dev/null 2>&1 && [ "${1:-}" != "--force" ]; then
  echo "volume ifms_lab_tls already exists (use --force to regenerate)"
  exit 0
fi
docker volume create ifms_lab_tls >/dev/null
docker run --rm -v ifms_lab_tls:/certs "$IMAGE" sh -euc '
  apk add --no-cache openssl >/dev/null
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,DNS:host.docker.internal,IP:127.0.0.1" \
    -keyout /certs/lab.key -out /certs/lab.crt 2>/dev/null
  chmod 644 /certs/lab.crt /certs/lab.key
  openssl x509 -in /certs/lab.crt -noout -subject -enddate -fingerprint -sha256
'
