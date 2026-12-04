#!/usr/bin/env bash
# Copies the public certificate of the throwaway localhost TLS stands (docker volume ifms_lab_tls)
# to <file>, so that Node clients trust it via NODE_EXTRA_CA_CERTS instead of disabling TLS
# verification. Only the certificate is copied, never the key.
#   bash security/tls/export-ca.sh "$RUNNER_TEMP/ifms-local-ca.crt"
set -euo pipefail
out="${1:?usage: export-ca.sh <file>}"
MSYS_NO_PATHCONV=1 docker run --rm -v ifms_lab_tls:/certs:ro alpine:3.20 cat /certs/lab.crt > "$out"
grep -q "BEGIN CERTIFICATE" "$out" || { echo "no certificate in volume ifms_lab_tls (run gen-cert.sh)" >&2; exit 1; }
echo "certificate -> $out"
