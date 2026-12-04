#!/usr/bin/env bash
# Runs bench.mjs inside the lab Docker network against backend-lab:50051.
# Restarts backend-lab with the JSON gateway on and the "sqli" flag off, then restores
# the default lab configuration (all flags, JSON gateway off).
#   security/tools/transport-bench/run.sh [out-dir]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT="${1:-$ROOT/security/reports/transport-bench}"
mkdir -p "$OUT"
set -a; . "$ROOT/.env"; set +a
ALL="sqli,bola,jwt,revocation,upload,passwd,pwreuse,lockout,rbac,cors,cookie,mfa-replay,mfa-window"
COMPOSE=(docker compose -f "$ROOT/docker-compose.lab.yml")

restore() {
  IFMS_LAB_JSON_API=0 IFMS_LAB_VULNS="$ALL" "${COMPOSE[@]}" up -d --no-build --wait backend-lab >/dev/null
  echo "lab restored: all flags, JSON gateway off"
}
trap restore EXIT

IFMS_LAB_JSON_API=1 IFMS_LAB_VULNS="${ALL#sqli,}" "${COMPOSE[@]}" up -d --no-build --wait backend-lab >/dev/null
echo "lab: JSON gateway on, sqli off"

MSYS_NO_PATHCONV=1 docker run --rm --network ifms-lab_app \
  -e IFMS_DEMO_PASSWORD="$SEED_DEMO_PASSWORD" -e N="${N:-200}" -e WARMUP="${WARMUP:-20}" -e QUERY="${QUERY:-}" \
  -v "$(cd "$ROOT/security/tools/transport-bench" && pwd -W 2>/dev/null || pwd):/bench:ro" \
  -v "$(cd "$OUT" && pwd -W 2>/dev/null || pwd):/out" \
  node:24-alpine node /bench/bench.mjs /out
