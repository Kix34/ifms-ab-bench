#!/usr/bin/env bash
# DAST: OWASP ZAP 2.17.0 Baseline (spider + PASSIVE scan only, no attacks) against the
# local, isolated Docker Compose deployment of IFMS.
#   security/scripts/run-zap-baseline.sh <report-label>
# If security/experiments/exp-04-misconfig/nginx.conf exists (staged EXP-04 fixture), the
# frontend container is (re)deployed with that configuration; otherwise with the application
# configuration frontend/nginx.conf. Rule levels: .zap/rules.tsv.
# Exit code: 0 = no FAIL rules triggered, 1 = at least one FAIL, 2/3 = warnings/errors (see ZAP docs).
source "$(dirname "$0")/lib.sh"

label="${1:?report label}"
out="$(report_dir "$label" zap)"
out_docker="$out"; command -v cygpath >/dev/null 2>&1 && out_docker="$(cygpath -m "$out")"
started="$(utc_now)"
cd "$ROOT"

[ -f .env ] || { echo ".env missing: run scripts/gen-env.sh first" >&2; exit 2; }

compose=(docker compose -f docker-compose.yml)
staged="security/experiments/exp-04-misconfig/nginx.conf"
if [ -f "$staged" ]; then
  cat > "$out/compose.exp04.yml" <<EOF
services:
  frontend:
    volumes:
      - ./$staged:/etc/nginx/conf.d/default.conf:ro
EOF
  cp "$out/compose.exp04.yml" "$ROOT/.compose.exp04.override.yml"
  compose+=(-f .compose.exp04.override.yml)
  nginx_conf="$staged (EXP-04 staged)"
else
  nginx_conf="frontend/nginx.conf (application)"
fi
echo "deploying with nginx config: $nginx_conf"

"${compose[@]}" up -d --build --force-recreate frontend > "$out/deploy.log" 2>&1
rm -f "$ROOT/.compose.exp04.override.yml"
docker compose --profile tools run --rm seed >> "$out/deploy.log" 2>&1 || true

# Wait until nginx answers.
for _ in $(seq 1 60); do
  docker run --rm --network ifms_app curlimages/curl:8.11.1 -fsS -o /dev/null http://frontend:8080/ 2>/dev/null && break
  sleep 2
done
docker run --rm --network ifms_app curlimages/curl:8.11.1 -sSI http://frontend:8080/ > "$out/response-headers.txt" 2>&1 || true

cp "$ROOT/.zap/rules.tsv" "$out/rules.tsv"
set +e
docker run --rm --network ifms_app -v "$out_docker:/zap/wrk:rw" "$ZAP_IMAGE" \
  zap-baseline.py -t http://frontend:8080 -c rules.tsv -m 1 -I \
  -r zap-report.html -J zap-report.json -w zap-report.md > "$out/zap-console.log" 2>&1
code=$?
set -e
{
  echo "nginx_config=$nginx_conf"
} > "$out/deployment.txt"
write_meta "$out" "zap 2.17.0 baseline (passive)" "http://frontend:8080 ($nginx_conf)" "$code" "$started"
grep -E "^(FAIL|WARN)-NEW|^FAIL-NEW: [0-9]" "$out/zap-console.log" || true
echo "report: ${out#"$ROOT"/} (exit $code)"
exit $code
