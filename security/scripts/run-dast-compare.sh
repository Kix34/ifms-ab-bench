#!/usr/bin/env bash
# DAST tool-coverage + depth comparison against the SAME deployed IFMS stand.
# Runs three DAST approaches on http://frontend:8080 (network ifms_app):
#   [1] OWASP ZAP Baseline (PASSIVE) via run-zap-baseline.sh -> security/reports/<label>/zap/
#   [2] OWASP ZAP Full scan (ACTIVE: sends attacks)          -> security/reports/<label>/zap-active/
#   [3] Nuclei (template-based)                              -> security/reports/<label>/nuclei/
# Writes security/reports/<label>/dast-comparison.md (finding x tool matrix).
#   security/scripts/run-dast-compare.sh <report-label>
#
# Deployment (including the staged EXP-04 nginx.conf, if present) is done by
# run-zap-baseline.sh, which leaves the frontend container running; the ACTIVE and Nuclei
# scans reuse that same deployment so all three see an identical target.
# This script does NOT modify the CI gate (run-zap-baseline.sh / workflows) or the A/B
# conditions; it is an independent tool-coverage study (not part of the A vs B comparison).
#
# Note on gRPC-Web: the application API is binary (protobuf over gRPC-Web); generic DAST
# cannot deeply fuzz it, so ZAP active / Nuclei exercise mainly the frontend, transport and
# configuration surface. API authz/authn is validated by EXP-05/EXP-06 at the gRPC layer.
source "$(dirname "$0")/lib.sh"

label="${1:?report label, e.g. before/exp-04-dast}"
S="$ROOT/security/scripts"
net="ifms_app"
docker_path() { command -v cygpath >/dev/null 2>&1 && cygpath -m "$1" || echo "$1"; }

# --- [1/3] ZAP Baseline (passive): deploys frontend (staged EXP-04 if present), leaves it up ---
echo "== [1/3] ZAP Baseline (passive) =="
set +e
"$S/run-zap-baseline.sh" "$label"
zap_base_code=$?
set -e
zap_base_dir="$ROOT/security/reports/$label/zap"

# --- [2/3] ZAP Full scan (ACTIVE): attacks the same running frontend ---
echo "== [2/3] ZAP Full scan (ACTIVE) =="
out_active="$(report_dir "$label" zap-active)"
cp "$ROOT/.zap/rules.tsv" "$out_active/rules.tsv"
started="$(utc_now)"
set +e
docker run --rm --network "$net" -v "$(docker_path "$out_active"):/zap/wrk:rw" "$ZAP_IMAGE" \
  zap-full-scan.py -t http://frontend:8080 -c rules.tsv -m 1 -T 5 -I \
  -r zap-report.html -J zap-report.json -w zap-report.md > "$out_active/zap-console.log" 2>&1
zap_active_code=$?
set -e
write_meta "$out_active" "zap 2.17.0 full-scan (ACTIVE)" "http://frontend:8080" "$zap_active_code" "$started"

# --- [3/3] Nuclei (template-based) against the same running frontend ---
echo "== [3/3] Nuclei =="
out_nuclei="$(report_dir "$label" nuclei)"
started="$(utc_now)"
set +e
docker run --rm --network "$net" -v "$(docker_path "$out_nuclei"):/out:rw" "$NUCLEI_IMAGE" \
  -u http://frontend:8080 -t http/misconfiguration/ -nc -stats \
  -je /out/nuclei.json -o /out/nuclei.txt > "$out_nuclei/nuclei-console.log" 2>&1
nuclei_code=$?
set -e
docker run --rm "$NUCLEI_IMAGE" -version > "$out_nuclei/nuclei-version.txt" 2>&1 || true
write_meta "$out_nuclei" "nuclei v3.4.10 (http/misconfiguration)" "http://frontend:8080" "$nuclei_code" "$started"

# --- comparison matrix ---
cmp="$ROOT/security/reports/$label/dast-comparison.md"
DEFECT="x-content-type-options"   # the EXP-04 controlled defect (missing security header)

found_in() { grep -qi "$2" "$1" 2>/dev/null && echo "так" || echo "ні"; }
zap_fail_new() { grep -oE "FAIL-NEW: [0-9]+" "$1" 2>/dev/null | head -1 | grep -oE "[0-9]+" || echo "0"; }
nuclei_count() { [ -f "$1" ] && grep -c . "$1" 2>/dev/null || echo "0"; }

zap_base_defect="$(found_in "$zap_base_dir/zap-report.md" "$DEFECT")"
zap_active_defect="$(found_in "$out_active/zap-report.md" "$DEFECT")"
# Precise check: Nuclei prints the template id http-missing-security-headers:x-content-type-options.
# Match the EXP-04 defect specifically, NOT any security-header finding (e.g. HSTS stays missing
# after the fix and must not count as the EXP-04 defect).
nuclei_defect="$(found_in "$out_nuclei/nuclei.txt" "$DEFECT")"

{
  echo "# Порівняння DAST-інструментів — \`$label\`"
  echo
  echo "- Ціль: http://frontend:8080 (конфігурація nginx — згідно зі staged EXP-04)"
  echo "- Згенеровано (UTC): $(utc_now)"
  echo "- git commit: $(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "- Контрольований дефект EXP-04: відсутній заголовок X-Content-Type-Options"
  echo
  echo "| Інструмент | Режим | Exit | Виявив дефект EXP-04 | Деталі |"
  echo "|---|---|---|---|---|"
  echo "| OWASP ZAP 2.17.0 | baseline (пасивний) | $zap_base_code | $zap_base_defect | FAIL-NEW: $(zap_fail_new "$zap_base_dir/zap-console.log") |"
  echo "| OWASP ZAP 2.17.0 | full-scan (активний) | $zap_active_code | $zap_active_defect | FAIL-NEW: $(zap_fail_new "$out_active/zap-console.log") |"
  echo "| Nuclei v3.4.10 | http/misconfiguration | $nuclei_code | $nuclei_defect | знахідок у звіті: $(nuclei_count "$out_nuclei/nuclei.txt") |"
  echo
  echo "> gRPC-Web (бінарний API) не покривається глибоко жодним інструментом: активний скан"
  echo "> і Nuclei працюють переважно по фронтенду, транспорту та конфігурації. Безпека API"
  echo "> перевіряється тестами EXP-05 (BOLA) та EXP-06 (JWT) на рівні gRPC."
} > "$cmp"

echo
echo "comparison: ${cmp#"$ROOT"/}"
cat "$cmp"
