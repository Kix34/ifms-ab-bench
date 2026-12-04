#!/usr/bin/env bash
# SCA (frontend): pnpm audit against frontend/pnpm-lock.yaml (GitHub Advisory data via the npm registry).
# Gate: production dependencies with severity >= high. Dev-only tooling is reported, not gated.
#   security/scripts/run-pnpm-audit.sh <report-label>
source "$(dirname "$0")/lib.sh"

label="${1:?report label}"
out="$(report_dir "$label" pnpm-audit)"
started="$(utc_now)"
pnpm_cmd=(pnpm); command -v pnpm >/dev/null 2>&1 || pnpm_cmd=(corepack pnpm)

set +e
(cd "$ROOT/frontend" && "${pnpm_cmd[@]}" audit --json > "$out/pnpm-audit-all.json" 2>/dev/null)
(cd "$ROOT/frontend" && "${pnpm_cmd[@]}" audit > "$out/pnpm-audit-all.txt" 2>&1)
(cd "$ROOT/frontend" && "${pnpm_cmd[@]}" audit --prod --audit-level high > "$out/pnpm-audit-prod-gate.txt" 2>&1)
code=$?
set -e
write_meta "$out" "pnpm $("${pnpm_cmd[@]}" --version 2>/dev/null) audit" "frontend/pnpm-lock.yaml (gate: --prod --audit-level high)" "$code" "$started"
tail -n 3 "$out/pnpm-audit-all.txt" || true
echo "gate (prod, >= high): $(tail -n 1 "$out/pnpm-audit-prod-gate.txt")"
echo "report: ${out#"$ROOT"/} (exit $code)"
exit $code
