#!/usr/bin/env bash
# Runs ALL security checks once and writes a summary with timestamps.
# Used for condition A ("deferred security testing": everything at the end of the cycle)
# and for before/after snapshots.
#   security/scripts/run-all.sh <report-label> [--skip-dast]
# Continues after failures; the summary records each tool's exit code and duration.
source "$(dirname "$0")/lib.sh"

label="${1:?report label, e.g. before or after}"
skip_dast="${2:-}"
dir="$ROOT/security/reports/$label"
mkdir -p "$dir"
summary="$dir/summary.md"
S="$ROOT/security/scripts"

{
  echo "# Security run: $label"
  echo
  echo "- started (UTC): $(utc_now)"
  echo "- git commit: $(git -C "$ROOT" rev-parse HEAD) (dirty: $( [ -n "$(git -C "$ROOT" status --porcelain)" ] && echo yes || echo no))"
  echo "- staged experiments: $(ls "$ROOT/security/experiments" 2>/dev/null | grep -v README || true)"
  echo
  echo "| Tool | Category | Exit | Result | Started (UTC) | Finished (UTC) |"
  echo "|---|---|---|---|---|---|"
} > "$summary"

run() {
  local name="$1" category="$2"; shift 2
  local s e code
  s="$(utc_now)"
  set +e; "$@" > "$dir/$name.console.txt" 2>&1; code=$?; set -e
  e="$(utc_now)"
  local result="pass"; [ "$code" -ne 0 ] && result="FINDINGS/FAIL"
  echo "| $name | $category | $code | $result | $s | $e |" >> "$summary"
  echo "$name: exit $code"
}

run semgrep "SAST" "$S/run-semgrep.sh" "$label"
run gitleaks-worktree "Secret scanning (working tree)" "$S/run-gitleaks.sh" "$label" worktree
run gitleaks-history "Secret scanning (git history)" "$S/run-gitleaks.sh" "$label" history
run dependency-check "SCA" "$S/run-dependency-check.sh" "$label"
run cargo-audit "SCA (Rust)" "$S/run-cargo-audit.sh" "$label"
run pnpm-audit "SCA (frontend)" "$S/run-pnpm-audit.sh" "$label"
run trivy-config "Container / IaC (Dockerfiles)" "$S/run-trivy.sh" "$label" config
if [ "$skip_dast" != "--skip-dast" ]; then
  run zap-baseline "DAST (passive)" "$S/run-zap-baseline.sh" "$label"
fi
echo >> "$summary"
echo "- finished (UTC): $(utc_now)" >> "$summary"
echo "summary: ${summary#"$ROOT"/}"
cat "$summary"
