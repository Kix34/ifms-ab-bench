#!/usr/bin/env bash
# Secret scanning: Gitleaks.
#   security/scripts/run-gitleaks.sh <report-label> worktree   # files git could commit (tracked + untracked, NOT git-ignored)
#   security/scripts/run-gitleaks.sh <report-label> history    # every commit in git history
# Working-tree and history scans answer different questions: removing a secret from the
# newest files does NOT remove it from earlier commits. Exit code 1 = leaks found.
source "$(dirname "$0")/lib.sh"

label="${1:?report label}"
mode="${2:?worktree | history}"
out="$(report_dir "$label" "gitleaks-$mode")"
started="$(utc_now)"
rel_out="${out#"$ROOT"/}"

set +e
case "$mode" in
  worktree)
    # Copy only committable files, so git-ignored local secrets (.env) are excluded by design.
    tmp="$(mktemp -d)"
    (cd "$ROOT" && git ls-files -z --cached --others --exclude-standard | while IFS= read -r -d '' f; do
       [ -f "$f" ] && mkdir -p "$tmp/$(dirname "$f")" && cp "$f" "$tmp/$f"; done)
    tmp_docker="$tmp"; command -v cygpath >/dev/null 2>&1 && tmp_docker="$(cygpath -m "$tmp")"
    docker run --rm -v "$tmp_docker:/scan" -v "$ROOT_DOCKER:/repo" "$GITLEAKS_IMAGE" \
      dir /scan --config /repo/.gitleaks.toml --no-banner --redact -v \
      --report-format json --report-path "/repo/$rel_out/gitleaks.json" > "$out/console.log" 2>&1
    code=$?
    rm -rf "$tmp"
    ;;
  history)
    docker run --rm -v "$ROOT_DOCKER:/repo" -w /repo "$GITLEAKS_IMAGE" \
      git /repo --config /repo/.gitleaks.toml --no-banner --redact -v \
      --report-format json --report-path "/repo/$rel_out/gitleaks.json" > "$out/console.log" 2>&1
    code=$?
    ;;
  *) echo "mode must be worktree | history" >&2; exit 2 ;;
esac
set -e
write_meta "$out" "gitleaks v8.30.1 ($mode)" "$mode" "$code" "$started"
grep -E "RuleID|File:|leaks found|no leaks" "$out/console.log" || true
echo "report: $rel_out (exit $code)"
exit $code
