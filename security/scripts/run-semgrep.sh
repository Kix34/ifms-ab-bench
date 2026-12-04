#!/usr/bin/env bash
# SAST: Semgrep with the project rules (.semgrep/rules).
#   security/scripts/run-semgrep.sh <report-label> [target ...]
# Scans the files git could commit (tracked + untracked, not git-ignored), streamed into the
# container as a tar archive (much faster than a Windows bind mount; same file set as CI).
# Default target: whole repository (respecting .semgrepignore). Exit code 1 = blocking findings.
source "$(dirname "$0")/lib.sh"

label="${1:?report label, e.g. before/exp-01}"; shift || true
targets=("$@"); [ ${#targets[@]} -eq 0 ] && targets=(".")
out="$(report_dir "$label" semgrep)"
out_docker="$out"; command -v cygpath >/dev/null 2>&1 && out_docker="$(cygpath -m "$out")"
started="$(utc_now)"

set +e
(cd "$ROOT" && git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf -) |
  docker run --rm -i -v "$out_docker:/out" "$SEMGREP_IMAGE" sh -c '
    mkdir -p /tmp/src && tar -xf - -C /tmp/src && cd /tmp/src &&
    semgrep scan --config .semgrep/rules --metrics off --no-git-ignore --error \
      --json-output /out/semgrep.json --sarif-output /out/semgrep.sarif "$@"' sh "${targets[@]}" \
  > "$out/semgrep.txt" 2>&1
code=$?
set -e
write_meta "$out" "semgrep 1.185.0 (rules: .semgrep/rules)" "${targets[*]}" "$code" "$started"
grep -E "Findings:|Ran [0-9]+ rules" "$out/semgrep.txt" || true
echo "report: ${out#"$ROOT"/} (exit $code)"
exit $code
