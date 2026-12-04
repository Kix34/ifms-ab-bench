#!/usr/bin/env bash
# SCA: OWASP Dependency-Check 13.0.0.
#   security/scripts/run-dependency-check.sh <report-label> [scan-path ...]
# Default scan path: repository root (committable files only; fixtures excluded).
# NVD data is kept in the docker volume "ifms_dc_data" (first download takes ~40 min).
# If NVD_API_KEY is set (environment or .env) the data is updated incrementally first.
# Exit code: 0 = no unsuppressed finding with CVSS >= 7.0 (high + critical block; see triage policy).
source "$(dirname "$0")/lib.sh"

label="${1:?report label}"; shift || true
targets=("$@"); [ ${#targets[@]} -eq 0 ] && targets=(".")
out="$(report_dir "$label" dependency-check)"
out_docker="$out"; command -v cygpath >/dev/null 2>&1 && out_docker="$(cygpath -m "$out")"
started="$(utc_now)"

key="${NVD_API_KEY:-}"
[ -z "$key" ] && [ -f "$ROOT/.env" ] && key="$(grep '^NVD_API_KEY=' "$ROOT/.env" | cut -d= -f2- | tr -d '\r' || true)"
update_args="--noupdate"; [ -n "$key" ] && update_args="--nvdApiKey $key --nvdApiDelay 1000"

# NVD data location: DC_DATA_DIR (bind mount, used with the CI cache) or docker volume ifms_dc_data.
dc_data="ifms_dc_data"
if [ -n "${DC_DATA_DIR:-}" ]; then
  # Recursive: actions/cache restores the files as the runner user (uid 1001, mode 644), while
  # the container runs as uid 1000; without write access H2 opens the database read-only and
  # every NVD update record fails ("Failed to process CVE-…", exit 14).
  mkdir -p "$DC_DATA_DIR" && chmod -R a+rwX "$DC_DATA_DIR"
  dc_data="$DC_DATA_DIR"
  command -v cygpath >/dev/null 2>&1 && dc_data="$(cygpath -m "$DC_DATA_DIR")"
fi

scan_args=""
for t in "${targets[@]}"; do scan_args="$scan_args --scan /tmp/src/$t"; done

set +e
(cd "$ROOT" && git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf -) |
  docker run --rm -i \
    -v "$dc_data:/usr/share/dependency-check/data" \
    -v "$out_docker:/out" \
    --entrypoint sh "$DEPCHECK_IMAGE" -c "
      mkdir -p /tmp/src && tar -xf - -C /tmp/src &&
      for lock in \$(find /tmp/src -name package-lock.json -not -path '*/node_modules/*' -not -path '*/security/fixtures/*'); do
        (cd \"\$(dirname \"\$lock\")\" && npm ci --ignore-scripts --no-audit --no-fund --silent) || exit 3;
      done &&
      /usr/share/dependency-check/bin/dependency-check.sh \
        --project IFMS $scan_args \
        --exclude '**/security/fixtures/**' --exclude '**/node_modules/**' \
        --suppression /tmp/src/security/dependency-check/suppressions.xml \
        --disableOssIndex \
        --failOnCVSS 7 \
        --format HTML --format JSON --prettyPrint \
        --out /out $update_args" > "$out/console.log" 2>&1
code=$?
set -e
# Never keep the API key in logs.
[ -n "$key" ] && sed -i "s/$key/***/g" "$out/console.log"
write_meta "$out" "dependency-check 13.0.0" "${targets[*]}" "$code" "$started"
grep -E "Analysis Complete|One or more dependencies|ERROR|failBuildOnCVSS|exceeds" "$out/console.log" | head -10 || true
echo "report: ${out#"$ROOT"/} (exit $code)"
exit $code
