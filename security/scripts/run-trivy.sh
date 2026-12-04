#!/usr/bin/env bash
# Container / IaC security: Trivy (pinned in lib.sh).
#   security/scripts/run-trivy.sh <report-label> config            # real Dockerfiles (backend, frontend) + staged EXP-07 sandbox
#   security/scripts/run-trivy.sh <report-label> fixture <variant> # EXP-07: vulnerable | fixed
#   security/scripts/run-trivy.sh <report-label> image             # built images ifms-backend:local, ifms-frontend:local
# Only the files under test are mounted (no repository walk, fixtures never mixed into the
# real targets). Default Trivy checks; exit code 1 = findings of severity HIGH or CRITICAL.
# The vulnerability DB is cached in the docker volume ifms_trivy_cache.
source "$(dirname "$0")/lib.sh"

label="${1:?report label}"
mode="${2:?config | fixture | image}"
started="$(utc_now)"
cache=(-v ifms_trivy_cache:/root/.cache)
common=(--exit-code 1 --severity HIGH,CRITICAL --format json)
# Documented exceptions (.trivyignore) apply to the real targets only, never to the fixture.
ignore=(-v "$ROOT_DOCKER/.trivyignore:/trivyignore:ro")

set +e
case "$mode" in
  config)
    out="$(report_dir "$label" trivy-config)"
    # Staged EXP-07 sandbox (security/experiments/exp-07-container, see stage-experiment.sh) is
    # scanned like the other experiment sandboxes: a staged insecure Dockerfile fails the gate.
    sandbox=()
    target="backend/Dockerfile frontend/Dockerfile"
    if [ -d "$ROOT/security/experiments/exp-07-container" ]; then
      sandbox=(-v "$ROOT_DOCKER/security/experiments/exp-07-container:/scan/experiments/exp-07-container:ro")
      target="$target security/experiments/exp-07-container"
    fi
    docker run --rm "${cache[@]}" "${ignore[@]}" \
      -v "$ROOT_DOCKER/backend/Dockerfile:/scan/backend/Dockerfile:ro" \
      -v "$ROOT_DOCKER/frontend/Dockerfile:/scan/frontend/Dockerfile:ro" \
      "${sandbox[@]}" \
      "$TRIVY_IMAGE" config "${common[@]}" --ignorefile /trivyignore /scan > "$out/trivy.json" 2> "$out/console.log"
    code=$?
    ;;
  fixture)
    variant="${3:?vulnerable | fixed}"
    out="$(report_dir "$label" "trivy-exp-07-$variant")"
    docker run --rm "${cache[@]}" \
      -v "$ROOT_DOCKER/security/fixtures/exp-07-container/$variant:/scan:ro" \
      "$TRIVY_IMAGE" config "${common[@]}" /scan > "$out/trivy.json" 2> "$out/console.log"
    code=$?
    target="security/fixtures/exp-07-container/$variant"
    ;;
  image)
    out="$(report_dir "$label" trivy-image)"
    code=0
    for img in ifms-backend:local ifms-frontend:local; do
      name="${img%%:*}"
      docker run --rm "${cache[@]}" "${ignore[@]}" -v /var/run/docker.sock:/var/run/docker.sock \
        "$TRIVY_IMAGE" image "${common[@]}" --ignorefile /trivyignore --scanners vuln "$img" > "$out/$name.json" 2>> "$out/console.log"
      c=$?; [ "$c" -ne 0 ] && code=$c
    done
    target="ifms-backend:local ifms-frontend:local"
    ;;
  *) echo "mode must be config | fixture | image" >&2; exit 2 ;;
esac
set -e
write_meta "$out" "trivy ${TRIVY_IMAGE##*:} ($mode)" "$target" "$code" "$started"
# Short summary: one line per finding (id, severity, title) from all JSON reports in $out.
node -e '
const fs = require("fs"), dir = process.argv[1];
let n = 0;
for (const f of fs.readdirSync(dir).filter((x) => x.endsWith(".json"))) {
  const r = JSON.parse(fs.readFileSync(`${dir}/${f}`, "utf8") || "{}");
  for (const res of r.Results ?? []) {
    for (const m of res.Misconfigurations ?? []) { n++; console.log(`${res.Target}: ${m.ID} (${m.Severity}) ${m.Title}`); }
    for (const v of res.Vulnerabilities ?? []) { n++; console.log(`${res.Target}: ${v.VulnerabilityID} (${v.Severity}) ${v.PkgName} ${v.InstalledVersion}`); }
  }
}
console.log(`findings (HIGH/CRITICAL): ${n}`);
' "$out"
echo "report: ${out#"$ROOT"/} (exit $code)"
exit $code
