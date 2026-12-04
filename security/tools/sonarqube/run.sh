#!/usr/bin/env bash
# SonarQube Community as a second SAST tool (section 3.3): analyses the Rust backend
# (incl. the vulnerable lab code with EXP-01) and the TypeScript frontend, then compares the
# result with Semgrep. SonarQube's Rust issues come from native rules plus an imported Clippy
# report; Clippy has no SQL-injection rule, so EXP-01 is expected NOT to be detected.
#
#   security/tools/sonarqube/run.sh [report-dir]
#
# Needs: Docker, a Rust toolchain on the host (for the Clippy report), Node. Pinned versions:
# SonarQube Community 26.5 (last line with Rust is 26.10; removed in 26.11), SonarScanner 11.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT="${1:-$ROOT/security/reports/sonarqube}"
SONAR_IMAGE="sonarqube:26.5.0.122743-community"
SCANNER_IMAGE="sonarsource/sonar-scanner-cli:11"
B="http://127.0.0.1:9000"
mkdir -p "$OUT"
dpath() { command -v cygpath >/dev/null 2>&1 && cygpath -m "$1" || echo "$1"; }

echo "== 1/5 SonarQube server =="
if ! curl -s "$B/api/system/status" | grep -q '"status":"UP"'; then
  docker rm -f ifms-sonar >/dev/null 2>&1 || true
  docker volume create ifms-sonar-data >/dev/null; docker volume create ifms-sonar-logs >/dev/null
  docker run -d --name ifms-sonar -p 127.0.0.1:9000:9000 -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true \
    -v ifms-sonar-data:/opt/sonarqube/data -v ifms-sonar-logs:/opt/sonarqube/logs "$SONAR_IMAGE" >/dev/null
  echo "   waiting for startup..."
  for _ in $(seq 1 72); do curl -s "$B/api/system/status" | grep -q '"status":"UP"' && break; sleep 5; done
fi
curl -s "$B/api/system/status"; echo

echo "== 2/5 token =="
# First run: the image's default admin password must be changed before issuing a token.
# SONAR_DEFAULT_PW is the published default of a fresh local container, not a secret (triage T-19).
DEFAULT_PW="${SONAR_DEFAULT_PW:-admin}"
PW="${SONAR_ADMIN_PW:-$DEFAULT_PW}"
if curl -s -u "admin:$DEFAULT_PW" "$B/api/authentication/validate" | grep -q '"valid":true'; then
  PW="Ifms-Sonar-$(date +%s)"
  curl -s -u "admin:$DEFAULT_PW" -X POST "$B/api/users/change_password" \
    --data-urlencode "login=admin" --data-urlencode "previousPassword=$DEFAULT_PW" \
    --data-urlencode "password=$PW" -o /dev/null
  echo "   admin password changed (kept out of the repo)"
fi
TOKEN="$(curl -s -u admin:"$PW" -X POST "$B/api/user_tokens/generate" \
  --data-urlencode "name=ifms-$(date +%s)" --data-urlencode "type=GLOBAL_ANALYSIS_TOKEN" |
  node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>process.stdout.write(JSON.parse(s).token||""))')"
[ -n "$TOKEN" ] || { echo "no token (set SONAR_ADMIN_PW to the current admin password)"; exit 1; }

echo "== 3/5 Clippy reports (SonarQube's Rust issues come from Clippy) =="
( cd "$ROOT/backend"
  cargo clippy --all-targets --message-format=json > "$OUT/clippy-prod.json" 2>/dev/null || true
  cargo clean -p ifms-backend >/dev/null 2>&1 || true
  cargo clippy --features vuln-lab --message-format=json > "$OUT/clippy-vuln-lab.json" 2>/dev/null || true )

echo "== 4/5 analyse backend (Rust) and frontend (TypeScript) =="
scan() { # <projectKey> <name> <baseDir> <extra-args...>
  local key="$1" name="$2" base="$3"; shift 3
  MSYS_NO_PATHCONV=1 docker run --rm \
    -e SONAR_HOST_URL="http://host.docker.internal:9000" -e SONAR_TOKEN="$TOKEN" \
    --add-host host.docker.internal:host-gateway -v "$(dpath "$ROOT"):/usr/src" "$SCANNER_IMAGE" \
    -Dsonar.projectKey="$key" -Dsonar.projectName="$name" \
    -Dsonar.projectBaseDir="/usr/src/$base" -Dsonar.scm.disabled=true "$@"
}
scan ifms-backend "IFMS backend (Rust)" backend -Dsonar.sources=src \
  -Dsonar.rust.clippy.reportPaths=/usr/src/security/reports/sonarqube/clippy-vuln-lab.json \
  -Dsonar.rust.clippy.enabled=false
scan ifms-frontend "IFMS frontend (TypeScript)" frontend -Dsonar.sources=src \
  -Dsonar.exclusions="src/gen/**,**/*.test.ts,**/*.test.tsx"

echo "== 5/5 collect issues =="
for _ in $(seq 1 30); do
  q="$(curl -s -u admin:"$PW" "$B/api/ce/activity_status?component=ifms-frontend" |
    node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{const j=JSON.parse(s);process.stdout.write(String((j.pending||0)+(j.inProgress||0)))}catch{process.stdout.write("1")}})')"
  [ "$q" = "0" ] && break; sleep 3
done
for p in ifms-backend ifms-frontend; do
  curl -s -u admin:"$PW" "$B/api/issues/search?componentKeys=$p&ps=500&resolved=false" > "$OUT/issues-$p.json"
  echo "   $p: $(node -e 'console.log(require("'"$OUT"'/issues-'$p'.json").total)') issues"
done
echo "done. See $OUT/summary.md"
