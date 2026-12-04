#!/usr/bin/env bash
# Shared settings for security scripts (pinned tool versions = reproducible experiments).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SEMGREP_IMAGE="semgrep/semgrep:1.185.0"
GITLEAKS_IMAGE="zricethezav/gitleaks:v8.30.1"
DEPCHECK_IMAGE="owasp/dependency-check:13.0.0"
ZAP_IMAGE="ghcr.io/zaproxy/zaproxy:2.17.0"
NUCLEI_IMAGE="projectdiscovery/nuclei:v3.4.10"
TRIVY_IMAGE="aquasec/trivy:0.76.2"

# Git Bash on Windows rewrites "/path" arguments of native programs. Disable that ONLY for
# docker (container paths); git/node/pnpm need the normal conversion.
docker() { MSYS_NO_PATHCONV=1 command docker "$@"; }

# Docker-friendly absolute path of the repository (Windows: D:/..., Linux: /...).
if command -v cygpath >/dev/null 2>&1; then
  ROOT_DOCKER="$(cygpath -m "$ROOT")"
else
  ROOT_DOCKER="$ROOT"
fi

utc_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# report_dir <label> <tool> -> creates and prints security/reports/<label>/<tool>
report_dir() {
  local dir="$ROOT/security/reports/$1/$2"
  mkdir -p "$dir"
  # Scanner containers run as non-root users with other UIDs (e.g. zap, dependencycheck):
  # make the report directory writable for them (matters on Linux runners).
  chmod 777 "$dir"
  echo "$dir"
}

# Writes a small metadata file next to each report (tool version, time, commit, target).
write_meta() {
  local dir="$1" tool="$2" target="$3" exit_code="$4" started="$5"
  cat > "$dir/run-metadata.txt" <<EOF
tool=$tool
target=$target
started_utc=$started
finished_utc=$(utc_now)
exit_code=$exit_code
git_commit=$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)
git_dirty=$( [ -n "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ] && echo yes || echo no )
EOF
}
