#!/usr/bin/env bash
# SCA (Rust): cargo-audit 0.23.0 against backend/Cargo.lock and the RustSec advisory DB.
# Documented exceptions: backend/.cargo/audit.toml. Exit code 1 = vulnerabilities found.
#   security/scripts/run-cargo-audit.sh <report-label>
source "$(dirname "$0")/lib.sh"

label="${1:?report label}"
out="$(report_dir "$label" cargo-audit)"
started="$(utc_now)"

set +e
(cd "$ROOT/backend" && cargo audit --json > "$out/cargo-audit.json" 2> "$out/console.log")
code=$?
(cd "$ROOT/backend" && cargo audit > "$out/cargo-audit.txt" 2>&1)
set -e
write_meta "$out" "$(cargo audit --version 2>/dev/null || echo cargo-audit)" "backend/Cargo.lock" "$code" "$started"
grep -E "vulnerabilit|warning|Crate:|ID:" "$out/cargo-audit.txt" | head -10 || true
echo "report: ${out#"$ROOT"/} (exit $code)"
exit $code
