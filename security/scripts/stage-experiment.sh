#!/usr/bin/env bash
# Copies a controlled-defect fixture into the scanned sandbox security/experiments/<exp>/.
#   security/scripts/stage-experiment.sh exp-01-sqli vulnerable   # introduce defect
#   security/scripts/stage-experiment.sh exp-01-sqli fixed        # apply remediation
#   security/scripts/stage-experiment.sh exp-01-sqli clear        # remove from sandbox
# EXP-04 has no "fixed" fixture: the remediation is the application config (clear = use it).
source "$(dirname "$0")/lib.sh"

exp="${1:?experiment id, e.g. exp-01-sqli}"
variant="${2:?vulnerable | fixed | clear}"
src="$ROOT/security/fixtures/$exp"
dst="$ROOT/security/experiments/$exp"
[ -d "$src" ] || { echo "unknown experiment: $exp" >&2; exit 2; }

rm -rf "$dst"
case "$variant" in
  clear)
    echo "$(utc_now) cleared $dst"
    ;;
  vulnerable|fixed)
    [ -d "$src/$variant" ] || { echo "no '$variant' variant for $exp" >&2; exit 2; }
    mkdir -p "$dst"
    cp -R "$src/$variant/." "$dst/"
    echo "$(utc_now) staged $exp ($variant) -> security/experiments/$exp"
    ;;
  *) echo "variant must be vulnerable | fixed | clear" >&2; exit 2 ;;
esac
