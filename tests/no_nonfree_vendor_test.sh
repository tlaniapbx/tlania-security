#!/usr/bin/env bash
# Gate (Tlania T6.11): no shipped file may carry, load or name the vendored libraries whose
# terms do not allow a GPL distribution: amCharts (linkware with a no-sale clause), GSAP
# 1.9.3 (revocable GreenSock no-charge license) and jqueryTooltip.js ("all rights reserved").
# They were replaced by MIT code (jsVectorMap, CSS transitions, jQuery UI Tooltip).
# The same file lives in every Tlania component repository that shipped one of them.
#
# Allowed on purpose: tests/, the %changelog history of a spec, and the license inventory
# files (THIRD_PARTY.md, LICENSE*, NOTICE*, LEGAL.md), which record the replacement.
#
# Usage: bash tests/no_nonfree_vendor_test.sh [repo-root]
# Exit 0 when clean; 1 and one "path[:line]: text" per offending file name or line otherwise.
set -uo pipefail
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
cd "$root" || { echo "FAIL: cannot enter $root"; exit 2; }
# Whole words only: base64 font data contains "gsap" inside longer runs.
pat='(^|[^A-Za-z0-9_])(amcharts|am4core|am4maps|am4geodata|gsap|greensock|tweenmax|tweenlite|timelinemax|jquerytooltip)([^A-Za-z0-9_]|$)'

list_files() {
    if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        git ls-files -z
    else
        find . -path ./.git -prune -o -path ./ci-out -prune -o -type f -printf '%P\0'
    fi
}

allowed_path() {
    case "$1" in
        tests/*|build/*|ci-out/*) return 0 ;;
    esac
    case "${1##*/}" in
        LICENSE*|COPYING*|NOTICE*|THIRD_PARTY.md|LEGAL.md) return 0 ;;
    esac
    return 1
}

bad=0
while IFS= read -r -d '' f; do
    allowed_path "$f" && continue
    [ -f "$f" ] || continue
    if grep -Eiq "$pat" <<<"$f"; then
        echo "$f: file name"; bad=1
    fi
    case "$f" in
        *.spec)
            # the %changelog keeps the history of the removal
            hits=$(sed '/^%changelog/,$d' "$f" | grep -Ein "$pat") ;;
        *)
            hits=$(grep -Ein "$pat" "$f" 2>/dev/null) ;;
    esac
    if [ -n "$hits" ]; then
        while IFS= read -r h; do echo "$f:${h:0:160}"; done <<<"$hits"
        bad=1
    fi
done < <(list_files)

if [ $bad -ne 0 ]; then
    echo "FAIL: non-free vendored library (amCharts, GSAP or jqueryTooltip) still shipped"
    exit 1
fi
echo "PASS: no amCharts, GSAP or jqueryTooltip file or reference in shipped files"
