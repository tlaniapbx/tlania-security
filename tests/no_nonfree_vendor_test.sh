#!/usr/bin/env bash
# Compuerta: ningún archivo entregado puede contener, cargar ni nombrar las bibliotecas incluidas cuyos
# términos no permiten una distribución GPL: amCharts (linkware con cláusula de no venta), GSAP
# 1.9.3 (licencia gratuita revocable de GreenSock) y jqueryTooltip.js ("all rights reserved").
# Se reemplazaron por código MIT (jsVectorMap, transiciones CSS, jQuery UI Tooltip).
# El mismo archivo existe en cada repositorio de componente de Tlania que entregaba una de ellas.
#
# Permitido a propósito: tests/, el historial %changelog de un spec y los archivos de inventario de
# licencias (THIRD_PARTY.md, LICENSE*, NOTICE*, LEGAL.md), que registran el reemplazo.
#
# Uso: bash tests/no_nonfree_vendor_test.sh [raíz-del-repositorio]
# Termina con 0 si está limpio; con 1 y una línea "ruta[:línea]: texto" por cada nombre de archivo o línea infractora.
set -uo pipefail
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
cd "$root" || { echo "FAIL: cannot enter $root"; exit 2; }
# Solo palabras completas: los datos de tipografías en base64 contienen "gsap" dentro de secuencias más largas.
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
            # el %changelog conserva el historial de la eliminación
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
