#!/bin/sh
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-2.0-or-later
# shellcheck disable=SC2015  # pass/fail never fail
# sec_rules: the rule dialog is a Bootstrap modal (position: fixed). The module used to set its "top" to the scroll
# position of the window, a trick for absolutely positioned dialogs of old Bootstrap: with the dialog in <body> (the
# shell moves it there, see tests/theme_modal_test.sh of tlania-framework) it sent the dialog off screen whenever the
# page was scrolled, and its Guardar and Cancelar buttons could not be reached (web interface test, SEG-002).
# También se comprueban los mensajes toastr (SEG-003) y el tema oscuro de los selectores Chosen del diálogo (SEG-007).
JS="${JS:-modules/sec_rules/themes/default/js/javascript.js}"
fails=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; fails=$((fails + 1)); }
[ -r "$JS" ] || { echo "FAIL: $JS not readable"; exit 1; }

n=$(grep -cE "modal\('show'\)\.css\('top'" "$JS")
[ "${n:-0}" = 0 ] && pass "javascript.js: the dialog is not given a top offset from the window scroll position" \
    || fail "javascript.js: the dialog is not given a top offset from the window scroll position"
n=$(grep -cE "#editRule'\)\.modal\('show'\)" "$JS")
[ "${n:-0}" -ge 1 ] && pass "javascript.js: the rule dialog is still opened with modal('show')" \
    || fail "javascript.js: the rule dialog is still opened with modal('show')"
# SEG-003: los mensajes toastr viven en #toast-container (position: fixed) y recibían un "top" igual al desplazamiento
# de la ventana: con la página desplazada quedaban por debajo del área visible.
n=$(grep -cE "toastr\[[^]]+\]\(.*\)\.css\('top'" "$JS")
[ "${n:-0}" = 0 ] && pass "javascript.js: no toastr message is given a top offset from the window scroll position" \
    || fail "javascript.js: no toastr message is given a top offset from the window scroll position ($n left)"
n=$(grep -cE "toastr\['(success|error|warning)'\]\(" "$JS")
[ "${n:-0}" -ge 11 ] && pass "javascript.js: the 11 toastr messages are still shown" \
    || fail "javascript.js: the 11 toastr messages are still shown (found $n)"

# SEG-007: los selectores Chosen del diálogo de reglas (tráfico, interfaz, protocolo, acción) conservaban el aspecto
# claro de chosen.css sobre el diálogo oscuro. chosen.css es código de terceros (THIRD_PARTY.md), así que la hoja del
# módulo zstyle.css (cargada después) los pinta con los tokens del tema y, sin tokens, con los colores de Chosen.
CSS="${CSS:-modules/sec_rules/themes/default/css/zstyle.css}"
for sel in "\.modal-content \.chosen-container \.chosen-single" "\.modal-content \.chosen-container \.chosen-drop" \
           "\.modal-content \.chosen-container \.chosen-results li\.highlighted"; do
    grep -qE "$sel" "$CSS" && pass "zstyle.css: styles $sel" || fail "zstyle.css: styles $sel"
done
grep -q "var(--tl-sidebar" "$CSS" && grep -q "var(--tl-text" "$CSS" && grep -q "var(--tl-surface-raised" "$CSS" \
    && pass "zstyle.css: the Chosen selects use the theme tokens" || fail "zstyle.css: the Chosen selects use the theme tokens"
n=$(grep -cE "var\(--tl-[a-z0-9-]+\)" "$CSS")
[ "${n:-0}" = 0 ] && pass "zstyle.css: every theme token has a fallback colour" \
    || fail "zstyle.css: every theme token has a fallback colour ($n without)"
[ "$fails" = 0 ] && echo "all checks passed" || echo "$fails check(s) failed"
[ "$fails" = 0 ]
