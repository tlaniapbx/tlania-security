#!/bin/sh
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-2.0-or-later
# shellcheck disable=SC2015  # pass/fail never fail
# sec_rules: the rule dialog is a Bootstrap modal (position: fixed). The module used to set its "top" to the scroll
# position of the window, a trick for absolutely positioned dialogs of old Bootstrap: with the dialog in <body> (the
# shell moves it there, see tests/theme_modal_test.sh of tlania-framework) it sent the dialog off screen whenever the
# page was scrolled, and its Guardar and Cancelar buttons could not be reached (web interface test, SEG-003).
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
[ "$fails" = 0 ] && echo "all checks passed" || echo "$fails check(s) failed"
[ "$fails" = 0 ]
