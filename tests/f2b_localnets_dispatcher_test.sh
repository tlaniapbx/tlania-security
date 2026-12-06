#!/usr/bin/env bash
# Tlania PBX
# Open Source IP Telephony and Unified Communications
# https://github.com/tlaniapbx
# Based on Issabel 5
#
# Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-2.0-or-later
# R-31 (SEG-005): con una instalación sin red, el primer arranque no encuentra redes locales y las
# listas ignoreip de Fail2Ban se quedaban en 127.0.0.1 ::1 para siempre. El script de
# NetworkManager-dispatcher tlania-f2b-localnets ejecuta "fb_client localnets" cada vez que una
# interfaz (no lo) queda activa (up) o recibe una concesión DHCPv4 (dhcp4-change), en el arranque o
# después; fb_client solo cambia las listas que siguen siendo las de fábrica (f2b_client_test.php).
# Se prueba con un fb_client simulado que registra su argv.
#
# Uso: bash tests/f2b_localnets_dispatcher_test.sh   (estado de salida 1 ante cualquier FAIL)
set -u
REPO=${SEC_TEST_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
SRC=setup/usr/lib/NetworkManager/dispatcher.d/tlania-f2b-localnets
D=$REPO/$SRC

fails=0; passes=0
pass() { passes=$((passes + 1)); echo "PASS: $*"; }
fail() { echo "FAIL: $*"; fails=$((fails + 1)); }
ev() { if eval "$2" >/dev/null 2>&1; then pass "$1"; else fail "$1"; fi; }
finish() { echo "tests: pass=$passes fail=$fails"; [ "$fails" -eq 0 ]; exit $?; }

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
LOG=$T/calls
cat > "$T/fb_client" <<'EOF'
#!/bin/sh
echo "fb_client $*" >> "$LOG"
[ -n "${FB_SLEEP:-}" ] && sleep "$FB_SLEEP"
exit "${FB_RC:-0}"
EOF
chmod 0755 "$T/fb_client"

# run IFACE ACTION [VAR=valor...]: ejecuta el script como NetworkManager-dispatcher (argv: interfaz, acción)
run() {
    local i=$1 a=$2; shift 2
    : > "$LOG"
    env LOG="$LOG" TLANIA_FB_CLIENT="$T/fb_client" "$@" sh "$D" "$i" "$a" > "$T/out" 2>&1
    RC=$?
    return $RC
}
calls() { cat "$LOG"; }

ev "dispatcher script present in the source tree" '[ -f "$D" ]'
[ -f "$D" ] || finish
ev "dispatcher script: sh -n" 'sh -n "$D"'
ev "dispatcher script executable in the source tree (NetworkManager skips non-executable scripts)" '[ -x "$D" ]'
if command -v shellcheck >/dev/null 2>&1; then
    ev "dispatcher script: shellcheck" 'shellcheck -s sh "$D"'
else
    echo "SKIP: shellcheck not installed"
fi
ev "installed by debian/tlania-security.install into /usr/lib/NetworkManager/dispatcher.d" \
    'grep -qx "$SRC usr/lib/NetworkManager/dispatcher.d" "$REPO/debian/tlania-security.install"'

for a in up dhcp4-change; do
    run ens18 "$a"
    ev "$a on ens18: runs fb_client localnets once, exit 0" '[ $RC -eq 0 ] && [ "$(calls)" = "fb_client localnets" ]'
done
for a in down pre-up pre-down hostname connectivity-change dhcp6-change vpn-up reapply; do
    run ens18 "$a"
    ev "$a on ens18: fb_client not run" '[ $RC -eq 0 ] && [ ! -s "$LOG" ]'
done
run lo up
ev "up on lo: fb_client not run (loopback is no local network)" '[ $RC -eq 0 ] && [ ! -s "$LOG" ]'
run ens18 up FB_RC=1
ev "fb_client failing: the dispatcher script still exits 0" '[ $RC -eq 0 ] && [ "$(calls)" = "fb_client localnets" ]'
: > "$LOG"
env LOG="$LOG" TLANIA_FB_CLIENT="$T/missing" sh "$D" ens18 up > "$T/out" 2>&1
RC=$?
ev "fb_client absent: nothing run, exit 0, no output" '[ $RC -eq 0 ] && [ ! -s "$T/out" ]'
start=$(date +%s)
run ens18 up FB_SLEEP=30 TLANIA_FB_CLIENT_TIMEOUT=1
el=$(( $(date +%s) - start ))
ev "a hung fb_client is cut off by the time limit (rc $RC, ${el}s)" '[ $RC -eq 0 ] && [ $el -lt 10 ]'
ev "fb_client output not shown (dispatcher log stays clean on success)" 'run ens18 up && [ ! -s "$T/out" ]'
finish
