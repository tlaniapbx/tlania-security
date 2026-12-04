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
# Cliente de ejemplo de port knocking (setup/usr/src/portknock-client-sample, SEG-011): el
# paquete lleva por omisión la dirección local del socket hacia el servidor, que es la que el
# validador compara con la dirección de origen en la red local; -ip la sustituye (NAT). El
# cliente ya no consulta un servicio externo (checkip.dyndns.com) para averiguar su IP pública.
# Con Go instalado también corre gofmt, go vet y las pruebas de portknock-client_test.go
# (caché y temporales en un directorio de mktemp que se borra al salir); sin Go esas
# comprobaciones se reportan como SKIP.
#
# Uso: bash tests/portknock_client_test.sh   (estado de salida 1 ante cualquier FAIL)
set -u
cd "$(dirname "$0")/.." || exit 2
DIR=setup/usr/src/portknock-client-sample
SRC=$DIR/portknock-client.go
fails=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; fails=$((fails + 1)); }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then pass "$name"; else fail "$name"; fi; }
refute() { local name=$1; shift; if "$@" >/dev/null 2>&1; then fail "$name"; else pass "$name"; fi; }

[ -r "$SRC" ] || { echo "FAIL: $SRC not readable"; exit 1; }
refute "client does not contact checkip.dyndns.com" grep -qi 'checkip\|dyndns' "$SRC"
refute "client makes no HTTP request" grep -q '"net/http"' "$SRC"
check "client declares the -ip option" grep -q 'flag.StringVar(&sourceIP, "ip",' "$SRC"
check "default source: local address of the socket towards the server" grep -q 'conn.LocalAddr()' "$SRC"
check "packet format unchanged: timestamp:ip:services and user:payload" \
    sh -c 'grep -q "\"%d:%s:%s\", tstamp, ip, servicios" "$1" && grep -q "\"%s:%s\", user, payload" "$1"' sh "$SRC"
check "debian install ships only the client source" \
    sh -c '[ "$(grep -c portknock-client-sample debian/tlania-security.install)" = 1 ] && grep -q "^$1 " debian/tlania-security.install' sh "$SRC"

if command -v go >/dev/null 2>&1; then
    T=$(mktemp -d) || exit 2
    trap 'chmod -R u+w "$T" 2>/dev/null; rm -rf "$T"' EXIT
    export GOCACHE=$T/cache GOTMPDIR=$T GOPATH=$T/gopath GO111MODULE=off GOFLAGS= GOTOOLCHAIN=local
    out=$(gofmt -l "$DIR" 2>&1)
    [ -z "$out" ] && pass "gofmt: sample sources formatted" || fail "gofmt: sample sources formatted ($out)"
    check "go vet" go vet "$DIR/portknock-client.go" "$DIR/portknock-client_test.go"
    if out=$(go test -count=1 "$DIR/portknock-client.go" "$DIR/portknock-client_test.go" 2>&1); then
        pass "go test: default source 127.0.0.1, -ip override, IPv4 only"
    else
        fail "go test: default source 127.0.0.1, -ip override, IPv4 only"; echo "$out"
    fi
else
    echo "SKIP: go not installed (gofmt, go vet and go test not run)"
fi

[ "$fails" = 0 ] && echo "all checks passed" || echo "$fails check(s) failed"
[ "$fails" = 0 ]
