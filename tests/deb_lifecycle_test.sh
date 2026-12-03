#!/bin/bash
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
# shellcheck disable=SC2016,SC2034  # check() evalúa el texto de su condición más tarde, con eval (ahí se leen las variables)
# Instalación, actualización, remove y purga del .deb de tlania-security en un sistema Debian 13 iniciado
# (systemd como PID 1, root, nftables utilizable, apt con acceso a un espejo de Debian).
#
#   TLANIA_DEB_DIR=<directorio con los archivos .deb> tests/deb_lifecycle_test.sh
#
# Destructiva para el sistema donde se ejecuta: ejecútela solo en un contenedor desechable iniciado desde
# tlania/base:deb13 (listada en .github/ci/skip: el contenedor de CI no tiene systemd como PID 1).
# tlania-framework y tlania-config-helpers provienen de $TLANIA_DEB_DIR/siblings cuando no están
# instalados; tlaniapbx, tlania-pbx, tlania-system y tlania-reports, cuando no están instalados
# ni en $TLANIA_DEB_DIR, se reemplazan por paquetes de sustitución vacíos construidos aquí (el procesamiento de módulos,
# el firewall y fail2ban no los necesitan). Verifica:
# - instalación: el procesamiento de módulos del framework aplica el módulo (menús, iptables.db, attacks.db por el
#   instalador como asterisk); unidades habilitadas y no iniciadas; el archivo de jails colocado por ucf, root
#   0644; fail2ban acepta la configuración (fail2ban-client -t); fail2ban.service queda habilitado
#   por su propio paquete; iniciar tlania-firewall.service carga la tabla inet tlania;
# - actualización (el mismo .deb reinstalado, la ruta de código de actualización): la tabla nunca desaparece
#   (muestreada durante toda la ejecución de dpkg) y conserva el mismo número de reglas;
# - remove: tabla eliminada, unidades deshabilitadas, menús retirados, bases de datos y archivo de jails conservados;
# - purge: bases de datos (db.info), attacks.db, el registro del módulo y el archivo de jails eliminados.
set -u
pass=0; fail=0
ok()  { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
check() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; return 1; fi; }
finish() { echo "tests: pass=$pass fail=$fail"; [ "$fail" -eq 0 ]; exit $?; }

P=tlania-security
[ "$(id -u)" = 0 ] || { bad "runs as root"; finish; }
[ -d /run/systemd/system ] || { bad "systemd is PID 1"; finish; }
D=${TLANIA_DEB_DIR:-}
[ -n "$D" ] || { bad "TLANIA_DEB_DIR names the directory of the built packages"; finish; }
deb=""
for f in "$D"/${P}_*_all.deb; do [ -f "$f" ] && deb=$f; done
[ -f "$deb" ] || { bad "built package $P in $D"; finish; }
sampler=""
T=$(mktemp -d); trap '[ -z "$sampler" ] || kill "$sampler" 2>/dev/null; rm -rf "$T"' EXIT
export DEBIAN_FRONTEND=noninteractive
DB=/var/www/db
JAIL=/etc/fail2ban/jail.d/tlania.conf
REC=/var/lib/tlania/modules/$P.version

# paquetes de sustitución para los paquetes de Tlania que esta prueba no ejercita
stub() { # <package> <version>
    dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'ok installed' && return 0
    ls "$D/$1"_*.deb "$D/siblings/$1"_*.deb >/dev/null 2>&1 && return 0
    mkdir -p "$T/stub-$1/DEBIAN"
    printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: test <test@localhost>\nDescription: stand-in for the lifecycle test of %s\n' \
        "$1" "$2" "$P" > "$T/stub-$1/DEBIAN/control"
    dpkg-deb --build "$T/stub-$1" "$T/$1_$2_all.deb" >/dev/null && echo "$T/$1_$2_all.deb"
}
extra=""
for s in tlaniapbx:2.12.0.27 tlania-pbx:5.0.0.20 tlania-system:5.0.0.29 tlania-reports:5.0.0.14; do
    f=$(stub "${s%%:*}" "${s#*:}") && extra="$extra $f"
done
sibs=""
for f in "$D"/siblings/tlania-config-helpers_*.deb "$D"/siblings/tlania-framework_*.deb; do
    [ -f "$f" ] && sibs="$sibs $f"
done
for f in "$D"/tlania-*.deb; do
    [ -f "$f" ] || continue
    case $f in *"/${P}_"*) ;; *) extra="$extra $f";; esac
done

# --- instalación ---
apt-get -qq update > "$T/update.log" 2>&1 || true
apt-get -y -q install $sibs $extra "$deb" > "$T/install.log" 2>&1; rc=$?
check "apt-get install resolves every dependency (rc=$rc)" '[ $rc = 0 ]'
[ $rc = 0 ] || { tail -20 "$T/install.log"; finish; }
check "$P installed" '[ "$(dpkg-query -W -f="\${db:Status-Status}" $P)" = installed ]'
check "module record = installed version" '[ "$(cat $REC)" = "$(dpkg-query -W -f="\${Version}" $P)" ]'
check "security menus merged" '[ "$(sqlite3 $DB/menu.db "select count(*) from menu where id in (\"security\",\"sec_rules\",\"sec_fb_admin\")")" = 3 ]'
check "iptables.db and countries.db created by the pass" '[ -s $DB/iptables.db ] && [ -s $DB/countries.db ]'
check "attacks.db created by installer.php as asterisk" '[ "$(stat -c %U $DB/attacks.db)" = asterisk ]'
check "jails table filled by installer.php" '[ "$(sqlite3 $DB/iptables.db "select count(*) from jails")" -ge 5 ]'
check "jail file placed by ucf, root:root 0644" '[ "$(stat -c "%U:%G %a" $JAIL)" = "root:root 644" ]'
check "jail file registered with ucf" 'ucfq -w $JAIL | grep -q "$P"'
check "jail.d root:root 0755" '[ "$(stat -c "%U:%G %a" /etc/fail2ban/jail.d)" = "root:root 755" ]'
for u in tlania-firewall tlania-portknock; do
    check "$u.service enabled" 'systemctl is-enabled -q $u.service'
    check "$u.service not started by the package" '! systemctl is-active -q $u.service'
done
check "fail2ban.service enabled by its own package" 'systemctl is-enabled -q fail2ban.service'
mkdir -p /var/log/asterisk; touch /var/log/asterisk/messages
check "fail2ban-client -t accepts the configuration" 'fail2ban-client -t'
systemctl start tlania-firewall.service
check "tlania-firewall.service starts" 'systemctl is-active -q tlania-firewall.service'
check "table inet tlania loaded" 'nft list table inet tlania'
rules() { nft -a list table inet tlania 2>/dev/null | grep -c '# handle'; }
n1=$(rules)
check "table inet tlania has rules ($n1)" '[ "${n1:-0}" -gt 0 ]'

# --- actualización: el mismo .deb de nuevo toma la ruta de actualización ($2 = versión instalada) ---
( while :; do nft list table inet tlania >/dev/null 2>&1 || echo gap >> "$T/gap"; sleep 0.05; done ) &
sampler=$!
dpkg -i "$deb" > "$T/upgrade.log" 2>&1; rc=$?
kill "$sampler" 2>/dev/null; wait "$sampler" 2>/dev/null
check "upgrade succeeds (rc=$rc)" '[ $rc = 0 ]'
check "upgrade: table inet tlania never missing during the dpkg run" '[ ! -e "$T/gap" ]'
n2=$(rules)
check "upgrade: same rule count ($n1 -> $n2)" '[ "$n1" = "$n2" ]'
check "upgrade: tlania-firewall.service still active" 'systemctl is-active -q tlania-firewall.service'
check "upgrade: databases kept" '[ -s $DB/iptables.db ] && [ -s $DB/attacks.db ]'

# --- remoción ---
# tlania-menuremove necesita las tablas ACL de tlania-system (defecto del framework)
if [ -z "$(sqlite3 $DB/acl.db "select name from sqlite_master where name='acl_user_profile'")" ]; then
    sqlite3 $DB/acl.db "CREATE TABLE IF NOT EXISTS acl_profile_properties (id_profile INTEGER NOT NULL,
        property VARCHAR(32) NOT NULL, value VARCHAR(256), PRIMARY KEY (id_profile, property));
        CREATE TABLE IF NOT EXISTS acl_user_profile (id_profile INTEGER NOT NULL, id_user INTEGER NOT NULL,
        id_resource INTEGER NOT NULL, profile VARCHAR(32) NOT NULL, PRIMARY KEY (id_profile));"
fi
dpkg -r $P > "$T/remove.log" 2>&1; rc=$?
check "remove succeeds (rc=$rc)" '[ $rc = 0 ]'
check "remove: table inet tlania gone" '! nft list table inet tlania'
check "remove: units disabled" '! systemctl is-enabled -q tlania-firewall.service && ! systemctl is-enabled -q tlania-portknock.service'
check "remove: security menus gone" '[ "$(sqlite3 $DB/menu.db "select count(*) from menu where id=\"security\"")" = 0 ]'
check "remove: databases kept (D40)" '[ -s $DB/iptables.db ] && [ -s $DB/countries.db ] && [ -s $DB/attacks.db ]'
check "remove: jail file kept until purge" '[ -f $JAIL ]'

# --- purge ---
dpkg --purge $P > "$T/purge.log" 2>&1; rc=$?
check "purge succeeds (rc=$rc)" '[ $rc = 0 ]'
check "purge: iptables.db and countries.db dropped by the pass" '[ ! -e $DB/iptables.db ] && [ ! -e $DB/countries.db ]'
check "purge: attacks.db deleted" '[ ! -e $DB/attacks.db ]'
check "purge: module record gone" '[ ! -e $REC ] && [ ! -e /var/lib/tlania/modules/$P.purge ]'
check "purge: jail file gone" '[ ! -e $JAIL ]'
check "purge: tlania-module-sync --check exits 0" 'tlania-module-sync --check'
finish
