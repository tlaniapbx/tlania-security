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
# shellcheck disable=SC2016,SC2034,SC2044  # ev() evalúa el texto de su condición más tarde (ahí se leen las variables); el bucle de .lang recorre nombres sin espacios
# Verificaciones de empaquetado de tlania-security: el .deb construido leído con
# dpkg-deb (campos de control, contenido, conffiles, plantilla ucf, directorio del instalador de módulos,
# scripts de mantenedor; sin analizar el spec), el bloque de endurecimiento de jail.d del postinst construido ejecutado
# sobre un directorio plantado, además de comprobaciones estáticas del instalador y los ayudantes privilegiados.
# Paquetes: $TLANIA_DEB_DIR (exportado por .github/ci/deb13.sh). Falla, nunca omite, cuando no está definido.
# SEC_TEST_ROOT=/ruta/al/árbol ejecuta las comprobaciones del código fuente contra otro árbol.
# Requiere: dpkg-dev, shellcheck, php-cli.
set -u

REPO=${SEC_TEST_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
PRIV=$REPO/setup/usr/share/tlania/privileged

fails=0; passes=0
pass() { passes=$((passes + 1)); echo "PASS: $*"; }
fail() { echo "FAIL: $*"; fails=$((fails + 1)); }
# check "descripción" comando...: PASS cuando el comando tiene éxito
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
# refute "descripción" comando...: PASS cuando el comando falla (patrón ausente)
refute() { local d=$1; shift; if "$@" >/dev/null 2>&1; then fail "$d"; else pass "$d"; fi; }
# ev "descripción" 'texto de la condición': PASS cuando la condición (evaluada más tarde) se cumple
ev() { if eval "$2" >/dev/null 2>&1; then pass "$1"; else fail "$1"; fi; }
finish() { echo "tests: pass=$passes fail=$fails"; [ "$fails" -eq 0 ]; exit $?; }

# --- instalador y ayudantes privilegiados (árbol de código fuente) ---
# --- scripts de configuración y helpers ---
for f in checkFields compareVersion updateDatabase reloadTlaniaconf; do
    check "setup/$f removed (installer.php does it)" test ! -e "$REPO/setup/$f"
done
check "installer.php: php -l" php -l "$REPO/setup/installer.php"
refute "installer.php: no shell functions" \
    grep -Eq '(^|[^a-zA-Z_>:])(exec|system|passthru|shell_exec|popen|proc_open)[[:space:]]*\(|`' "$REPO/setup/installer.php"
for h in ssl_certbot acme_config manage_geoip_key anonymoussip setadminpwd; do
    check "$h: php -l" php -l "$PRIV/$h"
    refute "$h: no exec/system/shell_exec/passthru/popen/backticks" \
        grep -Eq '(^|[^a-zA-Z_>:])(exec|system|passthru|shell_exec|popen)[[:space:]]*\(|`' "$PRIV/$h"
    check "$h: main guarded (testable, no side effects on include)" grep -q "realpath(\$_SERVER\['SCRIPT_FILENAME'\]) === __FILE__" "$PRIV/$h"
done
refute "ssl_certbot: no amportal" grep -q amportal "$PRIV/ssl_certbot"
refute "ssl_certbot: no SSLCert path parsing" grep -q "SSLCert" "$PRIV/ssl_certbot"
refute "anonymoussip: no /sbin/service" grep -q '/sbin/service' "$PRIV/anonymoussip"
check "renewssl: bash -n" bash -n "$REPO/setup/etc/cron.daily/renewssl"
check "renewssl: uses the ssl_certbot helper" grep -q '/usr/share/tlania/privileged/ssl_certbot renewcertificate' "$REPO/setup/etc/cron.daily/renewssl"


# Todo archivo .lang compila: un error de sintaxis en uno es un fatal para cada
# página de su módulo en ese idioma (PHP 8 lanza ParseError desde include)
for f in $(find "$REPO/modules" -name '*.lang'); do
    check "lang compiles: ${f#$REPO/}" php -l "$f"
done

check "module.conf: menus removed with the package" grep -qx 'menu_remove=security' "$REPO/module.conf"
check "module.conf: installer.php on every apply" grep -qx 'installer=always' "$REPO/module.conf"
check "module.conf: databases of setup/db" grep -qx 'db=setup/db' "$REPO/module.conf"

# --- el paquete construido ---
P=tlania-security
[ -n "${TLANIA_DEB_DIR:-}" ] || { fail "TLANIA_DEB_DIR names the directory of the built packages"; finish; }
ver=$(dpkg-parsechangelog -l "$REPO/debian/changelog" -S Version 2>/dev/null)
deb=$TLANIA_DEB_DIR/${P}_${ver}_all.deb
[ -n "$ver" ] && [ -f "$deb" ] || { fail "built package ${P}_${ver}_all.deb in $TLANIA_DEB_DIR"; finish; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
dpkg-deb -c "$deb" | awk '{ print $1, $2, $6 }' | sed 's| \./| /|; s|/$||' > "$T/list"
dpkg-deb -e "$deb" "$T/ctl"
dpkg-deb -x "$deb" "$T/root"
has()   { awk '{ print $3 }' "$T/list" | grep -qx "$1"; }
mode()  { awk -v p="$1" '$3 == p { print $1 }' "$T/list"; }
field() { dpkg-deb -f "$deb" "$1"; }
dep=$(field Depends)
deps() { tr ',' '\n' <<<"$dep" | sed 's/^ *//; s/ .*//'; }
inst=/usr/share/tlania/module_installer/$P
PI=$T/ctl/postinst; PR=$T/ctl/prerm; PU=$T/ctl/postrm

# campos de control
ev "version continues the RPM line (5.0.0-20 -> 5.0.0.21 or later)" 'dpkg --compare-versions "$ver" ge 5.0.0.21'
ev "changelog distribution trixie" '[ "$(dpkg-parsechangelog -l "$REPO/debian/changelog" -S Distribution)" = trixie ]'
ev "source format 3.0 (native)" '[ "$(cat "$REPO/debian/source/format")" = "3.0 (native)" ]'
ev "Architecture: all" '[ "$(field Architecture)" = all ]'
for p in tlania-framework tlania-config-helpers tlaniapbx tlania-pbx tlania-system tlania-reports \
         nftables fail2ban php-cli php8.4-cli php8.4-sqlite3 sqlite3 curl unzip; do
    ev "Depends names $p" 'deps | grep -qx "$p"'
done
ev "Depends tlania-framework at its first .deb version" 'grep -q "tlania-framework (>= 5.0.0.30)" <<<"$dep"'
for p in tlania-portknock certbot python3-certbot-apache geoip-bin; do
    ev "Recommends $p" 'field Recommends | tr "," "\n" | sed "s/^ *//; s/ .*//" | grep -qx "$p"'
done
for p in iptables ipset xtables-addons net-tools php-pecl-geoip php-geoip; do
    ev "no relation on $p" '! { field Depends; field Recommends; field Suggests; } | grep -qE "(^|[ ,])$p([ ,(]|\$)"'
done
ev "R3: no Provides/Replaces/Breaks/Conflicts" '[ -z "$(for f in Provides Replaces Breaks Conflicts; do field $f; done)" ]'
ev "R3: no relation names issabel or elastix" '! { field Depends; field Recommends; field Suggests; } | grep -qiE "issabel|elastix"'

# contenido
ev "installer directory without version: menu.xml, module.conf, setup/db, installer.php" \
    'has "$inst/menu.xml" && has "$inst/module.conf" && has "$inst/setup/db/db.info" && has "$inst/setup/installer.php"'
ev "module.conf in the package names the menus removed with it" 'grep -qx "menu_remove=security" "$T/root$inst/module.conf"'
ev "no GeoIP map sound effects of unknown license (FX-99)" '! awk "{print \$3}" "$T/list" | grep -qE "^/var/www/html/modules/sec_geoip_map/sounds(/|\$)|\.mp3\$"'
ev "only the sec_* modules under /var/www/html/modules" '! awk "{print \$3}" "$T/list" | grep -E "^/var/www/html/modules/[^/]+$" | grep -v "/sec_" | grep -q .'
for u in tlania-firewall tlania-portknock; do
    ev "unit $u.service in /usr/lib/systemd/system" 'has /usr/lib/systemd/system/$u.service'
done
for f in /usr/libexec/tlania-f2b-nft /usr/libexec/tlania-portknock-launcher /usr/bin/tlania-portknock-cleanup \
         /usr/bin/tlania-portknock-validate /etc/cron.daily/renewssl /etc/cron.daily/purgeattacks \
         /usr/lib/NetworkManager/dispatcher.d/tlania-f2b-localnets; do
    ev "$f shipped root 0755" '[ "$(mode $f)" = "-rwxr-xr-x" ]'
done
for h in acme_config anonymoussip fb_client fwconfig manage_geoip_key setadminpwd ssl_certbot; do
    ev "privileged helper $h root 0755" '[ "$(mode /usr/share/tlania/privileged/$h)" = "-rwxr-xr-x" ]'
done
ev "cron.d file without a dot in its name (cron ignores it otherwise)" 'has /etc/cron.d/tlania-portknock && ! grep -q "/etc/cron.d/.*\." "$T/list"'
for c in /etc/fail2ban/action.d/nftables-tlania.conf /etc/fail2ban/filter.d/asterisk-ami.conf \
         /etc/fail2ban/filter.d/tlania-gui.conf /etc/cron.d/tlania-portknock; do
    ev "conffile $c" 'grep -qx "$c" "$T/ctl/conffiles"'
done
ev "jail.d/tlania.conf is not a dpkg conffile (fb_client edits it; ucf, root-safety rule 4)" \
    '! grep -q jail.d "$T/ctl/conffiles" && ! has /etc/fail2ban/jail.d/tlania.conf'
ev "ucf template of jail.d/tlania.conf shipped" 'has /usr/share/tlania-security/jail.d/tlania.conf'
ev "postinst places jail.d/tlania.conf with ucf" 'grep -Fq "ucf \"/usr/share/tlania-security/jail.d/tlania.conf\" \"/etc/fail2ban/jail.d/tlania.conf\"" "$PI"'
# los jails de asterisk leen /var/log/asterisk/messages; fail2ban no inicia mientras un
# jail no tenga archivo de registro, y Asterisk lo escribe solo después de install_amp (primer arranque)
TF=/usr/lib/tmpfiles.d/tlania-security.conf
ev "tmpfiles.d creates the log of the asterisk jails: f /var/log/asterisk/messages 0640 asterisk asterisk" \
    'has $TF && [ "$(grep -v "^#" "$T/root$TF" | grep -v "^\$" | xargs)" = "f /var/log/asterisk/messages 0640 asterisk asterisk -" ]'
ev "every logpath of a jail on /var/log/asterisk is the file tmpfiles.d creates" \
    '[ "$(sed -n "s/^logpath *= *//p" "$T/root/usr/share/tlania-security/jail.d/tlania.conf" | grep "^/var/log/asterisk/" | sort -u)" = /var/log/asterisk/messages ]'
ev "postinst applies tmpfiles.d on configure (before fail2ban reloads the jails)" \
    'awk "/systemd-tmpfiles .*tlania-security.conf/{a=NR} /try-reload-or-restart fail2ban/{b=NR} END{exit !(a && b && a<b)}" "$PI"'
ev "nothing under /etc/systemd, no preset" '! grep -Eq "/etc/systemd|preset" "$T/list"'
ev "R9: nothing under /usr/local, /tftpboot or /etc/init.d" '! awk "{print \$3}" "$T/list" | grep -qE "^/(usr/local|tftpboot|etc/init\.d)(/|$)"'
ev "every file root:root in the archive (R7)" '! awk "\$2 != \"root/root\"" "$T/list" | grep -q .'
ev "no world-writable file" '! awk "\$1 ~ /^-.......w/" "$T/list" | grep -q .'

# scripts de mantenedor
for s in postinst prerm postrm; do
    ev "$s exists" '[ -f "$T/ctl/$s" ]'
    # SC2006: los acentos graves del autoscript dh_ucf en postrm (código de debhelper, no nuestro)
    ev "$s: shellcheck -s sh clean" 'shellcheck -s sh -e SC2006 "$T/ctl/$s"'
    ev "$s: set -e" 'grep -qx "set -e" "$T/ctl/$s"'
    ev "$s: never runs the menu/DB tools (R5)" '! grep -qE "tlania-(menumerge|menuremove|dbprocess)|installer\.php" "$T/ctl/$s"'
    ev "$s: unknown arguments fail (R4)" 'grep -q "called with unknown argument" "$T/ctl/$s"'
    ev "$s: never edits jail.local (R6)" '! grep -q "jail\.local" "$T/ctl/$s"'
    ev "$s: no hand-written systemctl (R8)" '! grep -Eq "^[^#]*systemctl (enable|disable|start|restart|daemon-reload)" "$T/ctl/$s"'
done
ev "postinst: units enabled by dh_installsystemd" 'grep -q "deb-systemd-helper .*enable.*tlania-firewall.service" "$PI" && grep -q "tlania-portknock.service" "$PI"'
ev "postinst: units never started on install (image builds; RPM enabled only)" '! grep -Eq "deb-systemd-invoke [a-z-]*start .*tlania-(firewall|portknock)" "$PI"'
ev "postinst: fail2ban.service not enabled by this package" '! grep -Eq "(enable|unmask).*fail2ban.service" "$PI"'
ev "postinst: anonymoussip --conddisable and ssl_certbot writeasteriskcert" \
    'grep -q "privileged/anonymoussip --conddisable" "$PI" && grep -q "privileged/ssl_certbot writeasteriskcert" "$PI"'
ev "postinst: order jail.d hardening -> anonymoussip -> ssl_certbot" \
    'awk "/BEGIN jail.d audit/{a=NR} /anonymoussip --conddisable/{b=NR} /ssl_certbot writeasteriskcert/{c=NR} END{exit !(a && a<b && b<c)}" "$PI"'
ev "postinst: fb_client localnets before fail2ban is reloaded or restarted (SEG-005)" \
    'awk "/fb_client localnets/{a=NR} /try-restart fail2ban.service/{b=NR} /try-reload-or-restart fail2ban.service/{c=NR} END{exit !(a && a<b && a<c)}" "$PI"'
ev "postinst: on upgrade only, fwconfig --load when active, fb_client migrate, fail2ban try-restart" \
    'sed -n "/solo en actualización/,/^ *else\$/p" "$PI" | grep -q "fwconfig --isactive" && sed -n "/solo en actualización/,/^ *else\$/p" "$PI" | grep -q "fwconfig --load" && sed -n "/solo en actualización/,/^ *else\$/p" "$PI" | grep -q "fb_client migrate"'
ev "prerm: remove stops tlania-portknock.service and deletes table inet tlania" \
    'sed -n "/^ *remove)/,/;;/p" "$PR" | grep -q "nft delete table inet tlania" && sed -n "/^ *remove)/,/;;/p" "$PR" | grep -q "stop tlania-portknock.service"'
ev "prerm: upgrade never deletes the table" '[ "$(grep -c "nft delete table" "$PR")" = 1 ]'
ev "upgrade never stops the units (firewall stays active, listeners keep running)" \
    '[ ! -f "$T/ctl/preinst" ] || ! grep -Eq "stop .*tlania-(firewall|portknock)" "$T/ctl/preinst"'
ev "postrm: purge files the purge request and activates the trigger" \
    'grep -q "$P.purge" "$PU" && grep -q "dpkg-trigger --no-await /usr/share/tlania/module_installer" "$PU"'
ev "postrm: purge deletes attacks.db (created by installer.php, not in db.info)" 'sed -n "/^ *purge)/,/;;/p" "$PU" | grep -q "/var/www/db/attacks.db"'
ev "postrm: remove and upgrade delete nothing" '! sed -n "/^ *remove|upgrade/,/;;/p" "$PU" | grep -q "rm "'

# endurecimiento de jail.d del postinst construido, ejecutado sobre un directorio plantado: como usuario normal todo
# archivo aquí cuenta como "no propiedad de root"
AUDIT=$(sed -n '/# BEGIN jail.d audit/,/# END jail.d audit/p' "$PI")
ev "postinst has the jail.d audit block" '[ -n "$AUDIT" ]'
JD=$T/jd; mkdir -p "$JD/jail.d"
echo '[sshd]' > "$JD/jail.d/tlania.conf"
echo '[evil]' > "$JD/jail.d/planted.local"
echo '[old]' > "$JD/jail.d/old.conf.quarantine"
ln -s /etc/passwd "$JD/jail.d/link.conf"
AUDIT_ERR=$(sed "s|/etc/fail2ban/jail.d|$JD/jail.d|g" <<<"$AUDIT" | sh 2>&1 >/dev/null)
check "jail.d audit: planted file moved to .quarantine" test -f "$JD/jail.d/planted.local.quarantine" -a ! -e "$JD/jail.d/planted.local"
check "jail.d audit: planted symlink moved to .quarantine" test -L "$JD/jail.d/link.conf.quarantine" -a ! -e "$JD/jail.d/link.conf"
check "jail.d audit: tlania.conf left in place" test -f "$JD/jail.d/tlania.conf"
check "jail.d audit: an already quarantined file is not renamed again" test -f "$JD/jail.d/old.conf.quarantine"
check "jail.d audit: a warning names the quarantined file" grep -q "planted.local" <<<"$AUDIT_ERR"
finish
