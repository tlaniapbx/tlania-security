#!/bin/bash
# Comprobaciones estáticas de empaquetado de tlania-security en EL10 (AlmaLinux 10, dnf,
# systemd, nftables). Uso: bash tests/packaging_test.sh   (sale con 1 ante cualquier FAIL)
# SEC_TEST_ROOT=/path/to/tree ejecuta las mismas comprobaciones contra otro árbol.
set -u

REPO=${SEC_TEST_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
SPEC=$REPO/tlania-security.spec
PRIV=$REPO/setup/usr/share/tlania/privileged

fails=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; fails=$((fails + 1)); }
# check "description" command...: PASS cuando el comando tiene éxito
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
# refute "description" command...: PASS cuando el comando falla (patrón ausente)
refute() { local d=$1; shift; if "$@" >/dev/null 2>&1; then fail "$d"; else pass "$d"; fi; }

# Spec sin %changelog (el historial puede mencionar cosas eliminadas).
BODY=$(mktemp)
trap 'rm -f "$BODY"' EXIT
sed '/^%changelog/,$d' "$SPEC" > "$BODY"
FILES=$(sed -n '/^%files/,/^%changelog/p' "$SPEC")
POST=$(sed -n '/^%post$/,/^%preun/p' "$SPEC")
REQ='^Requires(\([a-z,]+\))?:[[:space:]]*'

# --- dependencies ---
for pkg in iptables iptables-services ipset-service ipset xtables-addons net-tools; do
    refute "spec: no dependency on $pkg" grep -Eq "^(Requires|Recommends)(\([a-z,]+\))?:[[:space:]]*$pkg([[:space:]]|$)" "$BODY"
done
for pkg in nftables fail2ban-server fail2ban-sendmail tlania-reports util-linux php-cli php-pdo php-process; do
    check "spec: Requires $pkg" grep -Eq "$REQ$pkg([[:space:]]|$)" "$BODY"
done
check "spec: Requires tlania-framework >= 5.0.0-11" grep -Eq "${REQ}tlania-framework >= 5\.0\.0-11" "$BODY"
check "spec: Requires tlania-pbx >= 5.0.0-6" grep -Eq "${REQ}tlania-pbx >= 5\.0\.0-6" "$BODY"
# certbot: no instalable hoy en AlmaLinux 10.2 (pyOpenSSL de EPEL necesita cryptography >= 49)
for pkg in tlania-portknock php-pecl-geoip certbot python3-certbot-apache; do
    refute "spec: $pkg is not a hard Requires" grep -Eq "$REQ$pkg([[:space:]]|$)" "$BODY"
    check "spec: $pkg is Recommends" grep -Eq "^Recommends:[[:space:]]*$pkg([[:space:]]|$)" "$BODY"
done
refute "spec: no file requires on /bin, /sbin or /usr paths" grep -Eq "$REQ/" "$BODY"

# --- scriptlets ---
refute "spec: no /tmp/ paths" grep -q '/tmp/' "$BODY"
refute "spec: no chkconfig" grep -q 'chkconfig' "$BODY"
refute "spec: no /etc/rc.d or init.d" grep -Eq 'rc\.d|init\.d' "$BODY"
refute "spec: no 'service' command" grep -Eq '(^|[;&|`[:space:]])service[[:space:]]+[a-z]' "$BODY"
refute "spec: no ipset service or ipset.d" grep -Eq 'enable ipset|ipset\.d' "$BODY"
refute "spec: no jail.local block appended" grep -Eq 'cat >> */etc/fail2ban/jail\.local|chain=F2B_INPUT' "$BODY"
refute "spec: jail.d is not made group-writable" grep -Eq 'chmod g\+w|chgrp asterisk /etc/fail2ban' "$BODY"
refute "spec: jail.d/tlania.conf is not given to asterisk" grep -Eq 'chown[^\n]*asterisk[^\n]*/etc/fail2ban' "$BODY"
check "spec: jail.d and tlania.conf back to root" grep -q 'chown root:root /etc/fail2ban/jail.d /etc/fail2ban/jail.d/tlania.conf' "$BODY"
refute "spec: no chown user.group syntax" grep -Eq 'chown[[:space:]].*asterisk\.asterisk' "$BODY"
refute "spec: no chown -R" grep -Eq 'chown[[:space:]]+(-[a-zA-Z]*R|.*[[:space:]]-R)' "$BODY"
refute "spec: no sqlite3 CLI in scriptlets" grep -Eq '^[^#]*sqlite3[[:space:]]' "$BODY"
check "spec: installer.php runs as asterisk without a shell" \
    grep -Eq 'setsid -w runuser -u asterisk -- /usr/bin/php [^ ]*/setup/installer\.php' "$BODY"
refute "spec: installer.php never runs as root through php" grep -Eq '^[[:space:]]*php[[:space:]]' "$BODY"
check "spec: tlania-menumerge in %post" grep -q 'tlania-menumerge' <<<"$POST"
check "spec: systemctl daemon-reload" grep -q 'systemctl daemon-reload' <<<"$POST"
check "spec: enables tlania-firewall.service" grep -q 'systemctl enable tlania-firewall.service' <<<"$POST"
refute "spec: never starts units in %post" grep -Eq 'systemctl (start|restart|enable --now)' <<<"$POST"
PREUN=$(sed -n '/^%preun$/,/^%postun/p' "$SPEC")
check "spec: Release 20" grep -Eq '^Release:[[:space:]]*20$' "$SPEC"
check "spec: changelog entry 5.0.0-19 (rename)" grep -Eq '^\* Sat Nov 21 2026 .* - 5\.0\.0-19$' "$SPEC"
check "spec: changelog entry 5.0.0-20 (T6.11 licensing)" grep -Eq '^\* Sat Nov 21 2026 .* - 5\.0\.0-20$' "$SPEC"
check "spec: rename entry text" grep -Eqx -- '- Renamed from [a-z]+-security; part of Tlania 0\.1\.0 alpha\.' "$SPEC"
# D5: ruta de actualización desde el paquete con el nombre anterior
check "spec: Obsoletes issabel-security < %{version}-%{release}" grep -Eqx 'Obsoletes:[[:space:]]*issabel-security < %\{version\}-%\{release\}' "$BODY"
check "spec: Provides issabel-security = %{version}-%{release}" grep -Eqx 'Provides:[[:space:]]*issabel-security = %\{version\}-%\{release\}' "$BODY"
check "spec: keeps Obsoletes elastix-security" grep -Eqx 'Obsoletes:[[:space:]]*elastix-security' "$BODY"
check "spec: changelog entry 5.0.0-7" grep -Eq '^\* .* - 5\.0\.0-7$' "$SPEC"
check "spec: changelog entry 5.0.0-4" grep -Eq '^\* .* - 5\.0\.0-4$' "$SPEC"
check "spec: changelog entry 5.0.0-3" grep -Eq '^\* .* - 5\.0\.0-3$' "$SPEC"
check "spec: Requires(post) findutils (jail.d audit)" grep -Eq '^Requires\(post\):[[:space:]]*findutils$' "$BODY"

# el8 hizo jail.d escribible por el grupo asterisk: %post pone en cuarentena cada entrada de jail.d
# que no sea de root o sea escribible por grupo/otros (tlania.conf está
# fijado arriba). Ejecutar el bloque del scriptlet en un directorio temporal: como
# usuario no root, todo archivo de aquí cuenta como "no propiedad de root".
AUDIT=$(sed -n '/^# BEGIN jail.d audit/,/^# END jail.d audit/p' <<<"$POST")
check "spec: %post has the jail.d audit block" test -n "$AUDIT"
JD=$(mktemp -d)
trap 'rm -f "$BODY"; rm -rf "$JD"' EXIT
mkdir "$JD/jail.d"
echo '[sshd]' > "$JD/jail.d/tlania.conf"
echo '[evil]' > "$JD/jail.d/planted.local"
echo '[old]' > "$JD/jail.d/old.conf.quarantine"
ln -s /etc/passwd "$JD/jail.d/link.conf"
AUDIT_ERR=$(sed "s|/etc/fail2ban/jail.d|$JD/jail.d|g" <<<"$AUDIT" | bash 2>&1 >/dev/null)
check "jail.d audit: planted file moved to .quarantine" test -f "$JD/jail.d/planted.local.quarantine" -a ! -e "$JD/jail.d/planted.local"
check "jail.d audit: planted symlink moved to .quarantine" test -L "$JD/jail.d/link.conf.quarantine" -a ! -e "$JD/jail.d/link.conf"
check "jail.d audit: tlania.conf left in place" test -f "$JD/jail.d/tlania.conf"
check "jail.d audit: an already quarantined file is not renamed again" test -f "$JD/jail.d/old.conf.quarantine"
check "jail.d audit: a warning names the quarantined file" grep -q "planted.local" <<<"$AUDIT_ERR"
check "spec: %preun deletes table inet tlania on erase, after disabling the units" \
    awk '/^if \[ \$1 -eq 0 \]/{e=1} e && /disable tlania-firewall/{d=1} e && d && /nft delete table inet tlania/{ok=1} /^fi$/{e=0} END{exit !ok}' <<<"$PREUN"
refute "spec: %preun never deletes the table on upgrade" \
    awk '/^if \[ \$1 -eq 0 \]/{e=1} /^fi$/{e=0} !e && /nft delete table/{bad=1} END{exit !bad}' <<<"$PREUN"
check "spec: %pre queryformat escaped" grep -q "queryformat='%%{VERSION}-%%{RELEASE}'" "$BODY"
refute "spec: no unescaped queryformat" grep -q "queryformat='%{VERSION}" "$BODY"
refute "spec: no ssl_certbot output chown -R of the keys" grep -q '/etc/asterisk/keys -R' "$BODY"

# --- %install / %files ---
refute "%files: does not claim /var/www/html/*" grep -Eq '^(%\{_localstatedir\}|/var)/www/html/\*' <<<"$FILES"
check "%files: only the sec_* modules" grep -Eq '^/var/www/html/modules/sec_\*$' <<<"$FILES"
check "%files: systemd units" grep -Eq '^%\{_unitdir\}/tlania-\*\.service' <<<"$FILES"
check "%files: libexec programs" grep -Eq '%\{_libexecdir\}/tlania-\*' <<<"$FILES"
check "%files: fail2ban action/filter config noreplace" grep -Eq '^%config\(noreplace\).*fail2ban/action\.d' <<<"$FILES"
check "%files: jail.d/tlania.conf noreplace root 0644" grep -Eq '^%config\(noreplace\) %attr\(0644, root, root\).*jail\.d/tlania\.conf' <<<"$FILES"
refute "%files: no rc.d init script" grep -q 'init.d' <<<"$FILES"
refute "%files: no iptables-multiport action" grep -q 'iptables-multiport' "$BODY"
check "%files: privileged helpers root 0755" grep -Eq '^%attr\(0755, root, root\) /usr/share/tlania/privileged/\*' <<<"$FILES"
check "%install: units installed from setup/usr/lib/systemd/system" grep -q 'setup/usr/lib/systemd/system/\*' "$BODY"
check "%install: libexec installed" grep -q 'setup/usr/libexec/\*' "$BODY"

# --- scripts de configuración y helpers ---
for f in checkFields compareVersion updateDatabase reloadTlaniaconf; do
    check "setup/$f removed (installer.php does it)" test ! -e "$REPO/setup/$f"
done
check "installer.php: php -l" php -l "$REPO/setup/installer.php"
refute "installer.php: no shell functions" \
    grep -Eq '(^|[^a-zA-Z_>:])(exec|system|passthru|shell_exec|popen|proc_open)[[:space:]]*\(|`' "$REPO/setup/installer.php"
for h in ssl_certbot manage_geoip_key anonymoussip setadminpwd; do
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

echo
if [ $fails -gt 0 ]; then echo "$fails check(s) failed"; exit 1; fi

# Todo archivo .lang compila: un error de sintaxis en uno es un fatal para cada
# página de su módulo en ese idioma (PHP 8 lanza ParseError desde include)
for f in $(find "$REPO/modules" -name '*.lang'); do
    check "lang compiles: ${f#$REPO/}" php -l "$f"
done

echo "all checks passed"
