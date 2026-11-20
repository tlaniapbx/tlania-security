%define modname security

Summary: Issabel Security
Name: issabel-security
Version: 5.0.0
Release: 17
License: GPL
Group:   Applications/System
Source0: issabel-%{modname}-%{version}.tar.gz
BuildArch: noarch

%{!?_unitdir: %global _unitdir /usr/lib/systemd/system}

# %%pre: rpm -q; %%post: issabel-menumerge, issabel-dbprocess, installer.php
# as asterisk (setsid, runuser), systemctl
Requires(pre): coreutils
Requires(pre): rpm
Requires(post): issabel-framework >= 5.0.0-11
Requires(post): coreutils
Requires(post): grep
Requires(post): sed
Requires(post): util-linux
Requires(post): findutils
Requires(post): php-cli
Requires(post): php-pdo
Requires(post): systemd
Requires(preun): issabel-framework >= 5.0.0-11
Requires(preun): systemd
Requires(preun): nftables
Requires(postun): systemd
Requires: issabel-framework >= 5.0.0-11
Requires: issabelPBX >= 2.12.0
# sec_weak_keys pulls extensions_batch/libs/paloSantoExtensionsBatch.class.php
Requires: issabel-pbx >= 5.0.0-6
# sec_letsencrypt sets the host name through paloSantoNetwork (netconfig)
Requires: issabel-system >= 5.0.0-7
# sec_accessaudit uses asterisk_log/libs/LogParser_Full.class.php
Requires: issabel-reports

# Firewall: native nftables ruleset (table inet issabel) loaded by fwconfig
# and issabel-firewall.service; iptables-services, ipset-service and
# xtables-addons (xt_geoip) do not exist on EL10.
Requires: nftables
# fail2ban (EPEL) with the nftables-issabel action
Requires: fail2ban-server
Requires: fail2ban-sendmail

# PHP pages and the privileged helpers (#!/usr/bin/php, PDO SQLite/MySQL)
Requires: php-cli
Requires: php-pdo
# posix_geteuid/posix_getpwuid: root-only state directories, ssl_certbot
Requires: php-process
# commands: sqlite3 (purgeattacks cron)
Requires: sqlite
# commands: runuser, setsid
Requires: util-linux
# commands: cut, cat, ...
Requires: coreutils
# commands: systemctl
Requires: systemd
# manage_geoip_key download: GeoLite2-Country-CSV (zip) over https
Requires: curl
Requires: unzip

# Country of the banned addresses (Fail2Ban banned list, attack log): the
# legacy GeoIP API; the pages and the action degrade without it. Country
# filtering itself uses the GeoLite2 CSV data (manage_geoip_key download).
Recommends: php-pecl-geoip
Recommends: GeoIP
# Port knocking daemon (udp-portknock): el8 builds only so far
Recommends: issabel-portknock
# Let's Encrypt (EPEL): not installable on AlmaLinux 10.2 today (EPEL
# pyOpenSSL needs python3-cryptography >= 49); sec_letsencrypt and
# ssl_certbot report "certbot is not installed" without it.
Recommends: certbot
Recommends: python3-certbot-apache

Obsoletes: elastix-security
Obsoletes: issabel-geoip_key
Provides: issabel-geoip_key

%description
Issabel Security

%prep
%setup -n %{name}-%{version}

%install
rm -rf %{buildroot}

# Web modules (root-owned code)
install -d %{buildroot}/var/www/html/
mv modules/ %{buildroot}/var/www/html/

# Privileged helpers (run as root through issabel-helper, which requires
# 0755 root:root)
install -d %{buildroot}/usr/share/issabel/privileged/
install -m 0755 setup/usr/share/issabel/privileged/* %{buildroot}/usr/share/issabel/privileged/

# systemd units (issabel-firewall.service, issabel-portknock.service) and
# their programs
install -d %{buildroot}%{_unitdir}/
install -m 0644 setup/usr/lib/systemd/system/* %{buildroot}%{_unitdir}/
install -d %{buildroot}%{_libexecdir}/
install -m 0755 setup/usr/libexec/* %{buildroot}%{_libexecdir}/

# Crontabs: portknock authorization cleanup, certificate renewal, attack log
install -d %{buildroot}%{_sysconfdir}/cron.d/ %{buildroot}%{_sysconfdir}/cron.daily/
install -m 0644 setup/etc/cron.d/issabel-portknock.cron %{buildroot}%{_sysconfdir}/cron.d/
install -m 0755 setup/etc/cron.daily/renewssl setup/etc/cron.daily/purgeattacks %{buildroot}%{_sysconfdir}/cron.daily/

# fail2ban action, filters and jails (root-owned)
for d in action.d filter.d jail.d ; do
    install -d %{buildroot}%{_sysconfdir}/fail2ban/$d/
    install -m 0644 setup/etc/fail2ban/$d/* %{buildroot}%{_sysconfdir}/fail2ban/$d/
done

# Portknock-related utilities
install -d %{buildroot}%{_bindir}/
install -m 0755 setup/usr/bin/issabel-portknock* %{buildroot}%{_bindir}/
install -d %{buildroot}/usr/src/portknock-client-sample/
install -m 0644 setup/usr/src/portknock-client-sample/* %{buildroot}/usr/src/portknock-client-sample/

# Everything above is installed; the installer only needs setup/db and
# setup/installer.php.
rm -rf setup/usr setup/etc

# The following folder should contain all the data that is required by the installer,
# that cannot be handled by RPM.
install -d %{buildroot}/usr/share/issabel/module_installer/%{name}-%{version}-%{release}/
mv setup/ menu.xml %{buildroot}/usr/share/issabel/module_installer/%{name}-%{version}-%{release}/

%pre
mkdir -p /usr/share/issabel/module_installer/%{name}-%{version}-%{release}/
touch /usr/share/issabel/module_installer/%{name}-%{version}-%{release}/preversion_%{modname}.info
if [ $1 -eq 2 ]; then
    rpm -q --queryformat='%%{VERSION}-%%{RELEASE}' %{name} > /usr/share/issabel/module_installer/%{name}-%{version}-%{release}/preversion_%{modname}.info
fi

%post
pathModule="/usr/share/issabel/module_installer/%{name}-%{version}-%{release}"
preversion=$(cat "$pathModule/preversion_%{modname}.info" 2>/dev/null)
rm -f "$pathModule/preversion_%{modname}.info"

# Add module to Issabel menus.
issabel-menumerge "$pathModule/menu.xml"

if [ $1 -eq 1 ]; then #install
    issabel-dbprocess "install" "$pathModule/setup/db"
elif [ $1 -eq 2 ]; then #update
    issabel-dbprocess "update" "$pathModule/setup/db" "$preversion"
fi

# jails table, legacy columns and attacks.db (asterisk 0640). The firewall
# active flag (tmp_execute.first_time) carries over from the el8 iptables
# package: issabel-firewall.service (fwconfig --boot) loads the nftables
# version of the same rules at the next boot. Every file it touches belongs
# to asterisk, so it runs as asterisk, without a shell, in its own session.
if ! setsid -w runuser -u asterisk -- /usr/bin/php "$pathModule/setup/installer.php" ; then
    echo "WARNING: $pathModule/setup/installer.php reported errors" >&2
fi

# fail2ban configuration is root's: the el8 package made jail.d group-writable
# by asterisk and issabel.conf asterisk-owned (a root command execution path).
# The banaction comes from jail.d/issabel.conf, not from a jail.local block.
chown root:root /etc/fail2ban/jail.d /etc/fail2ban/jail.d/issabel.conf 2>/dev/null || :
chmod 0755 /etc/fail2ban/jail.d 2>/dev/null || :
chmod 0644 /etc/fail2ban/jail.d/issabel.conf 2>/dev/null || :
# BEGIN jail.d audit
# A jail.d entry planted while el8 left the directory writable by asterisk
# would run commands as root (actions): move every entry that is not
# root-owned, or is group/other-writable, out of fail2ban's *.conf/*.local
# names, and say so.
find /etc/fail2ban/jail.d -mindepth 1 -maxdepth 1 ! -name issabel.conf ! -name '*.quarantine' \
    \( ! -user root -o \( ! -type l -perm /022 \) \) -print0 2>/dev/null |
while IFS= read -r -d '' f ; do
    mv -f -- "$f" "$f.quarantine" &&
        echo "WARNING: $f was not root-owned or was writable by others: moved to $f.quarantine" >&2
done
# END jail.d audit
if [ -f /etc/fail2ban/jail.local ] && grep -q '^#START issabel' /etc/fail2ban/jail.local ; then
    sed -i '/^#START issabel/,/^#END issabel/d' /etc/fail2ban/jail.local
fi

# chan_sip allowguest=no when unset (prints "not applicable" on PJSIP-only
# systems, where it writes nothing).
/usr/share/issabel/privileged/anonymoussip --conddisable >/dev/null || :

# /etc/asterisk/keys/asterisk.pem for Asterisk TLS when it does not exist yet.
/usr/share/issabel/privileged/ssl_certbot writeasteriskcert || :

# Units are enabled, never started here (image builds have no running
# systemd and no CAP_NET_ADMIN): the firewall loads at the next boot, or when
# the administrator activates it from Security >> Firewall Rules.
systemctl daemon-reload >/dev/null 2>&1 || :
systemctl enable issabel-firewall.service >/dev/null 2>&1 || :
systemctl enable issabel-portknock.service >/dev/null 2>&1 || :
systemctl enable fail2ban.service >/dev/null 2>&1 || :

if [ $1 -eq 2 ]; then #upgrade
    # An active nftables firewall is reloaded with the new rule generator.
    if /usr/share/issabel/privileged/fwconfig --isactive >/dev/null 2>&1 ; then
        echo "Restarting Firewall"
        /usr/share/issabel/privileged/fwconfig --load || :
    fi
    # jail.d/issabel.conf is %config(noreplace): switch a kept el8 file from
    # the iptables action to nftables-issabel before fail2ban restarts.
    /usr/share/issabel/privileged/fb_client migrate >/dev/null || :
    systemctl try-restart fail2ban.service >/dev/null 2>&1 || :
fi

%preun
if [ $1 -eq 0 ] ; then # Validation for desinstall this rpm
  systemctl --no-reload disable --now issabel-portknock.service >/dev/null 2>&1 || :
  systemctl --no-reload disable issabel-firewall.service >/dev/null 2>&1 || :
  # erase only: remove the Issabel ruleset (bans included); upgrades keep it
  nft delete table inet issabel >/dev/null 2>&1 || :

  pathModule="/usr/share/issabel/module_installer/%{name}-%{version}-%{release}"
  echo "Delete Security menus"
  issabel-menuremove "%{modname}"

  echo "Dump and delete %{name} databases"
  issabel-dbprocess "delete" "$pathModule/setup/db"
fi

%postun
systemctl daemon-reload >/dev/null 2>&1 || :

%files
%defattr(-, root, root, -)
/var/www/html/modules/sec_*
/usr/share/issabel/module_installer/*
%attr(0755, root, root) /usr/share/issabel/privileged/*
%{_unitdir}/issabel-*.service
%attr(0755, root, root) %{_libexecdir}/issabel-*
%attr(0644, root, root) %{_sysconfdir}/cron.d/issabel-portknock.cron
%attr(0755, root, root) %{_sysconfdir}/cron.daily/renewssl
%attr(0755, root, root) %{_sysconfdir}/cron.daily/purgeattacks
%config(noreplace) %attr(0644, root, root) %{_sysconfdir}/fail2ban/action.d/*.conf
%config(noreplace) %attr(0644, root, root) %{_sysconfdir}/fail2ban/filter.d/*.conf
%config(noreplace) %attr(0644, root, root) %{_sysconfdir}/fail2ban/jail.d/issabel.conf
%attr(0755, root, root) %{_bindir}/issabel-portknock-cleanup
%attr(0755, root, root) %{_bindir}/issabel-portknock-validate
/usr/src/portknock-client-sample

%changelog
* Thu Nov 19 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-17
- Portuguese (br) sec_advanced_settings br.lang had a PHP syntax error: every page of the
  module failed in that language on PHP 8.

* Thu Nov 19 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-16
- Firewall: SUBMISSION (TCP 587) port and ACCEPT rule before the catch-all, for
  the authenticated mail submission of issabel-email (fail2ban postfix-sasl
  already watches it).

* Thu Nov 19 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-15
- Port knocking users: a failed deletion shows the form with the error (the
  page was blank).
- Let's Encrypt help: one domain, as the form accepts.

* Thu Nov 19 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-14
- Advanced settings: when a step of the database password change fails, the
  earlier steps are undone (MariaDB and the configuration files no longer
  end up with different passwords).

* Thu Nov 19 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-13
- Firewall upgrades add the SIP-TCP 5060 and SIP-TLS 5061 ports and their
  ACCEPT rules (only new installations had them).

* Thu Nov 19 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-12
- issabel-portknock-validate/-cleanup (root) no longer open acl.db or
  iptables.db, which asterisk owns: the queries run in a child as asterisk.

* Thu Nov 19 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-11
- Firewall: a REJECT/DROP limited to one interface is not the catch-all.

* Thu Nov 19 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-10
- Firewall: a new rule is placed before the final catch-all REJECT/DROP of
  its chain (appended after it, it never matched until reordered).

* Thu Nov 19 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-9
- issabel-f2b-nft runs PHP with the CLI opcache off: confined in fail2ban_t
  under SELinux, the opcache shared memory was denied, PHP died and no
  fail2ban ban ever reached nftables.

* Wed Nov 18 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-8
- Weak keys: the secret UPDATE compares the device id as text; with a PJSIP
  trunk in the sip table MariaDB (strict mode) refused it ("Truncated
  incorrect DECIMAL value: 'pjsip-1'").

* Wed Nov 18 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-7
- issabel-portknock-validate refuses a user whose md5_password is empty or
  not 32 hex characters (exit 5, as an unknown user): the framework keeps
  the MD5 only for portknock users, and an empty value would have made
  sha256('') the AES key.

* Wed Nov 18 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-6
- jQuery 3: sec_rules toastr binds with .on() instead of .hover()/.click()
  (no jquery-migrate warning).

* Wed Nov 18 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-5
- jQuery 3: jquery.ibutton replaced by an on/off switch; sec_rules Chosen
  and DataTables patched for jQuery 3; module JS ported to jQuery 3.
- Requires issabel-framework >= 5.0.0-11 (jQuery 3.7.1, jQuery UI 1.14.2).

* Wed Nov 18 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-4
- fail2ban: jails banning the same address share its nftables element
  per jail (action passes <name>; root-only /run/issabel-f2b-nft): an
  unban from one jail keeps the others' bans and the element lasts as
  long as the longest ban. fb_client setjail replaces multi-line values
  whole; migrate gives an upgraded [asterisk] jail a single action.
- %%post quarantines jail.d entries that are not root-owned or are
  writable by others (planted while el8 left jail.d group-writable).
- Port knocking: knocks older/newer than 300 s or not newer than the last
  accepted one (same user and address) are refused (no replay); the Go
  sample client always pads PKCS7 and checks its errors.
- ssl_certbot: asterisk.pem is written by the asterisk user (runuser),
  never by root inside the asterisk-owned /etc/asterisk/keys.
- Requires php-process; Requires(post) findutils.

* Sun Nov 15 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-3
- Firewall: the whitelist and fail2ban sets come before the conntrack
  accept in the input chain, so a ban also cuts established flows;
  DHCPv6 replies (fe80::/10 udp 547 -> 546) accepted; ::/0 means any IPv6
  address only (0.0.0.0/0 and blank stay family-neutral); with firewalld
  running --load/--boot install the fail2ban-only table and report that
  the Issabel rules are not loaded (--load exits 1, --boot 0).
- certbot and python3-certbot-apache are Recommends (not installable on
  AlmaLinux 10.2 today); %%preun deletes table inet issabel on erase.
- issabel-portknock.service is skipped when udp-portknock is missing;
  default ignoreip "127.0.0.1 ::1"; one action (one attacks.db row) per ban
  in the asterisk jail; DB password change without a transaction around
  ALTER USER; English "Wrong Mask".

* Sun Nov 15 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 5.0.0-2
- EL10 packaging: Requires nftables instead of iptables, iptables-services
  and ipset-service; issabel-framework >= 5.0.0-6, issabel-pbx >= 5.0.0-6,
  issabel-system >= 5.0.0-7, issabel-reports, util-linux, php-cli, php-pdo,
  curl, unzip; php-pecl-geoip, GeoIP and issabel-portknock as Recommends.
- %%post: no /tmp/new_module, no chkconfig, no ipset service, no jail.local
  block; installer.php runs as asterisk (setsid/runuser, PDO) and replaces
  checkFields, updateDatabase, compareVersion and reloadIssabelconf;
  jail.d and jail.d/issabel.conf are root-owned again; issabel-firewall,
  issabel-portknock and fail2ban are enabled (not started); the el8
  firewall active flag in iptables.db is kept, so the nftables firewall
  loads at the next boot when the old one was active.
- %%files lists only this package's files (sec_* modules, units, helpers,
  fail2ban configuration as noreplace); queryformat escaped.
- ssl_certbot: validated arguments for every verb, argv-only certbot,
  asterisk.pem built from the certbot live files of the validated domain
  (or the mod_ssl default pair) through temp+rename, Asterisk reloaded with
  asterisk -rx only when the certificate changed.
- anonymoussip reports "not applicable" without chan_sip (Asterisk 21+);
  setadminpwd takes the password on stdin and rewrites files atomically;
  manage_geoip_key validates the key, stores it root 0600 and can download
  the GeoLite2 country CSV data.
