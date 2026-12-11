<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/*
 * fb_client (helper root, único escritor de jail.d/tlania.conf): validación de
 * argv, el archivo de jails que escribe (temp + rename, otras secciones conservadas),
 * argv de fail2ban-client/systemctl, y el jail.d/tlania.conf distribuido.
 *
 * Uso: php tests/f2b_client_test.php   (estado de salida 1 ante cualquier FAIL)
 */
require __DIR__.'/f2b_testlib.inc.php';

$FBCLIENT = "$REPO/setup/usr/share/tlania/privileged/fb_client";
$JAILS = "$REPO/setup/etc/fail2ban/jail.d/tlania.conf";

/* jail.d/tlania.conf distribuido */
$conf = parseF2bConf($JAILS);
ok(is_array($conf) && count($conf) >= 4, 'jail.d/tlania.conf parses');
$conf = is_array($conf) ? $conf : array();
$bad = array();
foreach ($conf as $jail => $opts) {
    if (!isset($opts['banaction']) || $opts['banaction'] !== 'nftables-tlania') $bad[] = $jail;
}
ok(count($conf) > 0 && count($bad) == 0, 'every jail uses banaction = nftables-tlania'.($bad ? ' ('.implode(',', $bad).')' : ''));
ok(!preg_match('/iptables/', (string)@file_get_contents($JAILS)), 'no iptables action left in jail.d');
foreach (array('asterisk', 'asterisk-ami', 'tlania-gui', 'sshd') as $j) ok(isset($conf[$j]), "jail [$j] present");
// El jail [asterisk] estándar de fail2ban ejecuta su acción dos veces (-tcp y -udp
// instancias): con nftables-tlania eso registraba dos filas en attacks.db por bloqueo.
ok(isset($conf['asterisk']['action']) && $conf['asterisk']['action'] === '%(banaction)s',
    'asterisk jail: a single action instance (action = %(banaction)s), one attacks.db row per ban');
$multi = array();
foreach ($conf as $jail => $opts) if (isset($opts['action']) && strpos($opts['action'], "\n") !== FALSE) $multi[] = $jail;
ok(count($multi) == 0, 'no jail declares several action instances'.($multi ? ' ('.implode(',', $multi).')' : ''));
ok(isset($conf['asterisk']['logpath']) && $conf['asterisk']['logpath'] === '/var/log/asterisk/messages',
    'asterisk jail reads /var/log/asterisk/messages (tlaniaPBX logger: notice,warning,error,security)');
ok(isset($conf['asterisk-ami']['logpath']) && $conf['asterisk-ami']['logpath'] === '/var/log/asterisk/messages',
    'asterisk-ami jail reads /var/log/asterisk/messages');
ok(isset($conf['tlania-gui']['logpath']) && $conf['tlania-gui']['logpath'] === '/var/log/tlania/audit.log',
    'tlania-gui jail reads /var/log/tlania/audit.log');
$foreign = array();
foreach ($conf as $jail => $opts) {
    foreach (preg_split('/\s+/', isset($opts['ignoreip']) ? $opts['ignoreip'] : '') as $ip) {
        if ($ip !== '' && $ip !== '127.0.0.1' && $ip !== '::1') $foreign[] = "$jail:$ip";
    }
}
ok(count($foreign) == 0, 'no public addresses whitelisted by default'.($foreign ? ' ('.implode(' ', $foreign).')' : ''));

/* --- fb_client -------------------------------------------------------- */
$sb = new Sandbox('fbclient');
$f2b = $sb->stub('fail2ban-client');
$systemctl = $sb->stub('systemctl');
$jailFile = "$sb->dir/tlania.conf";
$script = $sb->helper($FBCLIENT, array(
    '/usr/bin/fail2ban-client'          => $f2b,
    '/usr/bin/systemctl'                => $systemctl,
    '/etc/fail2ban/jail.d/tlania.conf' => $jailFile,
));

$FIXTURE = "# comment kept\n".
    "[asterisk]\nbanaction = nftables-tlania\nenabled = 1\nlogpath = /var/log/asterisk/messages\nmaxretry = 5\nbantime = 43200\nignoreip = 127.0.0.1\n\n".
    "[sshd]\nbanaction = nftables-tlania\nenabled = 1\nmaxretry = 5\nbantime = 43200\nignoreip = 127.0.0.1\n\n".
    "[asterisk-ami]\nbanaction = nftables-tlania\nenabled = 1\nfilter = asterisk-ami\nmaxretry = 5\nbantime = 43200\nignoreip = 127.0.0.1\n";
file_put_contents($jailFile, $FIXTURE);

// setjail sobre el grupo asterisk: cambian ambos jails asterisk, sshd intacto,
// findtime agregado dentro de cada sección, luego reload porque fail2ban está activo
list($rc, , $err) = runPhp($script, array('setjail', 'asterisk', '--enabled=0', '--maxretry=7',
    '--bantime=7200', '--findtime=600', '--ignoreip=127.0.0.1, 10.0.0.0/8  2001:DB8::/32,127.0.0.1'));
$expected = "# comment kept\n".
    "[asterisk]\nbanaction = nftables-tlania\nenabled = 0\nlogpath = /var/log/asterisk/messages\nmaxretry = 7\nbantime = 7200\nignoreip = 127.0.0.1 10.0.0.0/8 2001:db8::/32\nfindtime = 600\n\n".
    "[sshd]\nbanaction = nftables-tlania\nenabled = 1\nmaxretry = 5\nbantime = 43200\nignoreip = 127.0.0.1\n\n".
    "[asterisk-ami]\nbanaction = nftables-tlania\nenabled = 0\nfilter = asterisk-ami\nmaxretry = 7\nbantime = 7200\nignoreip = 127.0.0.1 10.0.0.0/8 2001:db8::/32\nfindtime = 600\n";
ok($rc === 0, 'setjail asterisk succeeds'.($rc ? " (rc=$rc $err)" : ''));
ok(file_get_contents($jailFile) === $expected, 'jail file content: asterisk + asterisk-ami updated, sshd and comments kept');
ok((fileperms($jailFile) & 0777) === 0644, 'jail file mode 0644');
ok(count(glob("$jailFile.tmp*")) == 0, 'no temporary file left');
ok($sb->calls() === array(array('systemctl', 'is-active', '--quiet', 'fail2ban.service'), array('fail2ban-client', 'reload')),
    'then systemctl is-active --quiet fail2ban.service and fail2ban-client reload (argv)');

// la segunda ejecución es estable (findtime reemplazado, no agregado otra vez); bantime permanente
$sb->reset();
runPhp($script, array('setjail', 'sshd', '--bantime=-1', '--findtime=900', '--ignoreip='));
$c = parseF2bConf($jailFile);
ok($c['sshd']['bantime'] === '-1' && $c['sshd']['findtime'] === '900' && $c['sshd']['ignoreip'] === ''
    && substr_count(file_get_contents($jailFile), 'findtime') == 3, 'setjail sshd: bantime -1, empty ignoreip, findtime added once');

// fail2ban detenido: archivo escrito, sin reload
$sb->reset();
$sb->stubExit('systemctl', 3);
list($rc) = runPhp($script, array('setjail', 'sshd', '--maxretry=3'));
$c = parseF2bConf($jailFile);
ok($rc === 0 && $c['sshd']['maxretry'] === '3' && $sb->calls() === array(array('systemctl', 'is-active', '--quiet', 'fail2ban.service')),
    'with fail2ban stopped the file changes and no reload runs');
unlink("$sb->dir/bin/systemctl.rc");

// cyrus ya no es un grupo ni un jail de Tlania: setjail lo rechaza (salida 2), sin tocar el archivo ni ejecutar nada
$before = file_get_contents($jailFile);
foreach (array('cyrus', 'cyrus-imap') as $unknown) {
    $sb->reset();
    list($rc) = runPhp($script, array('setjail', $unknown, '--maxretry=3'));
    ok($rc === 2 && file_get_contents($jailFile) === $before && count($sb->calls()) == 0,
        "setjail $unknown (unknown jail group) is rejected and changes nothing (rc $rc)");
}

// argumentos hostiles o inválidos: salida 2, archivo sin cambios, no se ejecuta nada
foreach (array(
    array('setjail', 'asterisk', "--ignoreip=1.2.3.4\n[sshd]\nenabled = 0"),
    array('setjail', 'asterisk', '--ignoreip=1.2.3.4 evil.example.com'),
    array('setjail', 'asterisk', '--ignoreip=10.0.0.0/33'),
    array('setjail', 'asterisk', '--ignoreip=10.0.0.0/08'),
    array('setjail', 'asterisk', '--maxretry=5 x'),
    array('setjail', 'asterisk', '--maxretry=0'),
    array('setjail', 'asterisk', '--maxretry=05'),
    array('setjail', 'asterisk', '--bantime=abc'),
    array('setjail', 'asterisk', '--bantime=0'),
    array('setjail', 'asterisk', '--findtime=-5'),
    array('setjail', 'asterisk', '--enabled=yes'),
    array('setjail', 'asterisk', '--enabled=1', '--enabled=0'),
    array('setjail', 'asterisk', '--action=iptables[name=x]'),
    array('setjail', 'asterisk', '--banaction=x'),
    array('setjail', 'asterisk'),
    array('setjail', 'sshd; id', '--maxretry=3'),
    array('setjail', 'DEFAULT', '--maxretry=3'),
    array('status', 'bogus'),
    array('status', '../../etc/passwd'),
    array('unban', 'sshd', '1.2.3.4 -x'),
    array('unban', 'sshd', '1.2.3.4/24'),
    array('unban', 'nojail', '1.2.3.4'),
    array('reload', 'now'),
    array('exec', 'id'),
    array()) as $args) {
    $before = file_get_contents($jailFile);
    $sb->reset();
    list($rc) = runPhp($script, $args);
    ok($rc === 2 && file_get_contents($jailFile) === $before && count($sb->calls()) == 0,
        'rejected: '.str_replace("\n", '\n', implode(' ', $args)));
}

// status: solo se imprimen las direcciones válidas de "Banned IP list"
$sb->reset();
$sb->stubOutput('fail2ban-client', "Status for the jail: sshd\n|- Filter\n`- Actions\n   |- Currently banned:\t2\n   `- Banned IP list:\t203.0.113.5 2001:db8::1 bad;ip\n");
list($rc, $out) = runPhp($script, array('status', 'sshd'));
ok($rc === 0 && $out === "203.0.113.5 2001:db8::1\n" && $sb->calls() === array(array('fail2ban-client', 'status', 'sshd')),
    'status sshd prints the banned addresses');
unlink("$sb->dir/bin/fail2ban-client.out");

// argv de unban, reload, start, stop, isactive
$cases = array(
    array(array('unban', 'tlania-gui', '2001:DB8::1'), array(array('fail2ban-client', 'set', 'tlania-gui', 'unbanip', '2001:db8::1'))),
    array(array('reload'), array(array('fail2ban-client', 'reload'))),
    array(array('start'), array(array('systemctl', 'enable', '--now', 'fail2ban.service'))),
    array(array('stop'), array(array('systemctl', 'disable', '--now', 'fail2ban.service'))),
);
foreach ($cases as $case) {
    $sb->reset();
    list($rc) = runPhp($script, $case[0]);
    ok($rc === 0 && $sb->calls() === $case[1], implode(' ', $case[0]).' runs '.implode(' ', $case[1][0]));
}
$sb->reset();
list($rc, $out) = runPhp($script, array('isactive'));
ok($rc === 0 && $out === "enabled\n", 'isactive prints enabled when the unit is active');
$sb->stubExit('systemctl', 3);
list($rc, $out) = runPhp($script, array('isactive'));
ok($rc === 1 && $out === "disabled\n", 'isactive prints disabled (exit 1) when it is not');
unlink("$sb->dir/bin/systemctl.rc");

// migrate: actualización desde la acción iptables
file_put_contents($jailFile, "[asterisk]\nbanaction = iptables-multiport-tlania\nmaxretry = 5\nport = 0:65535\n[tlania-gui]\nbanaction = iptables-multiport-tlania\nenabled = 1\nport = 80,443\n[sshd]\nenabled = 1\n");
$sb->reset();
list($rc) = runPhp($script, array('migrate'));
ok($rc === 0 && file_get_contents($jailFile) ===
    "[asterisk]\nbanaction = nftables-tlania\nmaxretry = 5\naction = %(banaction)s\n[tlania-gui]\nbanaction = nftables-tlania\nenabled = 1\n[sshd]\nenabled = 1\nbanaction = nftables-tlania\n",
    'migrate switches every jail to nftables-tlania, drops port, single action in [asterisk]');

// migrate sobre un jail [asterisk] el8 con la acción de dos líneas tcp/udp de fail2ban:
// ambas líneas reemplazadas por una sola acción (una fila en attacks.db por bloqueo)
file_put_contents($jailFile, "[asterisk]\nbanaction = iptables-multiport-tlania\n".
    "action = %(banaction)s[name=asterisk-tcp, protocol=\"tcp\"]\n         %(banaction)s[name=asterisk-udp, protocol=\"udp\"]\n".
    "maxretry = 5\n[sshd]\nenabled = 1\n");
list($rc) = runPhp($script, array('migrate'));
ok($rc === 0 && file_get_contents($jailFile) ===
    "[asterisk]\nbanaction = nftables-tlania\naction = %(banaction)s\nmaxretry = 5\n[sshd]\nenabled = 1\nbanaction = nftables-tlania\n",
    'migrate: upgraded [asterisk] jail gets a single action = %(banaction)s (continuation line dropped)');
file_put_contents($jailFile, "[asterisk]\nbanaction = nftables-tlania\nmaxretry = 5\n");
list($rc) = runPhp($script, array('migrate'));
$c = parseF2bConf($jailFile);
ok($rc === 0 && isset($c['asterisk']['action']) && $c['asterisk']['action'] === '%(banaction)s',
    'migrate: [asterisk] without an action line gets action = %(banaction)s');

// setjail sobre un ignoreip multilínea escrito a mano: cada línea de continuación se
// reemplaza; otros valores multilínea y el resto de la sección se conservan
file_put_contents($jailFile, "[sshd]\nenabled = 1\nignoreip = 127.0.0.1\n           10.0.0.0/8\n\t192.168.0.0/16\n".
    "logpath = /var/log/secure\n          /var/log/messages\nmaxretry = 5\n\n[asterisk]\nenabled = 1\nignoreip = 127.0.0.1\n");
$sb->reset();
$sb->stubExit('systemctl', 3);
list($rc) = runPhp($script, array('setjail', 'sshd', '--ignoreip=203.0.113.9'));
unlink("$sb->dir/bin/systemctl.rc");
ok($rc === 0 && file_get_contents($jailFile) ===
    "[sshd]\nenabled = 1\nignoreip = 203.0.113.9\nlogpath = /var/log/secure\n          /var/log/messages\nmaxretry = 5\n\n[asterisk]\nenabled = 1\nignoreip = 127.0.0.1\n",
    'setjail: multi-line ignoreip fully replaced, multi-line logpath and other sections kept');
$c = parseF2bConf($jailFile);
ok($c['sshd']['ignoreip'] === '203.0.113.9' && $c['sshd']['maxretry'] === '5', 'setjail: fail2ban reads the new ignoreip only');

/* localnets: las redes privadas (RFC 1918) de las interfaces del equipo se
 * agregan a la lista blanca de los jails que conservan la de fábrica (127.0.0.1 ::1);
 * las listas que el administrador cambió no se tocan. Las interfaces vienen de
 * net_get_interfaces(), que la prueba sustituye por un arreglo fijo. */
$IFACES = array(
    'lo'   => array('unicast' => array(array('family' => 2, 'address' => '127.0.0.1', 'netmask' => '255.0.0.0'),
                                       array('family' => 10, 'address' => '::1', 'netmask' => 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'))),
    'eth0' => array('unicast' => array(array('family' => 17),
                                       array('family' => 2, 'address' => '192.168.1.10', 'netmask' => '255.255.255.0'),
                                       array('family' => 10, 'address' => 'fd00::10', 'netmask' => 'ffff:ffff:ffff:ffff::'))),
    'eth1' => array('unicast' => array(array('family' => 2, 'address' => '203.0.113.5', 'netmask' => '255.255.255.0'),
                                       array('family' => 2, 'address' => '10.20.30.40', 'netmask' => '255.255.0.0'))),
    'eth2' => array('unicast' => array(array('family' => 2, 'address' => '172.20.1.2', 'netmask' => '255.255.255.252'))),
);
function localnetsScript($script, $ifaces)
{
    if (is_null($script)) return NULL;
    $code = file_get_contents($script);
    if (strpos($code, 'net_get_interfaces()') === FALSE) return NULL;
    $dst = dirname($script).'/fb_client_localnets';
    file_put_contents($dst, str_replace('net_get_interfaces()', var_export($ifaces, TRUE), $code));
    return $dst;
}
$lnScript = localnetsScript($script, $IFACES);
ok(!is_null($lnScript), 'fb_client reads the interfaces with net_get_interfaces()');
file_put_contents($jailFile, "[asterisk]\nenabled = 1\nignoreip = 127.0.0.1 ::1\n\n[sshd]\nenabled = 1\nignoreip = 127.0.0.1 ::1 203.0.113.9\n\n".
    "[tlania-gui]\nenabled = 1\nignoreip = ::1, 127.0.0.1\n");
$sb->reset();
list($rc, $out, $err) = runPhp($lnScript, array('localnets'));
ok($rc === 0 && file_get_contents($jailFile) ===
    "[asterisk]\nenabled = 1\nignoreip = 127.0.0.1 ::1 10.20.0.0/16 172.20.1.0/30 192.168.1.0/24\n\n".
    "[sshd]\nenabled = 1\nignoreip = 127.0.0.1 ::1 203.0.113.9\n\n".
    "[tlania-gui]\nenabled = 1\nignoreip = 127.0.0.1 ::1 10.20.0.0/16 172.20.1.0/30 192.168.1.0/24\n",
    'localnets: private networks added to factory-default lists only (public network and custom list untouched)'.($rc ? " (rc=$rc $err)" : ''));
ok($out === "10.20.0.0/16 172.20.1.0/30 192.168.1.0/24\n", 'localnets prints the local networks');
ok($sb->calls() === array(array('systemctl', 'is-active', '--quiet', 'fail2ban.service'), array('fail2ban-client', 'reload')),
    'localnets reloads fail2ban when it changed the file and fail2ban is active');
$before = file_get_contents($jailFile);
$sb->reset();
list($rc) = runPhp($lnScript, array('localnets'));
ok($rc === 0 && file_get_contents($jailFile) === $before && count($sb->calls()) == 0, 'localnets is idempotent (second run: no change, no reload)');
// R-30: un jail de otro archivo de jail.d que se lee antes de tlania.conf (roundcube-auth, que
// escribe tlania-email_admin en tlania-webmail.conf) con la lista de fábrica recibe las redes en una
// sección de tlania.conf, que fail2ban lee después; ese otro archivo no se toca y una lista cambiada se respeta
$webmail = "# Tlania webmail: written by tlania-webmail-config (tlania-email_admin).\n[roundcube-auth]\nbanaction = nftables-tlania\n".
    "enabled = 1\nfilter = roundcube-auth\nlogpath = /var/lib/roundcube/logs/userlogins.log\nmaxretry = 5\nbantime = 43200\nignoreip = 127.0.0.1 ::1\n";
file_put_contents("$sb->dir/tlania-webmail.conf", $webmail);
file_put_contents("$sb->dir/custom.conf", "[custom-jail]\nenabled = 1\nignoreip = 127.0.0.1 ::1 198.51.100.7\n");
file_put_contents($jailFile, "[asterisk]\nenabled = 1\nignoreip = 127.0.0.1 ::1\n");
$sb->reset();
list($rc, $out, $err) = runPhp($lnScript, array('localnets'));
$nets = '10.20.0.0/16 172.20.1.0/30 192.168.1.0/24';
$got = file_get_contents($jailFile);
$all = array();
foreach (array("$sb->dir/tlania-webmail.conf", "$sb->dir/custom.conf", $jailFile) as $f)   // orden de lectura de fail2ban
    foreach ((array)parseF2bConf($f) as $jail => $opts) $all[$jail] = array_merge(isset($all[$jail]) ? $all[$jail] : array(), $opts);
ok($rc === 0 && isset($all['roundcube-auth']['ignoreip']) && $all['roundcube-auth']['ignoreip'] === "127.0.0.1 ::1 $nets"
        && $all['asterisk']['ignoreip'] === "127.0.0.1 ::1 $nets",
    'R-30: localnets gives roundcube-auth (jail.d/tlania-webmail.conf) the local networks too ('.json_encode($got).($rc ? " rc=$rc $err" : '').')');
ok(file_get_contents("$sb->dir/tlania-webmail.conf") === $webmail, 'R-30: localnets leaves jail.d/tlania-webmail.conf untouched');
ok($all['custom-jail']['ignoreip'] === '127.0.0.1 ::1 198.51.100.7' && strpos($got, 'custom-jail') === FALSE,
    'R-30: a jail of another file with a changed list is not overridden');
ok(strcmp('tlania-webmail.conf', 'tlania.conf') < 0 && strcmp('custom.conf', 'tlania.conf') < 0,
    'R-30: fail2ban reads jail.d/*.conf sorted, so tlania.conf comes after tlania-webmail.conf');
$before = file_get_contents($jailFile);
$sb->reset();
list($rc) = runPhp($lnScript, array('localnets'));
ok($rc === 0 && file_get_contents($jailFile) === $before && count($sb->calls()) == 0,
    'R-30: localnets stays idempotent with the roundcube-auth section');
unlink("$sb->dir/tlania-webmail.conf");
unlink("$sb->dir/custom.conf");
// sin redes privadas (solo una dirección pública): nada cambia
$noLan = localnetsScript($script, array('lo' => $IFACES['lo'], 'eth1' => array('unicast' => array($IFACES['eth1']['unicast'][0]))));
file_put_contents($jailFile, "[asterisk]\nenabled = 1\nignoreip = 127.0.0.1 ::1\n");
$sb->reset();
list($rc, $out) = runPhp($noLan, array('localnets'));
ok($rc === 0 && file_get_contents($jailFile) === "[asterisk]\nenabled = 1\nignoreip = 127.0.0.1 ::1\n" && $out === "\n" && count($sb->calls()) == 0,
    'localnets without private networks changes nothing');
$sb->reset();
list($rc) = runPhp($lnScript, array('localnets', '10.0.0.0/8'));
ok($rc === 2 && count($sb->calls()) == 0, 'rejected: localnets 10.0.0.0/8 (takes no arguments)');

/* --- getjails: valores actuales del archivo de jails por grupo de la interfaz web ---
 * El administrador web mostraba la copia de la tabla jails (127.0.0.1 ::1, 12 h) aunque el
 * archivo tuviera otra lista (redes locales de localnets, cambios del técnico); al guardar,
 * esa copia reemplazaba la lista real. getjails da los valores del primer jail de cada grupo. */
file_put_contents($jailFile, "[asterisk]\nenabled = 1\nmaxretry = 5\nbantime = 43200\nignoreip = 127.0.0.1 ::1 192.168.1.0/24\n\n".
    "[sshd]\nenabled = false\nmaxretry = 3\nbantime = 7200\nfindtime = 600\nignoreip = 127.0.0.1\n           203.0.113.7\n\n".
    "[apache-auth]\nenabled = 1\nmaxretry = 4\nbantime = 3600\nignoreip = 127.0.0.1 ::1\n\n[tlania-gui]\nmaxretry = 9\n");
$before = file_get_contents($jailFile);
$sb->reset();
list($rc, $out, $err) = runPhp($script, array('getjails'));
ok($rc === 0 && $out ===
    "asterisk\tenabled\t1\nasterisk\tmaxretry\t5\nasterisk\tbantime\t43200\nasterisk\tignoreip\t127.0.0.1 ::1 192.168.1.0/24\n".
    "sshd\tenabled\tfalse\nsshd\tmaxretry\t3\nsshd\tbantime\t7200\nsshd\tfindtime\t600\nsshd\tignoreip\t127.0.0.1 203.0.113.7\n".
    "apache\tenabled\t1\napache\tmaxretry\t4\napache\tbantime\t3600\napache\tignoreip\t127.0.0.1 ::1\n",
    'getjails prints group, key and current value of the first jail of each group (continuation lines joined)'.($rc ? " (rc=$rc $err)" : ' '.json_encode($out)));
ok(file_get_contents($jailFile) === $before && count($sb->calls()) == 0, 'getjails reads only: file unchanged, nothing run');
list($rc) = runPhp($script, array('getjails', 'sshd'));
ok($rc === 2, 'rejected: getjails sshd (takes no arguments)');

/* --- banned: todas las direcciones bloqueadas en una llamada ---------------------------
 * IPs Bloqueadas solo preguntaba por 7 jails: un bloqueo de roundcube-auth (webmail) o de
 * apache-noscript no aparecía y no se podía quitar desde la web. */
$sb->reset();
$sb->stubOutput('fail2ban-client', "[{'sshd': ['198.51.100.23']}, {'apache-auth': []}, {'apache-noscript': ['198.51.100.24']}, ".
    "{'roundcube-auth': ['203.0.113.50', '2001:DB8::1']}, {'tlania-gui': ['192.0.2.99']}, {'custom': ['192.0.2.1']}, {'asterisk': ['bad;ip']}]\n");
list($rc, $out, $err) = runPhp($script, array('banned'));
ok($rc === 0 && $out === "sshd 198.51.100.23\napache-noscript 198.51.100.24\nroundcube-auth 203.0.113.50\nroundcube-auth 2001:db8::1\ntlania-gui 192.0.2.99\n"
    && $sb->calls() === array(array('fail2ban-client', 'banned')),
    'banned prints "JAIL IP" for every known jail from one fail2ban-client banned call'.($rc ? " (rc=$rc $err)" : ' '.json_encode($out)));
unlink("$sb->dir/bin/fail2ban-client.out");
$sb->stubExit('fail2ban-client', 255);
list($rc, $out) = runPhp($script, array('banned'));
ok($rc === 1 && $out === '', 'banned fails (exit 1, no output) when fail2ban-client fails');
unlink("$sb->dir/bin/fail2ban-client.rc");
$sb->reset();
list($rc) = runPhp($script, array('unban', 'roundcube-auth', '203.0.113.50'));
ok($rc === 0 && $sb->calls() === array(array('fail2ban-client', 'set', 'roundcube-auth', 'unbanip', '203.0.113.50')),
    'unban roundcube-auth (webmail jail) runs fail2ban-client set roundcube-auth unbanip');
$sb->reset();
list($rc) = runPhp($script, array('setjail', 'roundcube-auth', '--maxretry=3'));
ok($rc === 2 && count($sb->calls()) == 0, 'rejected: setjail roundcube-auth (its jail file belongs to tlania-email_admin)');

/* --- R6: bloqueo del archivo de jails ----------------------------------------------------
 * setjail (web) y localnets (dispatcher de NetworkManager / primer arranque) leen, cambian y
 * reescriben jail.d/tlania.conf; sin bloqueo, dos ejecuciones simultáneas pierden un cambio. */
$lk = new Sandbox('fblock');
$lkF2b = $lk->stub('fail2ban-client');
$lkCtl = $lk->stub('systemctl');
$lk->stubExit('systemctl', 3);          // fail2ban detenido: sin reload
$lkJail = "$lk->dir/tlania.conf";
$lkLock = "$lk->dir/tlania.conf.lock";
$lkScript = $lk->helper($FBCLIENT, array(
    '/usr/bin/fail2ban-client'          => $lkF2b,
    '/usr/bin/systemctl'                => $lkCtl,
    '/etc/fail2ban/jail.d/tlania.conf' => $lkJail,
    '/run/lock/tlania-fail2ban-jails.lock' => $lkLock,
));
// Espera máxima reducida a 1 s y una pausa entre la lectura y la escritura, para que las
// ejecuciones simultáneas se crucen siempre
$code = file_get_contents($lkScript);
$code = str_replace("define('LOCK_WAIT', 10);", "define('LOCK_WAIT', 1);", $code);
$code = str_replace('$ini = readJailFile();', '$ini = readJailFile(); usleep(400000);', $code);
$code = str_replace('net_get_interfaces()', var_export($IFACES, TRUE), $code);
file_put_contents($lkScript, $code);
$LKFIX = "[asterisk]\nenabled = 1\nmaxretry = 5\nignoreip = 127.0.0.1 ::1\n\n[sshd]\nenabled = 1\nmaxretry = 5\nignoreip = 127.0.0.1 ::1 203.0.113.7\n";
file_put_contents($lkJail, $LKFIX);
function startPhp($script, array $args)
{
    $cmd = array_merge(array(PHP_BINARY, '-d', 'display_errors=stderr', $script), $args);
    $p = proc_open($cmd, array(0 => array('file', '/dev/null', 'r'), 1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes);
    return array($p, $pipes);
}
function waitPhp(array $h)
{
    list($p, $pipes) = $h;
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    return array(proc_close($p), $out, $err);
}
$hs = array(startPhp($lkScript, array('setjail', 'asterisk', '--maxretry=7')),
            startPhp($lkScript, array('setjail', 'sshd', '--maxretry=9')),
            startPhp($lkScript, array('localnets')));
$rcs = array();
foreach ($hs as $h) { $r = waitPhp($h); $rcs[] = $r[0]; }
$c = parseF2bConf($lkJail);
ok($rcs === array(0, 0, 0) && $c['asterisk']['maxretry'] === '7' && $c['sshd']['maxretry'] === '9'
    && $c['asterisk']['ignoreip'] === '127.0.0.1 ::1 10.20.0.0/16 172.20.1.0/30 192.168.1.0/24'
    && $c['sshd']['ignoreip'] === '127.0.0.1 ::1 203.0.113.7',
    'R6: concurrent setjail asterisk, setjail sshd and localnets: no update is lost ('.json_encode(array($rcs, file_get_contents($lkJail))).')');
ok(is_file($lkLock) && count(glob("$lkJail.tmp*")) == 0, 'R6: the lock file is outside jail.d and no temporary file is left');
// Otro proceso tiene el bloqueo: espera acotada (LOCK_WAIT) y error claro, archivo sin cambios
file_put_contents($lkJail, $LKFIX);
$fh = fopen($lkLock, 'c');
flock($fh, LOCK_EX);
$t0 = microtime(TRUE);
list($rc, $out, $err) = runPhp($lkScript, array('setjail', 'sshd', '--maxretry=4'));
$dt = microtime(TRUE) - $t0;
ok($rc === 1 && strpos($err, 'ERR: jail file is locked by another fb_client run') !== FALSE && file_get_contents($lkJail) === $LKFIX,
    'R6: setjail while another run holds the lock exits 1 with a clear error and leaves the file unchanged'.' '.json_encode(array($rc, $err)));
ok($dt >= 0.9 && $dt < 5, sprintf('R6: the wait for the lock is bounded (%.1f s with LOCK_WAIT 1)', $dt));
list($rc, , $err) = runPhp($lkScript, array('localnets'));
ok($rc === 1 && strpos($err, 'ERR: jail file is locked') !== FALSE && file_get_contents($lkJail) === $LKFIX,
    'R6: localnets also waits for the lock and fails clearly');
flock($fh, LOCK_UN);
fclose($fh);
list($rc) = runPhp($lkScript, array('setjail', 'sshd', '--maxretry=4'));
$c = parseF2bConf($lkJail);
ok($rc === 0 && $c['sshd']['maxretry'] === '4', 'R6: once the lock is released setjail works again');

finish();
