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
 * Port knocking: tlania-portknock.service y su launcher (un
 * udp-portknock por interfaz validada, solo argv), tlania-portknock-validate
 * y tlania-portknock-cleanup (entrada validada, SQL preparado, fwconfig
 * mediante argv), el archivo cron y el script SysV eliminado.
 *
 * Uso: php tests/pk_portknock_test.php   (estado de salida 1 ante cualquier FAIL)
 */
require __DIR__.'/f2b_testlib.inc.php';

$LAUNCHER = "$REPO/setup/usr/libexec/tlania-portknock-launcher";
$VALIDATE = "$REPO/setup/usr/bin/tlania-portknock-validate";
$CLEANUP = "$REPO/setup/usr/bin/tlania-portknock-cleanup";
$UNIT = "$REPO/setup/usr/lib/systemd/system/tlania-portknock.service";

/* --- archivos de empaquetado ------------------------------------------ */
ok(!file_exists("$REPO/setup/etc/rc.d") && !file_exists("$REPO/setup/etc/init.d"), 'SysV init script removed (no rc.d/init.d in setup/etc)');
$unit = is_file($UNIT) ? parseF2bConf($UNIT) : array();
ok(isset($unit['Service']['ExecStart']) && $unit['Service']['ExecStart'] === '/usr/libexec/tlania-portknock-launcher',
    'unit ExecStart is the launcher');
ok(isset($unit['Service']['Type'], $unit['Service']['RemainAfterExit'], $unit['Service']['KillMode'])
    && $unit['Service']['Type'] === 'oneshot' && $unit['Service']['RemainAfterExit'] === 'yes'
    && $unit['Service']['KillMode'] === 'control-group',
    'unit is oneshot + RemainAfterExit with KillMode=control-group (stop kills the daemonized listeners)');
ok(isset($unit['Install']['WantedBy']) && $unit['Install']['WantedBy'] === 'multi-user.target', 'unit WantedBy=multi-user.target');
ok(isset($unit['Unit']['ConditionFileIsExecutable']) && $unit['Unit']['ConditionFileIsExecutable'] === '/usr/sbin/udp-portknock',
    'unit ConditionFileIsExecutable=/usr/sbin/udp-portknock (skipped, not failed, without tlania-portknock)');
$cron = (string)@file_get_contents("$REPO/setup/etc/cron.d/tlania-portknock.cron");
ok(preg_match('/^0 \* \* \* \* root \/usr\/bin\/tlania-portknock-cleanup\n\z/m', $cron) === 1,
    'cron.d entry: root, absolute path, no arguments, newline-terminated');
$purge = (string)@file_get_contents("$REPO/setup/etc/cron.daily/purgeattacks");
ok(strpos($purge, '/usr/sbin/runuser -u asterisk -- /usr/bin/sqlite3') !== FALSE, 'purgeattacks runs sqlite3 as asterisk');

$pkif = (string)@file_get_contents("$REPO/modules/sec_portknock_if/index.php");
ok(strpos($pkif, "\$_POST['eth_in'] = is_null(\$requested_eth_in) ? '' : \$requested_eth_in;") !== FALSE,
    "sec_portknock_if: an invalid eth_in becomes '' in the form, never NULL (no trim(null) deprecation)");
$arrLangModule = array();
include "$REPO/modules/sec_rules/lang/en.lang";
ok(isset($arrLangModule['Wrong Mask']) && $arrLangModule['Wrong Mask'] === 'Wrong Mask', 'sec_rules en.lang: "Wrong Mask" in English');

/* --- reinicio del servicio mediante el envoltorio del framework --------- */
// sudo -n -u root /usr/sbin/tlania-service <unit> <verb>: la única línea de sudo para servicios
// (sudoers de tlania-framework); /sbin/service generic-cloexec ya no existe.
require_once "$REPO/modules/sec_portknock_if/libs/paloSantoPortKnockInterfaces.class.php";
$pkTmp = sys_get_temp_dir().'/tlania-pk-restart-'.getmypid();
@mkdir($pkTmp, 0700);
file_put_contents("$pkTmp/sudo", "#!/bin/sh\nprintf '%s\\n' \"\$*\" >> ".escapeshellarg("$pkTmp/sudo.log")."\nexit \${SUDO_RC:-0}\n");
chmod("$pkTmp/sudo", 0755);
$oldPath = getenv('PATH');
putenv("PATH=$pkTmp:$oldPath");
$rOk = paloSantoPortKnockInterfaces::restartService();
putenv('SUDO_RC=1');
$rFail = paloSantoPortKnockInterfaces::restartService();
putenv('SUDO_RC');
putenv("PATH=$oldPath");
ok((string)@file_get_contents("$pkTmp/sudo.log") === str_repeat("-n -u root /usr/sbin/tlania-service tlania-portknock restart\n", 2),
    'portknock restart: sudo -n -u root /usr/sbin/tlania-service tlania-portknock restart (argv)');
ok($rOk === TRUE && $rFail === FALSE, 'portknock restart: the exit status of sudo is the result');
@unlink("$pkTmp/sudo.log"); @unlink("$pkTmp/sudo"); @rmdir($pkTmp);

/* --- lanzador ---------------------------------------------------------- */
$sb = new Sandbox('launcher');
$upk = $sb->stub('udp-portknock');
$db = "$sb->dir/iptables.db";
mkdir("$sb->dir/net");
foreach (array('eth0', 'ens3.10') as $if) mkdir("$sb->dir/net/$if");
$script = $sb->helper($LAUNCHER, array(
    '/var/www/db/iptables.db'   => $db,
    '/usr/sbin/udp-portknock'   => $upk,
    '/sys/class/net'            => "$sb->dir/net",
));
ok(!is_null($script), 'launcher /usr/libexec/tlania-portknock-launcher exists');

$pdo = new PDO("sqlite:$db");
$pdo->exec('CREATE TABLE portknock_eth (eth_in varchar(15) NOT NULL, udp_port integer NOT NULL)');
list($rc) = runPhp($script, array());
ok($rc === 0 && count($sb->calls()) == 0, 'no protected interface: exit 0, nothing started');

$ins = $pdo->prepare('INSERT INTO portknock_eth (eth_in, udp_port) VALUES (?, ?)');
foreach (array(array('eth0', 40000), array('eth0;touch /tmp/pwned', 1234), array('-i', 5000),
    array("eth1\nx", 5001), array('ens3.10', '41000'), array('eth0', 70000), array('eth0', 0),
    array('averyveryverylongname0', 5002), array('missing0', 5003), array('eth0', '1 -s /bin/sh')) as $row) {
    $ins->execute($row);
}
$sb->reset();
list($rc, , $err) = runPhp($script, array());
ok($rc === 0, 'launcher exits 0 when at least one listener started');
ok($sb->calls() === array(
    array('udp-portknock', '-i', 'ens3.10', '-p', '41000', '-s', '/usr/bin/tlania-portknock-validate'),
    array('udp-portknock', '-i', 'eth0', '-p', '40000', '-s', '/usr/bin/tlania-portknock-validate')),
    'one udp-portknock argv per valid existing interface; hostile names and ports skipped');
ok(!file_exists('/tmp/pwned'), 'no shell interpretation of interface names');
ok(strpos($err, 'missing0 does not exist') !== FALSE, 'interfaces absent from the system are reported');

$pdo->exec("DELETE FROM portknock_eth WHERE eth_in IN ('eth0', 'ens3.10')");
$sb->reset();
list($rc) = runPhp($script, array());
ok($rc === 1 && count($sb->calls()) == 0, 'only invalid entries: exit 1, nothing started');

$pdo->exec("INSERT INTO portknock_eth VALUES ('eth0', 40000)");
$sb->reset();
$sb->stubExit('udp-portknock', 1);
list($rc) = runPhp($script, array());
ok($rc === 1, 'listener failing to start: exit 1');
$pdo = NULL;

// udp-portknock no instalado (tlania-portknock es solo Recommends): advertencia, salida 0
$sb2 = new Sandbox('launcher-nobin');
mkdir("$sb2->dir/net");
mkdir("$sb2->dir/net/eth0");
$db2 = "$sb2->dir/iptables.db";
$p2 = new PDO("sqlite:$db2");
$p2->exec('CREATE TABLE portknock_eth (eth_in varchar(15) NOT NULL, udp_port integer NOT NULL)');
$p2->exec("INSERT INTO portknock_eth VALUES ('eth0', 40000)");
$p2 = NULL;
$script2 = $sb2->helper($LAUNCHER, array(
    '/var/www/db/iptables.db'   => $db2,
    '/usr/sbin/udp-portknock'   => "$sb2->dir/bin/udp-portknock-absent",
    '/sys/class/net'            => "$sb2->dir/net",
));
list($rc, , $err) = runPhp($script2, array());
ok($rc === 0 && count($sb2->calls()) == 0 && strpos($err, 'udp-portknock is not installed') !== FALSE,
    'launcher without udp-portknock: warning, nothing started, exit 0');

/* --- validación -------------------------------------------------------- */
$sb = new Sandbox('validate');
$fw = $sb->stub('fwconfig');
$acl = "$sb->dir/acl.db";
$ipt = "$sb->dir/iptables.db";
$script = $sb->helper($VALIDATE, array(
    '/var/www/db/acl.db'        => $acl,
    '/var/www/db/iptables.db'   => $ipt,
    '/usr/share/tlania/privileged/fwconfig' => $fw,
    '/run/tlania-portknock' => "$sb->dir/run-pk",
));
$a = new PDO("sqlite:$acl");
$a->exec('CREATE TABLE acl_user (id integer primary key, name varchar(50), description varchar(180), md5_password varchar(50), extension varchar(20))');
$md5 = md5('secret');
$a->exec("INSERT INTO acl_user (id, name, md5_password) VALUES (1, 'admin', '$md5')");
// Los usuarios web que no son usuarios portknock conservan md5_password = '' (solo
// password_hash con sal): un valor vacío o malformado nunca debe convertirse en clave.
$a->exec("INSERT INTO acl_user (id, name, md5_password) VALUES (2, 'nomd5', ''), (3, 'nullmd5', NULL), (4, 'badmd5', 'zz".str_repeat('0', 30)."'), (5, 'shortmd5', '".substr($md5, 0, 31)."')");
$a = NULL;
$p = new PDO("sqlite:$ipt");
$p->exec('CREATE TABLE port (id integer primary key, name varchar(15) not null, protocol varchar(7) not null, details varchar(50) not null, comment varchar(100))');
$p->exec('CREATE TABLE portknock_user_auth (id integer PRIMARY KEY, id_user integer NOT NULL, id_port integer NOT NULL)');
$p->exec('CREATE TABLE portknock_user_current_rule (id integer PRIMARY KEY, eth_in varchar(15) NOT NULL, ip_source varchar(50) NOT NULL, id_portknock_auth integer NOT NULL, rule_start datetime NOT NULL)');
$p->exec("INSERT INTO port VALUES (1, 'SSH', 'TCP', '22', ''), (2, 'HTTPS', 'TCP', '443', '')");
$p->exec("INSERT INTO portknock_user_auth VALUES (10, 1, 1), (11, 2, 1), (12, 3, 1), (13, 4, 1), (14, 5, 1)");

// Misma cifrada que el cliente portknock: AES-256-CBC, key/iv de sha256(md5)
function knock($plaintext, $md5)
{
    $hash = hash('sha256', $md5, false);
    return openssl_encrypt($plaintext, 'AES-256-CBC', substr($hash, 0, 32), 0, substr($hash, 32, 16));
}
function rules(PDO $p) { return $p->query('SELECT eth_in, ip_source, id_portknock_auth FROM portknock_user_current_rule')->fetchAll(PDO::FETCH_NUM); }

$good = knock(time().':203.0.113.50:SSH', $md5);
list($rc) = runPhp($script, array('eth0', '203.0.113.50', 'admin', $good));
ok($rc === 0 && rules($p) == array(array('eth0', '203.0.113.50', 10)), 'valid knock opens the authorized port');
ok($sb->calls() === array(array('fwconfig', '--load')), 'firewall reloaded with fwconfig --load (argv)');

// Replay: el paquete capturado (misma marca de tiempo) se rechaza; las marcas de tiempo a más
// de 300 s del reloj se rechazan; un knock nuevo vuelve a abrir.
$p->exec('DELETE FROM portknock_user_current_rule');
foreach (array(
    array($good, 'replayed knock packet'),
    array(knock((time() - 400).':203.0.113.50:SSH', $md5), 'timestamp 400 s old'),
    array(knock((time() + 400).':203.0.113.50:SSH', $md5), 'timestamp 400 s ahead'),
    array(knock('0:203.0.113.50:SSH', $md5), 'timestamp 0'),
    ) as $case) {
    $sb->reset();
    list($rc) = runPhp($script, array('eth0', '203.0.113.50', 'admin', $case[0]));
    ok($rc === 6 && count(rules($p)) == 0 && count($sb->calls()) == 0, "rejected ($case[1]): exit 6, no rule, no reload");
}
$sb->reset();
list($rc) = runPhp($script, array('eth0', '203.0.113.50', 'admin', knock((time() + 1).':203.0.113.50:SSH', $md5)));
ok($rc === 0 && count(rules($p)) == 1 && $sb->calls() === array(array('fwconfig', '--load')), 'a fresh knock (newer timestamp) is accepted');
$sb->reset();
list($rc) = runPhp($script, array('eth0', '203.0.113.53', 'admin', knock(time().':203.0.113.53:SSH', $md5)));
ok($rc === 0 && count(rules($p)) == 2, 'the same user knocking from another address in the same second is accepted');
$p->exec("DELETE FROM portknock_user_current_rule WHERE ip_source = '203.0.113.53'");
ok(is_dir("$sb->dir/run-pk") && (fileperms("$sb->dir/run-pk") & 0777) === 0700, 'knock replay state directory is 0700');

foreach (array(
    array(array('eth0;id', '203.0.113.51', 'admin', $good), 2, 'hostile interface name'),
    array(array('eth0', '203.0.113.51; id', 'admin', $good), 2, 'hostile source address'),
    array(array('eth0', '203.0.113.51', "admin' OR '1'='1", $good), 2, 'SQL in the user name'),
    array(array('eth0', '203.0.113.51', 'admin', 'not base64!'), 2, 'invalid payload'),
    array(array('eth0', '203.0.113.51', 'admin'), 2, 'missing argument'),
    array(array('eth0', '203.0.113.51', 'nobody', $good), 5, 'unknown user'),
    array(array('eth0', '203.0.113.51', 'nomd5', knock(time().':203.0.113.51:SSH', '')), 5, "md5_password '' (key from an empty string)"),
    array(array('eth0', '203.0.113.51', 'nullmd5', knock(time().':203.0.113.51:SSH', '')), 5, 'md5_password NULL'),
    array(array('eth0', '203.0.113.51', 'badmd5', knock(time().':203.0.113.51:SSH', 'zz'.str_repeat('0', 30))), 5, 'md5_password not hex'),
    array(array('eth0', '203.0.113.51', 'shortmd5', knock(time().':203.0.113.51:SSH', substr($md5, 0, 31))), 5, 'md5_password of 31 hex chars'),
    array(array('eth0', '203.0.113.51', 'admin', $good), 6, 'payload address differs from the source'),
    array(array('eth0', '203.0.113.52', 'admin', knock(time().":203.0.113.52:SSH' OR 1=1 --", $md5)), 1, 'port label not authorized (SQL text)'),
    array(array('eth0', '203.0.113.52', 'admin', knock(time().':203.0.113.52:HTTPS', $md5)), 1, 'port not granted to the user'),
    ) as $case) {
    $sb->reset();
    list($rc) = runPhp($script, $case[0]);
    ok($rc === $case[1] && count(rules($p)) == 1 && count($sb->calls()) == 0, "rejected ($case[2]): exit $case[1], no rule, no reload");
}

/* Las bases de datos SQLite (propiedad de asterisk, en un directorio escribible por asterisk)
 * nunca las abre root: validate y cleanup se ejecutan como root, así que
 * su trabajo con la base de datos corre en un hijo "--db" como asterisk (runuser); el hijo
 * se niega a ejecutarse como root. Root conserva el estado de replay y fwconfig --load. */
foreach (array('validate' => $VALIDATE, 'cleanup' => $CLEANUP) as $name => $file) {
    $src = file_get_contents($file);
    $toks = token_get_all($src); $body = ''; $depth = 0; $in = FALSE;
    for ($i = 0; $i < count($toks); $i++) {
        $t = $toks[$i];
        if (!$in && is_array($t) && $t[0] == T_FUNCTION && is_array($toks[$i + 2]) && $toks[$i + 2][1] === 'db_worker') $in = TRUE;
        if (!$in) continue;
        $body .= is_array($t) ? $t[1] : $t;
        if ($t === '{') $depth++;
        if ($t === '}' && --$depth == 0) break;
    }
    ok($body !== '' && substr_count($src, 'new PDO(') === substr_count($body, 'new PDO('),
        "$name: every SQLite access is inside db_worker()");
    ok(strpos($body, 'posix_geteuid() === 0') !== FALSE, "$name: db_worker refuses to run as root");
    ok(strpos($src, "array('/usr/sbin/runuser', '-u', 'asterisk', '--'") !== FALSE, "$name: as root, the database child runs as asterisk");
}

/* --- limpieza ---------------------------------------------------------- */
$sb = new Sandbox('cleanup');
$fw = $sb->stub('fwconfig');
$script = $sb->helper($CLEANUP, array(
    '/var/www/db/iptables.db'   => $ipt,
    '/usr/share/tlania/privileged/fwconfig' => $fw,
));
$p->exec("INSERT INTO portknock_user_current_rule (eth_in, ip_source, id_portknock_auth, rule_start) VALUES ('eth0', '198.51.100.1', 10, '2000-01-01 00:00:00')");
list($rc) = runPhp($script, array());
ok($rc === 0 && count(rules($p)) == 1 && rules($p)[0][1] === '203.0.113.50', 'cleanup deletes only rules older than one day');
ok($sb->calls() === array(array('fwconfig', '--load')), 'cleanup reloads the firewall with fwconfig --load (argv)');
$sb->reset();
list($rc) = runPhp($script, array());
ok($rc === 0 && count($sb->calls()) == 0, 'nothing expired: no reload');
$code = (string)@file_get_contents($CLEANUP).(string)@file_get_contents($VALIDATE);
ok(strpos($code, '/etc/sysconfig/clock') === FALSE && !preg_match('/\b(system|exec|shell_exec|passthru)\s*\(/', $code),
    'validate/cleanup: no /etc/sysconfig/clock, no shell execution');

finish();
