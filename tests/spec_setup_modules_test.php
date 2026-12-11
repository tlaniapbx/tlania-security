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
 * Pruebas de setup/installer.php (ejecutado como asterisk por %post) y del manejo
 * de entradas de los módulos Let's Encrypt y Advanced Settings.
 * Ejecutar: php tests/spec_setup_modules_test.php   (salida 1 ante cualquier fallo)
 * SEC_TEST_ROOT=/path/to/tree ejecuta las mismas comprobaciones contra otro árbol.
 */
error_reporting(E_ALL);
ini_set('display_errors', '1');
set_error_handler(function ($no, $str, $file, $line) {
    if (!(error_reporting() & $no)) return FALSE;
    throw new ErrorException($str, 0, $no, $file, $line);
});

$ROOT = getenv('SEC_TEST_ROOT') ? rtrim(getenv('SEC_TEST_ROOT'), '/') : dirname(__DIR__);
$failures = 0;
$passes = 0;

function check($cond, $name)
{
    global $failures, $passes;
    if ($cond) { $passes++; echo "PASS: $name\n"; }
    else { $failures++; echo "FAIL: $name\n"; }
}

function attempt($name, callable $f)
{
    try {
        $f();
    } catch (Throwable $e) {
        check(FALSE, "$name: ".get_class($e).': '.$e->getMessage());
    }
}

$tmp = rtrim(sys_get_temp_dir(), '/').'/tlania-sec-setup-test-'.getmypid();
@mkdir($tmp, 0700, TRUE);

// ===================================================================== installer.php
echo "--- installer.php\n";
attempt('installer', function () use ($ROOT, $tmp) {
    ob_start();
    require "$ROOT/setup/installer.php";
    ob_end_clean();
    check(function_exists('securityInstall'), 'installer.php defines securityInstall() and runs nothing when included');
    $db = "$tmp/db";
    mkdir($db, 0700);
    // iptables.db tal como la deja tlania-dbprocess, sin las columnas heredadas
    $pdo = new PDO("sqlite:$db/iptables.db");
    $pdo->exec('CREATE TABLE filter (id integer primary key, rule_order integer)');
    $pdo->exec('CREATE TABLE tmp_execute (id integer primary key, exec_in_sys integer not null)');
    $pdo->exec('INSERT INTO tmp_execute (exec_in_sys) VALUES (0)');
    $pdo = NULL;
    check(securityInstall($db, array()) === TRUE, 'securityInstall succeeds');
    $pdo = new PDO("sqlite:$db/iptables.db");
    $cols = function ($t) use ($pdo) {
        return array_map(function ($r) { return $r['name']; }, $pdo->query("PRAGMA table_info($t)")->fetchAll());
    };
    check(in_array('state', $cols('filter')) && in_array('first_time', $cols('tmp_execute')), 'legacy columns filter.state and tmp_execute.first_time added');
    $jails = $pdo->query('SELECT name, maxretry, bantime, ignoreip, enabled FROM jails ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
    check(count($jails) == 4 && $jails[0] == array('name' => 'asterisk', 'maxretry' => 5, 'bantime' => 12, 'ignoreip' => '127.0.0.1 ::1', 'enabled' => 1),
        'jails table created with the default jails (ignoreip "127.0.0.1 ::1" as in jail.d)');
    check(array_column($jails, 'name') === array('asterisk', 'sshd', 'postfix', 'apache'),
        'jails table created without the cyrus group (no cyrus jail in jail.d)');
    $pdo->exec("UPDATE jails SET maxretry = 9 WHERE name = 'sshd'");
    $pdo = NULL;
    check(securityInstall($db, array()) === TRUE, 'securityInstall is idempotent (upgrade)');
    $pdo = new PDO("sqlite:$db/iptables.db");
    check($pdo->query('SELECT COUNT(*) FROM jails')->fetchColumn() == 4 &&
        $pdo->query("SELECT maxretry FROM jails WHERE name = 'sshd'")->fetchColumn() == 9, 'upgrade keeps the edited jails');
    $pdo = NULL;
    $a = new PDO("sqlite:$db/attacks.db");
    $c = array_map(function ($r) { return $r['name']; }, $a->query('PRAGMA table_info(attacks)')->fetchAll());
    check($c == array('source', 'datetime', 'done', 'ip'), 'attacks.db: attacks(source, datetime, done, ip)');
    check((fileperms("$db/attacks.db") & 0777) == 0640, 'attacks.db mode 0640 (owner: the installing user, asterisk)');
    check(securityInstall("$tmp/missing") === FALSE, 'securityInstall reports a missing iptables.db');
    // SEG-005: las redes privadas de las interfaces se agregan a las listas blancas de fábrica
    // (127.0.0.1 ::1); la lista que el administrador cambió y las redes públicas no
    $ifaces = array(
        'lo'   => array('unicast' => array(array('family' => 2, 'address' => '127.0.0.1', 'netmask' => '255.0.0.0'))),
        'eth0' => array('unicast' => array(array('family' => 2, 'address' => '192.168.1.10', 'netmask' => '255.255.255.0'),
                                           array('family' => 10, 'address' => 'fd00::10', 'netmask' => 'ffff:ffff:ffff:ffff::'))),
        'eth1' => array('unicast' => array(array('family' => 2, 'address' => '203.0.113.5', 'netmask' => '255.255.255.0'))),
    );
    $pdo = new PDO("sqlite:$db/iptables.db");
    $pdo->exec("UPDATE jails SET ignoreip = '127.0.0.1 ::1 203.0.113.9' WHERE name = 'sshd'");
    $pdo = NULL;
    check(securityInstall($db, $ifaces) === TRUE, 'securityInstall with a LAN interface succeeds');
    $pdo = new PDO("sqlite:$db/iptables.db");
    $ign = $pdo->query('SELECT name, ignoreip FROM jails ORDER BY id')->fetchAll(PDO::FETCH_KEY_PAIR);
    check($ign['asterisk'] === '127.0.0.1 ::1 192.168.1.0/24' && $ign['apache'] === '127.0.0.1 ::1 192.168.1.0/24',
        'local network 192.168.1.0/24 added to the factory-default whitelists');
    check($ign['sshd'] === '127.0.0.1 ::1 203.0.113.9', 'a whitelist changed by the administrator is kept as is');
    $pdo = NULL;
    securityInstall($db, $ifaces);
    $pdo = new PDO("sqlite:$db/iptables.db");
    check($pdo->query("SELECT ignoreip FROM jails WHERE name = 'asterisk'")->fetchColumn() === '127.0.0.1 ::1 192.168.1.0/24',
        'local network added only once (idempotent)');
    $pdo = NULL;
});
$src = file_get_contents("$ROOT/setup/installer.php");
check(!preg_match('/(^|[^a-zA-Z_>:])(exec|system|passthru|shell_exec|popen|proc_open)\s*\(|`/', $src), 'installer.php runs no shell commands');
check(strpos($src, '/tmp') === FALSE, 'installer.php does not use /tmp');
foreach (array('checkFields', 'compareVersion', 'updateDatabase', 'reloadTlaniaconf') as $f)
    check(!file_exists("$ROOT/setup/$f"), "setup/$f replaced by installer.php");

// ===================================================================== sec_letsencrypt
echo "--- sec_letsencrypt\n";
attempt('letsencrypt lib', function () use ($ROOT, $tmp) {
    require "$ROOT/modules/sec_letsencrypt/libs/letsencrypt.lib.php";
    check(le_valid_domain('PBX.Example.com') === 'pbx.example.com', 'domain lowercased');
    foreach (array("a.com\nb", 'a.com;id', '-a.com', 'localhost', '*.a.com', 'a..com', "a.com'", '') as $bad)
        check(is_null(le_valid_domain($bad)), 'domain rejected: '.json_encode($bad));
    check(le_valid_email('admin@example.com') === 'admin@example.com', 'valid email');
    foreach (array("a@b.com\nx", 'a b@c.com', 'nope', '') as $bad)
        check(is_null(le_valid_email($bad)), 'email rejected: '.json_encode($bad));
    check(le_staging_requested(array('staging' => '1')) === TRUE && le_staging_requested(array()) === FALSE &&
        le_staging_requested(array('staging' => array('x'))) === FALSE, 'staging is a boolean');
    check(le_newcert_argv('a@b.co', 'x.example.com', TRUE) == array('/usr/bin/tlania-helper', 'ssl_certbot', 'newcertificate', 'a@b.co', 'x.example.com', 'staging'),
        'newcertificate argv with staging');
    check(le_newcert_argv('a@b.co', 'x.example.com', FALSE) == array('/usr/bin/tlania-helper', 'ssl_certbot', 'newcertificate', 'a@b.co', 'x.example.com'),
        'newcertificate argv without staging');
    file_put_contents("$tmp/values", "domain=x.example.com\nemail=a@b.co\n");
    check(le_read_values("$tmp/values") == array('domain' => 'x.example.com', 'email' => 'a@b.co'), 'values file read');
    check(le_read_values("$tmp/none") == array('domain' => '', 'email' => ''), 'missing values file: empty strings, no warning');
    check(strpos(le_output_html(array('<script>x</script>')), '<script>') === FALSE, 'helper output escaped as HTML');
    list($rc, $lines) = le_run(array('/bin/echo', 'a;b $(id)'));
    check($rc == 0 && $lines == array('a;b $(id)'), 'le_run passes arguments without a shell');
    // certbot es solo Recommends (hoy no instalable en AlmaLinux 10.2)
    check(function_exists('le_certbot_installed') && le_certbot_installed('/bin/sh') === TRUE
        && le_certbot_installed("$tmp/no-certbot") === FALSE, 'le_certbot_installed() checks the certbot executable');
    check(defined('LE_CERTBOT') && LE_CERTBOT === '/usr/bin/certbot' && defined('LE_NO_CERTBOT') && LE_NO_CERTBOT === 'certbot is not installed',
        'certbot path and "certbot is not installed" message defined');
});
$ic = file_get_contents("$ROOT/modules/sec_letsencrypt/installcert.php");
check(!preg_match('/\b(exec|shell_exec|system|passthru)\s*\(/', $ic), 'installcert.php: no exec/system');
check(preg_match('/le_valid_domain\(.*\n(.*\n)*.*le_run\(/', $ic) === 1, 'installcert.php validates before any helper call');
$ix = file_get_contents("$ROOT/modules/sec_letsencrypt/index.php");
check(!preg_match('/\bexec\s*\(/', $ix), 'sec_letsencrypt/index.php: no exec');
check(preg_match('/if \(!le_certbot_installed\(\)\) \{\n\s*echo json_encode\(array\(\'domain\' => \'\', \'email\' => \'\', \'result\' => .*LE_NO_CERTBOT/', $ic) === 1
    && strpos($ic, 'le_certbot_installed()') < strpos($ic, "isset(\$_POST['renew'])"),
    'installcert.php answers "certbot is not installed" before renew/new when certbot is absent');
check(strpos($ix, '"CERTBOT_NOTICE"') !== FALSE && strpos($ix, 'le_certbot_installed()') !== FALSE, 'sec_letsencrypt page shows a notice without certbot');
$ntpl = file_get_contents("$ROOT/modules/sec_letsencrypt/themes/default/new.tpl");
check(strpos($ntpl, '{$CERTBOT_NOTICE}') !== FALSE, 'new.tpl renders CERTBOT_NOTICE');
foreach (array('en', 'es') as $l) {
    $arrLangModule = array();
    include "$ROOT/modules/sec_letsencrypt/lang/$l.lang";
    check(isset($arrLangModule['certbot is not installed']), "sec_letsencrypt $l.lang has the certbot text");
}

// sec_advanced_settings
echo "--- sec_advanced_settings\n";
$lib = file_get_contents("$ROOT/modules/sec_advanced_settings/libs/paloSantoChangePassword.class.php");
check(!preg_match('/\bexec\s*\(/', $lib), 'paloSantoChangePassword: no exec (argv helper calls)');
check(strpos($lib, "IDENTIFIED BY '\$") === FALSE && strpos($lib, 'IDENTIFIED BY ?') !== FALSE, 'MariaDB password as a bound parameter');
check(strpos($lib, "'setadminpwd', '--stdin'") !== FALSE, 'setadminpwd receives the password on stdin');
attempt('advanced settings class', function () use ($ROOT) {
    require "$ROOT/modules/sec_advanced_settings/libs/paloSantoChangePassword.class.php";
    check(method_exists('paloSantoAdvancedSecuritySettings', 'isAnonymousSIPApplicable'), 'isAnonymousSIPApplicable() exists');
    $expected = is_file('/usr/lib64/asterisk/modules/chan_sip.so') || is_file('/usr/lib/asterisk/modules/chan_sip.so');
    check(paloSantoAdvancedSecuritySettings::isAnonymousSIPApplicable() === $expected, 'anonymous SIP applicable only with chan_sip.so');
    list($rc, $lines) = paloSantoAdvancedSecuritySettings::runHelper(array('/bin/cat'), "pw from stdin\n");
    check($rc == 0 && $lines == array('pw from stdin'), 'runHelper writes stdin and reads the output');
});
// paloDB sobre un sustituto de MariaDB: ALTER USER confirma implícitamente, después de lo cual
// PDO commit()/rollBack() lanzan "There is no active transaction".
class TxFakeDB
{
    public $errMsg = '';
    public $inTx = FALSE;
    public $log = array();
    function beginTransaction() { $this->inTx = TRUE; $this->log[] = 'BEGIN'; }
    function commit() { if (!$this->inTx) throw new PDOException('There is no active transaction'); $this->inTx = FALSE; $this->log[] = 'COMMIT'; }
    function rollBack() { if (!$this->inTx) throw new PDOException('There is no active transaction'); $this->inTx = FALSE; $this->log[] = 'ROLLBACK'; }
    function genQuery($q, $p = array())
    {
        if (stripos(ltrim($q), 'ALTER') === 0) $this->inTx = FALSE;   // commit implícito
        $this->log[] = strtok(ltrim($q), ' ');
        return TRUE;
    }
    function getFirstRowQuery($q, $assoc = FALSE, $p = array()) { return array(); }
}
attempt('password change without a transaction around ALTER USER', function () {
    $db = new TxFakeDB();
    $p = new paloSantoAdvancedSecuritySettings(array(), $db);
    $r = $p->changeTlaniaPBXPassword('Secret-12345', array());   // helper tlania-helper ausente aquí: el paso 3 falla
    check(is_array($r) && in_array('ALTER', $db->log, TRUE) && !in_array('COMMIT', $db->log, TRUE) && !in_array('ROLLBACK', $db->log, TRUE),
        'changeTlaniaPBXPassword runs UPDATE + ALTER USER without commit()/rollBack() (no PDOException after the implicit commit)');
});
$idx = file_get_contents("$ROOT/modules/sec_advanced_settings/index.php");
$m = NULL;
if (preg_match('/function validatePassword\(.*?\n}\n/s', $idx, $m)) {
    eval($m[0]);
    check(validatePassword('Secret-123') && !validatePassword("Secret-123\n") && !validatePassword('pw;id') && !validatePassword(''),
        'validatePassword: allowed characters only, trailing newline rejected (/D)');
} else {
    check(FALSE, 'validatePassword found in sec_advanced_settings/index.php');
}
check(strpos($idx, '$strErrorMsg = $msgValidationConfirPassword;') === FALSE, 'confirmation error keeps its heading');
$tpl = file_get_contents("$ROOT/modules/sec_advanced_settings/themes/default/form.tpl");
check(strpos($tpl, '{if $anonymous_sip_applicable}') !== FALSE, 'form shows the anonymous SIP switch only when applicable');
foreach (array('en', 'es') as $l) {
    $arrLangModule = array();
    include "$ROOT/modules/sec_advanced_settings/lang/$l.lang";
    check(isset($arrLangModule['Not applicable (PJSIP only, chan_sip is not installed)']), "$l.lang has the not-applicable text");
}

foreach (array("$tmp/db/iptables.db", "$tmp/db/attacks.db", "$tmp/values") as $f) @unlink($f);
@rmdir("$tmp/db");
@rmdir($tmp);
// Usuarios de port knocking: un borrado fallido muestra el formulario con el error
// (devolvía FALSE como contenido de la página: página en blanco)
$pkSrc = file_get_contents("$ROOT/modules/sec_portknock_users/index.php");
check(strpos($pkSrc, 'if (!$bExito) { return $bExito; }') === FALSE, 'portknock users: failed deletion does not return FALSE as the page');
// Let's Encrypt: la ayuda coincide con el validador (un solo dominio)
$leSrc = file_get_contents("$ROOT/modules/sec_letsencrypt/index.php");
check(strpos($leSrc, 'many domains comma separated') === FALSE && strpos($leSrc, '(one domain)') !== FALSE,
    'letsencrypt help: one domain, like the validator');


// ===================================================================== .deb construido
// La lista de módulos del paquete: todo directorio modules/sec_* del árbol se entrega bajo
// /var/www/html/modules, nada más se entrega, y el directorio del instalador lleva lo que la
// fase de tlania-framework necesita (menu.xml, module.conf, setup/db, setup/installer.php).
// Lee $TLANIA_DEB_DIR (exportado por .github/ci/deb13.sh); falla, nunca omite, cuando no está definido.
echo "--- built package\n";
$debDir = getenv('TLANIA_DEB_DIR');
$ver = trim((string)shell_exec('dpkg-parsechangelog -l '.escapeshellarg("$ROOT/debian/changelog").' -S Version 2>/dev/null'));
$deb = ($debDir === FALSE || $debDir === '') ? '' : "$debDir/tlania-security_{$ver}_all.deb";
check($deb !== '' && $ver !== '' && is_file($deb), 'built package tlania-security_<version>_all.deb in $TLANIA_DEB_DIR');
if ($deb !== '' && is_file($deb)) {
    $list = array();
    foreach (explode("\n", (string)shell_exec('dpkg-deb -c '.escapeshellarg($deb))) as $line) {
        $f = preg_split('/\s+/', trim($line));
        if (count($f) >= 6) $list[] = preg_replace('#^\./#', '/', rtrim($f[5], '/'));
    }
    $shipped = array();
    foreach ($list as $path) {
        if (preg_match('#^/var/www/html/modules/([^/]+)$#', $path, $m)) $shipped[] = $m[1];
    }
    sort($shipped);
    $tree = array_map('basename', glob("$ROOT/modules/*", GLOB_ONLYDIR));
    sort($tree);
    check($shipped === $tree, 'the .deb ships exactly the module directories of the tree ('.implode(' ', $tree).')');
    check(count($tree) > 0 && count(preg_grep('/^sec_/', $tree)) === count($tree), 'every shipped module is a sec_* module');
    $inst = '/usr/share/tlania/module_installer/tlania-security';
    foreach (array('menu.xml', 'module.conf', 'setup/db/db.info', 'setup/installer.php') as $f) {
        check(in_array("$inst/$f", $list, TRUE), "installer directory has $f");
    }
    check(count(preg_grep('#^/usr/share/tlania/module_installer/tlania-security-#', $list)) === 0, 'installer directory without version');
}

echo "\n$passes passed, $failures failed\n";
exit($failures ? 1 : 0);
