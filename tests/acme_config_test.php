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
 * Helper root setup/usr/share/tlania/privileged/acme_config (asistente DNS-01 de sec_letsencrypt).
 * No necesita root ni red externa: el helper se ejecuta en un proceso PHP hijo con
 * $GLOBALS['TLANIA_PRIV_PATHS'] apuntando a un directorio temporal (igual que
 * tests/helpers_privileged_test.php) y "register" habla por HTTPS con un acme-dns falso en
 * 127.0.0.1 (tests/fixtures/fake_acmedns_server.py, certificado autofirmado de prueba).
 * curl y tlania-notify se envuelven con scripts que registran su argv: los secretos nunca
 * deben aparecer ahí.
 *
 * Ejecutar: php tests/acme_config_test.php   (salida 1 ante cualquier fallo)
 * Sin python3, openssl o curl, los casos de "register" se informan como SKIP.
 */
error_reporting(E_ALL);
ini_set('display_errors', '1');

$ROOT = getenv('SEC_TEST_ROOT') ? rtrim(getenv('SEC_TEST_ROOT'), '/') : dirname(__DIR__);
$HELPER = "$ROOT/setup/usr/share/tlania/privileged/acme_config";
$failures = 0;
$passes = 0;
function check($cond, $name)
{
    global $failures, $passes;
    if ($cond) { $passes++; echo "PASS: $name\n"; }
    else { $failures++; echo "FAIL: $name\n"; }
}
function rrmdir($d)
{
    if (is_link($d)) { unlink($d); return; }
    if (!is_dir($d)) return;
    foreach (scandir($d) as $f) {
        if ($f == '.' || $f == '..') continue;
        $p = "$d/$f";
        (is_dir($p) && !is_link($p)) ? rrmdir($p) : unlink($p);
    }
    rmdir($d);
}
function which($prog)
{
    foreach (explode(':', (string)getenv('PATH')) as $d) if ($d !== '' && is_executable("$d/$prog")) return "$d/$prog";
    return NULL;
}
function mode($path) { clearstatcache(); return fileperms($path) & 0777; }

if (!is_file($HELPER)) {
    check(FALSE, 'the acme_config helper exists');
    echo "\n$passes passed, $failures failed\n";
    exit(1);
}

// ===================================================================== forma del helper
echo "--- source\n";
$src = file_get_contents($HELPER);
$lint = NULL;
$lrc = NULL;
exec(escapeshellarg(PHP_BINARY).' -l '.escapeshellarg($HELPER).' 2>&1', $lint, $lrc);
check($lrc == 0, 'acme_config: php -l');
check(is_executable($HELPER), 'acme_config is executable');
check(!preg_match('/(^|[^a-zA-Z_>:])(exec|system|passthru|shell_exec|popen)\s*\(|`/', $src), 'acme_config: no shell (argv arrays only)');
check(strpos($src, "realpath(\$_SERVER['SCRIPT_FILENAME']) === __FILE__") !== FALSE, 'acme_config: main guarded (testable, no side effects on include)');
check(preg_match('/^\w+$/', basename($HELPER)) === 1, 'acme_config: a name tlania-helper accepts (\w+)');

$tmp = rtrim(sys_get_temp_dir(), '/').'/tlania-acme-config-test-'.getmypid();
rrmdir($tmp);
mkdir("$tmp/bin", 0700, TRUE);
$server = NULL;
register_shutdown_function(function () use (&$server, $tmp) {
    if (is_resource($server)) { proc_terminate($server); proc_close($server); }
    rrmdir($tmp);
});

// Envolturas que registran su argv (una línea JSON por llamada) y ejecutan el programa real
$ARGVLOG = "$tmp/argv.log";
$PASS = 'example_fake_password_0123456789abcdef';
$TOKEN = '123456789:example_fake_token-abcdefghij';
$CURL = which('curl');
$logger = escapeshellarg(PHP_BINARY).' -r \'file_put_contents(getenv("ARGVLOG"), json_encode(array("argv" => array_slice($argv, 1), '.
    '"conf" => getenv("TLANIA_ACME_TELEGRAM_CONF")))."\n", FILE_APPEND);\' --';
file_put_contents("$tmp/bin/curl", "#!/bin/sh\n$logger \"\$@\"\nexec ".escapeshellarg((string)$CURL)." \"\$@\"\n");
file_put_contents("$tmp/bin/tlania-notify", "#!/bin/sh\n$logger \"\$@\"\nexit \${NOTIFY_RC:-0}\n");
chmod("$tmp/bin/curl", 0755);
chmod("$tmp/bin/tlania-notify", 0755);
putenv("ARGVLOG=$ARGVLOG");

$runner = <<<'RUNNER'
<?php
error_reporting(E_ALL);
set_error_handler(function ($no, $str, $file, $line) {
    if (!(error_reporting() & $no)) return FALSE;
    fwrite(STDERR, "PHPWARN: $str at $file:$line\n");
    return FALSE;
});
$spec = json_decode(getenv('RUN_SPEC'), TRUE);
$GLOBALS['TLANIA_PRIV_PATHS'] = $spec['paths'];
$argv = $spec['argv'];
$_SERVER['argv'] = $argv;
$argc = count($argv);
ob_start();
require $spec['helper'];
ob_end_clean();
if (!function_exists('ac_main')) {
    fwrite(STDERR, "helper has no ac_main() entry point\n");
    exit(99);
}
exit(ac_main($argv));
RUNNER;
file_put_contents("$tmp/runner.php", $runner);

$CONF = "$tmp/etc/tlania/acme";
$PATHS = array('conf_dir' => $CONF, 'curl' => "$tmp/bin/curl", 'notify' => "$tmp/bin/tlania-notify",
    'curl_cacert' => "$tmp/tls-cert");

/** Ejecuta acme_config con $argv y $stdin; devuelve array(rc, stdout, stderr). */
function ac(array $argv, $stdin = '', array $paths = NULL, array $env = array())
{
    global $tmp, $HELPER, $PATHS;
    $e = getenv();
    $e['RUN_SPEC'] = json_encode(array('helper' => $HELPER, 'argv' => array_merge(array('acme_config'), $argv),
        'paths' => is_null($paths) ? $PATHS : $paths));
    foreach ($env as $k => $v) $e[$k] = $v;
    $pipes = NULL;
    $p = proc_open(array(PHP_BINARY, "$tmp/runner.php"), array(0 => array('pipe', 'r'), 1 => array('pipe', 'w'),
        2 => array('pipe', 'w')), $pipes, NULL, $e);
    fwrite($pipes[0], $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($p);
    if (strpos($err, 'PHPWARN') !== FALSE) check(FALSE, 'acme_config '.implode(' ', $argv).' runs E_ALL clean: '.trim($err));
    return array($rc, $out, $err);
}
function argvlog()
{
    global $ARGVLOG;
    return is_file($ARGVLOG) ? (string)file_get_contents($ARGVLOG) : '';
}
function reset_log() { global $ARGVLOG; @unlink($ARGVLOG); }
function dir_entries($d) { return is_dir($d) ? array_values(array_diff(scandir($d), array('.', '..'))) : array(); }

// ===================================================================== uso y validación de argumentos
echo "--- arguments\n";
list($rc) = ac(array());
check($rc == 64, 'no subcommand: usage error (64)');
list($rc) = ac(array('frobnicate'));
check($rc == 64, 'unknown subcommand: usage error (64)');
reset_log();
foreach (array(
    array('register', 'http://auth.example.org', 'pbx.example.com'),
    array('register', 'https://auth.example.org;id', 'pbx.example.com'),
    array('register', 'https://$(id).example.org', 'pbx.example.com'),
    array('register', "https://auth.example.org\n", 'pbx.example.com'),
    array('register', 'https://auth.example.org', 'pbx.example.com;id'),
    array('register', 'https://auth.example.org', '`id`.example.com'),
    array('register', 'https://auth.example.org', 'pbx.example.com', 'yes'),
    array('register', 'https://auth.example.org'),
    array('import', 'pbx.example.com|id'),
    array('import', 'pbx.example.com', '{"password":"x"}'),
    array('save', 'domain=pbx.example.com'),
    array('telegram-save', $TOKEN),
    array('telegram-test', 'x'),
    array('status', 'x'),
) as $bad) {
    list($rc) = ac($bad);
    check($rc == 2 || $rc == 64, 'rejected: '.json_encode($bad)." (rc $rc)");
}
check(argvlog() === '', 'no program runs for rejected arguments');
check(!file_exists($CONF), 'nothing written for rejected arguments');

// ===================================================================== import
echo "--- import\n";
$ACC = array('username' => '3f2504e0-4f89-41d3-9a0c-0305e82c3301', 'password' => $PASS,
    'fulldomain' => 'c36f50e8-4632-44f0-83fe-e070fef28a10.auth.example.org', 'subdomain' => 'c36f50e8-4632-44f0-83fe-e070fef28a10');
foreach (array('not json' => 'nope{', 'missing password' => json_encode(array_diff_key($ACC, array('password' => 1))),
               'unknown key' => json_encode($ACC + array('x' => 1)),
               'fulldomain with metacharacters' => json_encode(array_merge($ACC, array('fulldomain' => 'a;b'))),
               'password with a newline' => json_encode(array_merge($ACC, array('password' => "$PASS\nserver=x")))) as $name => $json) {
    list($rc) = ac(array('import', 'pbx.example.com'), $json);
    check($rc == 2, "import rejects bad JSON: $name (rc $rc)");
}
check(!file_exists("$CONF/acmedns.json"), 'rejected import writes no file');
list($rc, $out, $err) = ac(array('import', 'PBX.example.com'), json_encode($ACC));
check($rc == 0, "import of a valid account succeeds (rc $rc) ".trim($err));
check(is_file("$CONF/acmedns.json") && mode("$CONF/acmedns.json") === 0600, 'acmedns.json has mode 0600');
check(is_dir($CONF) && mode($CONF) === 0700, 'the configuration directory has mode 0700');
check(strpos($out.$err, $PASS) === FALSE, 'import prints no password');
check(strpos($out, 'fulldomain=c36f50e8-4632-44f0-83fe-e070fef28a10.auth.example.org') !== FALSE, 'import prints the fulldomain');
$stored = json_decode((string)@file_get_contents("$CONF/acmedns.json"), TRUE);
check(is_array($stored) && array_keys($stored) === array('pbx.example.com')
    && $stored['pbx.example.com']['password'] === $PASS && $stored['pbx.example.com']['fulldomain'] === $ACC['fulldomain']
    && $stored['pbx.example.com']['username'] === $ACC['username'] && $stored['pbx.example.com']['subdomain'] === $ACC['subdomain'],
    'acmedns.json uses the lego storage format: {domain: account}');
list($rc) = ac(array('import', 'pbx.example.com'), json_encode(array_merge($ACC, array('subdomain' => 'c36f50e8-4632-44f0-83fe-e070fef28a11',
    'fulldomain' => 'c36f50e8-4632-44f0-83fe-e070fef28a11.auth.example.org'))));
check($rc == 3, "an existing account is not replaced without \"replace\" (rc $rc)");
check(json_decode(file_get_contents("$CONF/acmedns.json"), TRUE)['pbx.example.com']['subdomain'] === $ACC['subdomain'], 'existing account kept');
list($rc) = ac(array('import', 'pbx.example.com', 'replace'), json_encode($ACC));
check($rc == 0, 'import with "replace" overwrites the account');
// una cuenta por central: importar para otro dominio tampoco borra la cuenta guardada sin "replace"
list($rc) = ac(array('import', 'other.example.com'), json_encode($ACC));
check($rc == 3, "an account for another domain is not replaced without \"replace\" (rc $rc)");
check(array_keys(json_decode(file_get_contents("$CONF/acmedns.json"), TRUE)) === array('pbx.example.com'),
    'the saved account of pbx.example.com is kept when importing another domain');

// ===================================================================== save
echo "--- save\n";
$good = "domain=pbx.example.com\nemail=admin@example.com\nserver=https://auth.example.org\nstaging=1\n";
list($rc, $out, $err) = ac(array('save'), $good);
check($rc == 0, "save succeeds (rc $rc) ".trim($err));
check(@file_get_contents("$CONF/acme.conf") === "domain=pbx.example.com\nemail=admin@example.com\nserver=https://auth.example.org\nstaging=1\nmethod=dns-01\n",
    'acme.conf holds key=value lines with method=dns-01');
check(dir_entries($CONF) == array('acme.conf', 'acmedns.json'), 'no temporary file left behind (temp file + rename)');
$before = file_get_contents("$CONF/acme.conf");
foreach (array('http server' => "domain=pbx.example.com\nemail=a@example.com\nserver=http://auth.example.org\nstaging=0\n",
               'unknown key' => "domain=pbx.example.com\nemail=a@example.com\nserver=https://auth.example.org\nstaging=0\nmethod=http-01\n",
               'duplicate key' => "domain=pbx.example.com\ndomain=evil.example.com\nemail=a@example.com\nserver=https://auth.example.org\nstaging=0\n",
               'missing key' => "domain=pbx.example.com\nemail=a@example.com\nstaging=0\n",
               'bad staging' => "domain=pbx.example.com\nemail=a@example.com\nserver=https://auth.example.org\nstaging=yes\n",
               'shell metacharacters' => "domain=pbx.example.com;reboot\nemail=a@example.com\nserver=https://auth.example.org\nstaging=0\n",
               'bad email' => "domain=pbx.example.com\nemail=a b@example.com\nserver=https://auth.example.org\nstaging=0\n") as $name => $in) {
    list($rc) = ac(array('save'), $in);
    check($rc == 2, "save rejects: $name (rc $rc)");
}
check(file_get_contents("$CONF/acme.conf") === $before, 'a rejected save leaves acme.conf untouched');
// Escritura atómica: un enlace simbólico plantado en lugar de acme.conf se reemplaza, nunca se sigue
file_put_contents("$tmp/victim", "untouched\n");
unlink("$CONF/acme.conf");
symlink("$tmp/victim", "$CONF/acme.conf");
list($rc) = ac(array('save'), $good);
check($rc == 0 && !is_link("$CONF/acme.conf") && file_get_contents("$tmp/victim") === "untouched\n",
    'save replaces a planted symlink instead of writing through it');

// ===================================================================== telegram-save
echo "--- telegram-save\n";
list($rc) = ac(array('telegram-save'), "chat_id=-100123\n");
check($rc == 2, "chat_id alone with no saved token is rejected (rc $rc)");
foreach (array('bad token' => "bot_token=123:short\nchat_id=-100123\n", 'bad chat_id' => "bot_token=$TOKEN\nchat_id=@x\n",
               'unknown key' => "bot_token=$TOKEN\nchat_id=-100123\napi_url=https://evil.example.org\n") as $name => $in) {
    list($rc) = ac(array('telegram-save'), $in);
    check($rc == 2, "telegram-save rejects: $name (rc $rc)");
}
list($rc, $out, $err) = ac(array('telegram-save'), "bot_token=$TOKEN\nchat_id=-100123\n");
check($rc == 0, "telegram-save succeeds (rc $rc) ".trim($err));
check(is_file("$CONF/telegram.conf") && mode("$CONF/telegram.conf") === 0600, 'telegram.conf has mode 0600');
check(@file_get_contents("$CONF/telegram.conf") === "bot_token=$TOKEN\nchat_id=-100123\n", 'telegram.conf holds bot_token and chat_id');
check(strpos($out.$err, 'example_fake_token') === FALSE, 'telegram-save prints no token');
list($rc) = ac(array('telegram-save'), "chat_id=@mi_canal\n");
check($rc == 0 && file_get_contents("$CONF/telegram.conf") === "bot_token=$TOKEN\nchat_id=@mi_canal\n",
    'chat_id alone keeps the saved token');
// api_url (que tlania-notify también lee) se conserva si es válido; uno no válido se descarta
file_put_contents("$CONF/telegram.conf", "bot_token=$TOKEN\nchat_id=@mi_canal\napi_url=https://tg.example.org\n");
list($rc) = ac(array('telegram-save'), "chat_id=-100123\n");
check($rc == 0 && file_get_contents("$CONF/telegram.conf") === "bot_token=$TOKEN\nchat_id=-100123\napi_url=https://tg.example.org\n",
    'telegram-save keeps a valid saved api_url');
file_put_contents("$CONF/telegram.conf", "bot_token=$TOKEN\nchat_id=-100123\napi_url=file:///etc/passwd\n");
list($rc) = ac(array('telegram-save'), "chat_id=-100123\n");
check($rc == 0 && file_get_contents("$CONF/telegram.conf") === "bot_token=$TOKEN\nchat_id=-100123\n",
    'telegram-save drops an invalid saved api_url');
list($rc) = ac(array('telegram-save'), "chat_id=@mi_canal\n");   // el estado de abajo espera este chat

// ===================================================================== status
echo "--- status\n";
list($rc, $out) = ac(array('status'));
check($rc == 0, 'status succeeds');
$lines = explode("\n", trim($out));
foreach (array('domain=pbx.example.com', 'email=admin@example.com', 'server=https://auth.example.org', 'staging=1',
               'method=dns-01', 'fulldomain=c36f50e8-4632-44f0-83fe-e070fef28a10.auth.example.org', 'account=yes',
               'telegram=yes', 'chat_id=@mi_canal') as $l)
    check(in_array($l, $lines, TRUE), "status prints $l");
check(strpos($out, $PASS) === FALSE && strpos($out, 'example_fake_token') === FALSE && strpos($out, $ACC['username']) === FALSE,
    'status prints no password, token or username');
list($rc, $out) = ac(array('status'), '', array_merge($PATHS, array('conf_dir' => "$tmp/none")));
check($rc == 0 && in_array('account=no', explode("\n", trim($out)), TRUE) && in_array('telegram=no', explode("\n", trim($out)), TRUE),
    'status with nothing saved: account=no, telegram=no');

// ===================================================================== telegram-test
echo "--- telegram-test\n";
reset_log();
list($rc, $out, $err) = ac(array('telegram-test'), '', array_merge($PATHS, array('notify' => "$tmp/bin/missing-notify")));
check($rc == 4 && strpos($err, 'tlania-notify is not installed') !== FALSE, "telegram-test without tlania-notify: rc 4 and a clear message (rc $rc)");
list($rc) = ac(array('telegram-test'));
$log = argvlog();
$call = json_decode(trim($log), TRUE);
check($rc == 0 && is_array($call) && $call['argv'] === array('--test'), 'telegram-test runs tlania-notify --test');
check(is_array($call) && $call['conf'] === "$CONF/telegram.conf", 'tlania-notify reads the saved telegram.conf');
check(strpos($log, 'example_fake_token') === FALSE, 'the token never appears in the argv of tlania-notify');
list($rc) = ac(array('telegram-test'), '', NULL, array('NOTIFY_RC' => '1'));
check($rc == 1, 'telegram-test passes on the tlania-notify failure');

// ===================================================================== directorio de configuración
echo "--- configuration directory\n";
mkdir("$tmp/elsewhere", 0755);
symlink("$tmp/elsewhere", "$tmp/linkdir");
list($rc) = ac(array('save'), $good, array_merge($PATHS, array('conf_dir' => "$tmp/linkdir")));
check($rc == 1 && dir_entries("$tmp/elsewhere") === array(), 'a symlinked configuration directory is refused');
mkdir("$tmp/loose", 0755);
list($rc) = ac(array('save'), $good, array_merge($PATHS, array('conf_dir' => "$tmp/loose")));
check($rc == 0 && mode("$tmp/loose") === 0700, 'an existing configuration directory is tightened to 0700');

// ===================================================================== register (acme-dns falso por HTTPS)
echo "--- register\n";
$PY = which('python3');
$OPENSSL = which('openssl');
if (is_null($PY) || is_null($OPENSSL) || is_null($CURL)) {
    echo "SKIP: register needs python3, openssl and curl\n";
} else {
    $o = NULL;
    $orc = NULL;
    exec(escapeshellarg($OPENSSL).' req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1'.
        ' -addext subjectAltName=IP:127.0.0.1 -keyout '.escapeshellarg("$tmp/tls-private").' -out '.escapeshellarg("$tmp/tls-cert").' 2>/dev/null', $o, $orc);
    check($orc == 0, 'test certificate created');
    $start = function ($mode) use ($tmp, $PY, $ROOT, &$server) {
        if (is_resource($server)) { proc_terminate($server); proc_close($server); }
        @unlink("$tmp/port");
        @unlink("$tmp/server.log");
        $pipes = NULL;
        $server = proc_open(array($PY, "$ROOT/tests/fixtures/fake_acmedns_server.py", "$tmp/tls-cert", "$tmp/tls-private",
            "$tmp/port", "$tmp/server.log", $mode), array(0 => array('file', '/dev/null', 'r'),
            1 => array('file', '/dev/null', 'w'), 2 => array('file', "$tmp/server.err", 'w')), $pipes);
        for ($i = 0; $i < 100 && !is_file("$tmp/port"); $i++) usleep(50000);
        return 'https://127.0.0.1:'.trim((string)@file_get_contents("$tmp/port"));
    };
    $REG = array_merge($PATHS, array('conf_dir' => "$tmp/reg"));

    $url = $start('ok');
    reset_log();
    list($rc, $out, $err) = ac(array('register', $url, 'pbx.example.com'), '', $REG);
    check($rc == 0, "register against the fake acme-dns succeeds (rc $rc) ".trim($err));
    check(is_file("$tmp/reg/acmedns.json") && mode("$tmp/reg/acmedns.json") === 0600, 'register stores acmedns.json with mode 0600');
    check(is_dir("$tmp/reg") && mode("$tmp/reg") === 0700, 'register creates the directory with mode 0700');
    $st = json_decode((string)@file_get_contents("$tmp/reg/acmedns.json"), TRUE);
    check(isset($st['pbx.example.com']) && $st['pbx.example.com']['password'] === $PASS
        && $st['pbx.example.com']['server_url'] === $url, 'the stored account keeps the password and the server URL');
    check(strpos($out.$err, $PASS) === FALSE, 'register prints no password');
    check(strpos($out, 'fulldomain=c36f50e8-4632-44f0-83fe-e070fef28a10.auth.example.org') !== FALSE, 'register prints the fulldomain');
    $log = argvlog();
    $call = json_decode(trim($log), TRUE);
    $cargv = is_array($call) ? $call['argv'] : array();
    check($log !== '' && strpos($log, $PASS) === FALSE, 'the password never appears in the argv of curl');
    check(in_array("$url/register", $cargv, TRUE) && in_array('--max-time', $cargv, TRUE)
        && !in_array('-k', $cargv, TRUE) && !in_array('--insecure', $cargv, TRUE), 'curl: POST /register with a timeout and TLS verification');
    $req = json_decode(trim((string)@file_get_contents("$tmp/server.log")), TRUE);
    check(is_array($req) && $req['path'] === '/register', 'the fake acme-dns saw POST /register');

    list($rc) = ac(array('register', $url, 'pbx.example.com'), '', $REG);
    check($rc == 3, "register refuses to replace an existing account without \"replace\" (rc $rc)");
    list($rc) = ac(array('register', $url, 'pbx.example.com', 'replace'), '', $REG);
    check($rc == 0, 'register with "replace" succeeds');

    list($rc) = ac(array('register', $url, 'pbx.example.com'), '', array_merge($REG, array('conf_dir' => "$tmp/reg-nocacert", 'curl_cacert' => NULL)));
    check($rc == 1 && !file_exists("$tmp/reg-nocacert/acmedns.json"), "an untrusted server certificate fails: TLS is verified (rc $rc)");

    foreach (array('badjson', 'badkeys', 'error') as $mode) {
        $url = $start($mode);
        list($rc) = ac(array('register', $url, 'pbx.example.com'), '', array_merge($REG, array('conf_dir' => "$tmp/reg-$mode")));
        check($rc == 1 && !file_exists("$tmp/reg-$mode/acmedns.json"), "register fails cleanly on a \"$mode\" reply (rc $rc)");
    }
}

echo "\n$passes passed, $failures failed\n";
exit($failures ? 1 : 0);
