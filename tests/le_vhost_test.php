<?php
/*
 * sec_letsencrypt (T14.4): the module reads the SSL vhost of Apache from the platform layer
 * (file.apache_ssl_vhost) instead of /etc/httpd/conf.d/ssl.conf, through le_ssl_vhost().
 * The web stub /var/www/html/libs/TlaniaPlatform.class.php is replaced here by the class of
 * the sibling checkout ../tlania-config_helpers (or TLANIA_CONFIG_HELPERS), loaded first.
 *
 * Run: php tests/le_vhost_test.php   (exit 1 on any failure)
 */
error_reporting(E_ALL);
ini_set('display_errors', '1');
$warnings = array();
set_error_handler(function ($no, $str) use (&$warnings) { $warnings[] = $str; return TRUE; });

$ROOT = dirname(__DIR__);
$CFG = getenv('TLANIA_CONFIG_HELPERS') ?: dirname($ROOT).'/tlania-config_helpers';
$failures = 0;
$passes = 0;
function check($cond, $name)
{
    global $failures, $passes;
    if ($cond) { $passes++; echo "PASS: $name\n"; }
    else { $failures++; echo "FAIL: $name\n"; }
}
if (!is_file("$CFG/platform/TlaniaPlatform.class.php") || !is_file("$CFG/platform/platform.d/debian13.conf")) {
    echo "FAIL: the platform layer is not at $CFG (clone tlania-config_helpers next to this repository or set TLANIA_CONFIG_HELPERS)\n";
    exit(1);
}
require_once "$CFG/platform/TlaniaPlatform.class.php";
require_once "$ROOT/modules/sec_letsencrypt/libs/letsencrypt.lib.php";

check(function_exists('le_ssl_vhost'), 'le_ssl_vhost() exists');
if (function_exists('le_ssl_vhost')) {
    $GLOBALS['TLANIA_PLATFORM_FILE'] = "$CFG/platform/platform.d/debian13.conf";
    check(le_ssl_vhost() === '/etc/apache2/sites-available/default-ssl.conf', 'Debian data: the vhost of file.apache_ssl_vhost');
    $GLOBALS['TLANIA_PLATFORM'] = array('file.apache_ssl_vhost' => '/srv/test/ssl.conf');
    check(le_ssl_vhost() === '/srv/test/ssl.conf', 'the injected platform value wins');
    $GLOBALS['TLANIA_PLATFORM'] = array('file.apache_ssl_vhost' => '');
    check(le_ssl_vhost() === NULL, 'no platform value: NULL (the page still renders)');
    unset($GLOBALS['TLANIA_PLATFORM'], $GLOBALS['TLANIA_PLATFORM_FILE']);
}

// le_has_server_name(): previous behaviour kept, and NULL (no vhost known) is "no ServerName"
$tmp = sys_get_temp_dir().'/tlania-le-vhost-test-'.getmypid();
@mkdir($tmp, 0700);
file_put_contents("$tmp/with.conf", "<VirtualHost *:443>\n\tServerName pbx.example.com\n</VirtualHost>\n");
file_put_contents("$tmp/without.conf", "<VirtualHost *:443>\n#ServerName x.example.com\n</VirtualHost>\n");
check(le_has_server_name("$tmp/with.conf") === TRUE, 'an active ServerName is found');
check(le_has_server_name("$tmp/without.conf") === FALSE, 'a commented ServerName does not count');
check(le_has_server_name("$tmp/missing.conf") === FALSE, 'a missing file has no ServerName');
check(le_has_server_name(NULL) === FALSE, 'NULL has no ServerName');
foreach (array('with.conf', 'without.conf') as $f) unlink("$tmp/$f");
rmdir($tmp);

foreach (array('index.php', 'installcert.php') as $f) {
    $src = file_get_contents("$ROOT/modules/sec_letsencrypt/$f");
    check(strpos($src, '/etc/httpd') === FALSE && strpos($src, 'le_has_server_name(le_ssl_vhost())') !== FALSE,
        "$f checks ServerName in le_ssl_vhost(), not /etc/httpd/conf.d/ssl.conf");
}
check(count($warnings) == 0, 'no PHP warning or deprecation: '.implode(' | ', $warnings));

echo "\n$passes passed, $failures failed\n";
exit($failures ? 1 : 0);
