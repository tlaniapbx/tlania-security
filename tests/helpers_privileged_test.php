<?php
/*
 * Pruebas de los helpers root de issabel-security a cargo del trabajo de
 * empaquetado / certificados (no necesitan root, red ni Asterisk):
 *   setup/usr/share/issabel/privileged/ssl_certbot
 *   setup/usr/share/issabel/privileged/manage_geoip_key
 *   setup/usr/share/issabel/privileged/anonymoussip
 *   setup/usr/share/issabel/privileged/setadminpwd
 *
 * Cada helper se ejecuta en un proceso PHP hijo mediante un pequeño runner que establece
 * $GLOBALS['ISSABEL_PRIV_PATHS'] (archivos bajo un directorio raíz falso, programas
 * simulados) y llama a la función main del helper. Los programas simulados registran su
 * argv y stdin (JSON, una llamada por línea) y responden desde un mapa de fixtures.
 *
 * Ejecutar: php tests/helpers_privileged_test.php   (salida 1 ante cualquier fallo)
 * SEC_TEST_ROOT=/path/to/tree ejecuta las mismas comprobaciones contra otro árbol.
 */
error_reporting(E_ALL);
ini_set('display_errors', '1');

$ROOT = getenv('SEC_TEST_ROOT') ? rtrim(getenv('SEC_TEST_ROOT'), '/') : dirname(__DIR__);
$PRIV = "$ROOT/setup/usr/share/issabel/privileged";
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
    if (!is_dir($d) || is_link($d)) return;
    foreach (scandir($d) as $f) {
        if ($f == '.' || $f == '..') continue;
        $p = "$d/$f";
        (is_dir($p) && !is_link($p)) ? rrmdir($p) : unlink($p);
    }
    rmdir($d);
}

// ---------------------------------------------------------------- scratch
$tmp = rtrim(sys_get_temp_dir(), '/').'/issabel-sec-helpers-test-'.getmypid();
rrmdir($tmp);
mkdir($tmp, 0700, TRUE);
$bin = "$tmp/bin";
mkdir($bin, 0700);

$stub = <<<'STUB'
<?php
$args = array_slice($argv, 1);   // drop stub.php; $args[0] is the stubbed program
$args[0] = basename($args[0]);
$in = '';
if (in_array('--config', $args, TRUE) || getenv('STUB_READ_STDIN')) $in = stream_get_contents(STDIN);
file_put_contents(getenv('STUB_LOG'), json_encode(array('argv' => $args, 'stdin' => $in))."\n", FILE_APPEND);
$fx = json_decode((string)@file_get_contents(getenv('STUB_FIXTURES')), TRUE);
$key = implode(' ', $args);
if ($args[0] == 'curl' && is_array($fx) && isset($fx['curl'])) {
    $i = array_search('--output', $args, TRUE);
    if (isset($fx['curl']['copy']) && $i !== FALSE) copy($fx['curl']['copy'], $args[$i + 1]);
    exit(isset($fx['curl']['rc']) ? (int)$fx['curl']['rc'] : 0);
}
if (is_array($fx) && isset($fx[$key])) {
    $r = $fx[$key];
    if (is_string($r)) $r = array('out' => $r);
    if (isset($r['out'])) echo $r['out'];
    if (isset($r['err'])) fwrite(STDERR, $r['err']);
    exit(isset($r['rc']) ? (int)$r['rc'] : 0);
}
exit(0);
STUB;
file_put_contents("$tmp/stub.php", $stub);
foreach (array('certbot', 'asterisk', 'curl') as $c) {
    file_put_contents("$bin/$c", "#!/bin/sh\nexec ".escapeshellarg(PHP_BINARY).' '.escapeshellarg("$tmp/stub.php")." \"\$0\" \"\$@\"\n");
    chmod("$bin/$c", 0755);
}
putenv("STUB_LOG=$tmp/calls.log");
putenv("STUB_FIXTURES=$tmp/fixtures.json");

// Runner: establece las anulaciones de rutas, incluye el helper (su main está protegido),
// llama a su función main con el argv dado.
$runner = <<<'RUNNER'
<?php
error_reporting(E_ALL);
set_error_handler(function ($no, $str, $file, $line) {
    if (!(error_reporting() & $no)) return FALSE;
    fwrite(STDERR, "PHPWARN: $str at $file:$line\n");
    return FALSE;
});
$spec = json_decode(getenv('RUN_SPEC'), TRUE);
$GLOBALS['ISSABEL_PRIV_PATHS'] = $spec['paths'];
$argv = $spec['argv'];
$_SERVER['argv'] = $argv;
$argc = count($argv);
ob_start();
require $spec['helper'];
ob_end_clean();
if (!function_exists($spec['main'])) {
    fwrite(STDERR, "helper has no {$spec['main']}() entry point\n");
    exit(99);
}
$f = $spec['main'];
exit(($f == 'sp_main') ? $f($argv, STDIN) : $f($argv));
RUNNER;
file_put_contents("$tmp/runner.php", $runner);

function fixtures(array $fx)
{
    global $tmp;
    file_put_contents("$tmp/fixtures.json", json_encode($fx));
    @unlink("$tmp/calls.log");
}
function calls()
{
    global $tmp;
    $r = array();
    if (!file_exists("$tmp/calls.log")) return $r;
    foreach (file("$tmp/calls.log") as $l) $r[] = json_decode($l, TRUE);
    return $r;
}
function call_argvs()
{
    return array_map(function ($c) { return $c['argv']; }, calls());
}

/** Ejecuta el helper $name con $argv; devuelve array(rc, stdout, stderr). */
function run_helper($name, $main, array $argv, array $paths, $stdin = '')
{
    global $tmp, $PRIV;
    $spec = json_encode(array(
        'helper' => "$PRIV/$name", 'main' => $main,
        'argv' => array_merge(array($name), $argv), 'paths' => $paths,
    ));
    $env = getenv();
    $env['RUN_SPEC'] = $spec;
    $pipes = NULL;
    $p = proc_open(array(PHP_BINARY, "$tmp/runner.php"), array(
        0 => array('pipe', 'r'), 1 => array('pipe', 'w'), 2 => array('pipe', 'w'),
    ), $pipes, NULL, $env);
    fwrite($pipes[0], $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    if (strpos($err, 'PHPWARN') !== FALSE) check(FALSE, "$name ".implode(' ', $argv)." runs E_ALL clean: ".trim($err));
    return array(proc_close($p), $out, $err);
}

$ME = posix_getpwuid(posix_geteuid());
$ME = $ME['name'];

// ===================================================================== ssl_certbot
echo "--- ssl_certbot\n";
$fr = "$tmp/sslroot";
foreach (array('httpd', 'le/live/pbx.example.com', 'keys', 'pki') as $d) mkdir("$fr/$d", 0755, TRUE);
$SSLCONF = "Listen 443 https\n<VirtualHost _default_:443>\n#ServerName www.example.com:443\n".
    "SSLCertificateFile $fr/pki/secret.txt\nSSLCertificateKeyFile $fr/pki/secret.txt\n</VirtualHost>\n";
file_put_contents("$fr/httpd/ssl.conf", $SSLCONF);
file_put_contents("$fr/pki/secret.txt", "TOP-SECRET-ROOT-FILE\n");
$CERT_D = "-----BEGIN CERTIFICATE-----\nDEFAULT\n-----END CERTIFICATE-----\n";
$KEY_D = "-----BEGIN PRIVATE KEY-----\nDEFAULTKEY\n-----END PRIVATE KEY-----\n";
file_put_contents("$fr/pki/localhost.crt", $CERT_D);
file_put_contents("$fr/pki/localhost.key", $KEY_D);
$CERT_LE = "-----BEGIN CERTIFICATE-----\nLECERT\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----\n";
$KEY_LE = "-----BEGIN PRIVATE KEY-----\nLEKEY\n-----END PRIVATE KEY-----\n";
$SC = array(
    'certbot' => "$bin/certbot", 'asterisk' => "$bin/asterisk",
    'ssl_conf' => "$fr/httpd/ssl.conf", 'values' => "$fr/le/values",
    'live_dir' => "$fr/le/live", 'webroot' => "$fr/www",
    'keys_dir' => "$fr/keys", 'default_cert' => "$fr/pki/localhost.crt",
    'default_key' => "$fr/pki/localhost.key", 'pem_owner' => $ME,
);
$sc = function (array $argv) use ($SC) { return run_helper('ssl_certbot', 'sc_main', $argv, $SC); };

fixtures(array());
list($rc) = $sc(array('insertservername', 'PBX.example.com'));
$conf = file_get_contents("$fr/httpd/ssl.conf");
check($rc == 0 && strpos($conf, "<VirtualHost _default_:443>\nServerName pbx.example.com\n") !== FALSE,
    'insertservername: ServerName inserted after <VirtualHost _default_:443> (lowercased)');
list($rc) = $sc(array('editservername', 'other.example.com'));
$conf = file_get_contents("$fr/httpd/ssl.conf");
check($rc == 0 && substr_count($conf, "\nServerName ") == 1 && strpos($conf, "ServerName other.example.com\n") !== FALSE,
    'editservername: the active ServerName is replaced, a single one remains');
check(strpos($conf, "#ServerName www.example.com:443") !== FALSE, 'editservername: commented ServerName untouched');
list($rc) = $sc(array('insertservername', 'again.example.com'));
check($rc == 0 && substr_count(file_get_contents("$fr/httpd/ssl.conf"), "\nServerName ") == 1,
    'insertservername with an existing ServerName replaces it (no duplicate)');
$before = file_get_contents("$fr/httpd/ssl.conf");
foreach (array("evil.com\nInclude /etc/shadow", 'evil.com Include', '-evil.com', 'localhost', '', '*.example.com', "x.com\n") as $bad) {
    list($rc) = $sc(array('insertservername', $bad));
    check($rc == 1 && file_get_contents("$fr/httpd/ssl.conf") === $before,
        'insertservername rejects '.json_encode($bad).' and leaves ssl.conf unchanged');
}
list($rc) = $sc(array('editservername', "a.com\nSSLEngine off"));
check($rc == 1 && file_get_contents("$fr/httpd/ssl.conf") === $before, 'editservername rejects newline injection');

// newcertificate
file_put_contents("$fr/le/live/pbx.example.com/fullchain.pem", $CERT_LE);
file_put_contents("$fr/le/live/pbx.example.com/privkey.pem", $KEY_LE);
fixtures(array('certbot -n -i apache -a webroot -w '.$fr.'/www --agree-tos --email admin@example.com --cert-name pbx.example.com -d pbx.example.com --test-cert'
    => array('out' => "Congratulations\n")));
list($rc, $out) = $sc(array('newcertificate', 'admin@example.com', 'pbx.example.com', 'staging'));
$argvs = call_argvs();
check($rc == 0 && strpos($out, 'Congratulations') !== FALSE, 'newcertificate: certbot output returned, exit 0');
check(isset($argvs[0]) && $argvs[0] == array('certbot', '-n', '-i', 'apache', '-a', 'webroot', '-w', "$fr/www",
    '--agree-tos', '--email', 'admin@example.com', '--cert-name', 'pbx.example.com', '-d', 'pbx.example.com', '--test-cert'),
    'newcertificate: certbot argv (staging -> --test-cert, fixed --cert-name)');
$pem = @file_get_contents("$fr/keys/asterisk.pem");
check($pem === $CERT_LE.$KEY_LE, 'newcertificate: asterisk.pem = live fullchain + privkey of the domain');
check($pem !== FALSE && strpos($pem, 'TOP-SECRET') === FALSE, 'asterisk.pem never contains the SSLCertificate* files of ssl.conf');
check((fileperms("$fr/keys/asterisk.pem") & 0777) == 0640, 'asterisk.pem mode 0640');
check(in_array(array('asterisk', '-rx', 'core reload'), $argvs, TRUE), 'newcertificate: Asterisk reloaded with asterisk -rx (argv)');

fixtures(array());
foreach (array(
    array(array('newcertificate', 'admin@example.com', 'pbx.example.com', '--test-cert'), 'staging other than "staging"'),
    array(array('newcertificate', "admin@example.com\nx", 'pbx.example.com'), 'email with newline'),
    array(array('newcertificate', 'admin@example.com', 'pbx.example.com;id'), 'domain with ;'),
    array(array('newcertificate', 'admin@example.com', '--server=http://evil'), 'domain as an option'),
    array(array('newcertificate', 'admin@example.com'), 'missing domain'),
    array(array('newcertificate', 'a b@example.com', 'pbx.example.com'), 'email with space'),
) as $case) {
    list($rc) = $sc($case[0]);
    check($rc == 1 && count(calls()) == 0, 'newcertificate rejects '.$case[1].' without running certbot');
}
fixtures(array('certbot -n -i apache -a webroot -w '.$fr.'/www --agree-tos --email admin@example.com --cert-name pbx.example.com -d pbx.example.com'
    => array('rc' => 1, 'out' => "Challenge failed\n")));
list($rc, , $err) = $sc(array('newcertificate', 'admin@example.com', 'pbx.example.com'));
check($rc == 1 && strpos($err, 'Challenge failed') !== FALSE, 'newcertificate: certbot failure reported with its output, exit 1');

// writevars
list($rc) = $sc(array('writevars', 'admin@example.com', 'pbx.example.com'));
check($rc == 0 && file_get_contents("$fr/le/values") === "domain=pbx.example.com\nemail=admin@example.com\n", 'writevars: values file content');
foreach (array(array('admin@example.com', "pbx.example.com\nemail=x@y.z"), array("a@b.co\ndomain=evil.com", 'pbx.example.com'), array('admin@example.com')) as $bad) {
    list($rc) = $sc(array_merge(array('writevars'), $bad));
    check($rc == 1 && file_get_contents("$fr/le/values") === "domain=pbx.example.com\nemail=admin@example.com\n",
        'writevars rejects '.json_encode($bad).' (values unchanged)');
}

// renewcertificate: certificado sin cambios -> sin reescritura, sin reload
fixtures(array('asterisk -rx core show version' => "Asterisk 24.0.0\n"));
$mtime = filemtime("$fr/keys/asterisk.pem");
list($rc) = $sc(array('renewcertificate'));
$argvs = call_argvs();
check($rc == 0 && isset($argvs[0]) && $argvs[0] == array('certbot', 'renew', '-n'), 'renewcertificate: certbot renew -n');
check(!in_array(array('asterisk', '-rx', 'core reload'), $argvs, TRUE), 'renewcertificate: no Asterisk reload when the certificate did not change');
// certificado renovado -> reescrito, reload
file_put_contents("$fr/le/live/pbx.example.com/fullchain.pem", str_replace('LECERT', 'LECERT2', $CERT_LE));
fixtures(array('asterisk -rx core show version' => "Asterisk 24.0.0\n"));
list($rc) = $sc(array('renewcertificate'));
check($rc == 0 && strpos(file_get_contents("$fr/keys/asterisk.pem"), 'LECERT2') !== FALSE &&
    in_array(array('asterisk', '-rx', 'core reload'), call_argvs(), TRUE), 'renewcertificate: renewed certificate copied and Asterisk reloaded');
// Asterisk no está en ejecución -> sin reload
file_put_contents("$fr/le/live/pbx.example.com/fullchain.pem", str_replace('LECERT', 'LECERT3', $CERT_LE));
fixtures(array('asterisk -rx core show version' => array('rc' => 1)));
$sc(array('renewcertificate'));
check(!in_array(array('asterisk', '-rx', 'core reload'), call_argvs(), TRUE), 'renewcertificate: no reload when Asterisk is not running');

// un enlace simbólico plantado en el directorio de claves propiedad de asterisk se reemplaza, no se sigue
file_put_contents("$fr/victim", "ROOT FILE\n");
unlink("$fr/keys/asterisk.pem");
symlink("$fr/victim", "$fr/keys/asterisk.pem");
file_put_contents("$fr/le/live/pbx.example.com/fullchain.pem", $CERT_LE);
fixtures(array());
list($rc) = $sc(array('renewcertificate'));
check($rc == 0 && file_get_contents("$fr/victim") === "ROOT FILE\n" && !is_link("$fr/keys/asterisk.pem") &&
    file_get_contents("$fr/keys/asterisk.pem") === $CERT_LE.$KEY_LE, 'asterisk.pem symlink is replaced by a regular file; its target is untouched');

// writeasteriskcert
unlink("$fr/keys/asterisk.pem");
unlink("$fr/le/values");
list($rc) = $sc(array('writeasteriskcert'));
check($rc == 0 && file_get_contents("$fr/keys/asterisk.pem") === $CERT_D.$KEY_D, 'writeasteriskcert: mod_ssl default pair when there is no Let\'s Encrypt account');
file_put_contents("$fr/keys/asterisk.pem", "CUSTOM\n");
list($rc) = $sc(array('writeasteriskcert'));
check($rc == 0 && file_get_contents("$fr/keys/asterisk.pem") === "CUSTOM\n", 'writeasteriskcert: an existing asterisk.pem is kept');
list($rc) = $sc(array('bogusverb'));
check($rc == 1, 'unknown verb: exit 1');
// archivo de valores manipulado: el dominio se vuelve a validar antes de construir una ruta
unlink("$fr/keys/asterisk.pem");
file_put_contents("$fr/le/values", "domain=../../pki\nemail=a@b.co\n");
list($rc) = $sc(array('writeasteriskcert'));
check($rc == 0 && file_get_contents("$fr/keys/asterisk.pem") === $CERT_D.$KEY_D, 'writeasteriskcert: an invalid stored domain is ignored (no path traversal)');

// Ejecutado como root, asterisk.pem lo escribe un hijo que corre como su dueño
// (runuser), de modo que un directorio de claves cambiado por un enlace simbólico entre las comprobaciones
// y la escritura no da nada más allá de los permisos propios del dueño.
file_put_contents("$bin/runuser", "#!/bin/bash\nprintf '%s\\n' \"\$*\" >> ".escapeshellarg("$tmp/runuser.log")."\n".
    "while [ \$# -gt 0 ] && [ \"\$1\" != \"--\" ]; do shift; done; shift\nexec \"\$@\"\n");
chmod("$bin/runuser", 0755);
$SCR = array_merge($SC, array('pem_owner' => 'pemowner-test', 'runuser' => "$bin/runuser"));
$scr = function (array $argv) use ($SCR) { return run_helper('ssl_certbot', 'sc_main', $argv, $SCR); };
unlink("$fr/keys/asterisk.pem");
@unlink("$tmp/runuser.log");
file_put_contents("$fr/le/values", "domain=pbx.example.com\nemail=a@b.co\n");
fixtures(array('asterisk -rx core show version' => "Asterisk 24.0.0\n"));
list($rc, , $err) = $scr(array('renewcertificate'));
$ru = (string)@file_get_contents("$tmp/runuser.log");
check($rc == 0 && file_get_contents("$fr/keys/asterisk.pem") === $CERT_LE.$KEY_LE && (fileperms("$fr/keys/asterisk.pem") & 0777) == 0640,
    'asterisk.pem written by the owner\'s child process (content, mode 0640)'.($rc ? " rc=$rc $err" : ''));
check($ru === '-u pemowner-test -- '.PHP_BINARY." $PRIV/ssl_certbot writepem $fr/keys\n",
    'the writer runs as runuser -u <owner> -- php ssl_certbot writepem <keys dir> (argv)');
check(in_array(array('asterisk', '-rx', 'core reload'), call_argvs(), TRUE), 'Asterisk reloaded after the owner wrote a new asterisk.pem');
fixtures(array('asterisk -rx core show version' => "Asterisk 24.0.0\n"));
list($rc) = $scr(array('renewcertificate'));
check($rc == 0 && !in_array(array('asterisk', '-rx', 'core reload'), call_argvs(), TRUE), 'owner writer: unchanged asterisk.pem, no reload');
// directorio de claves reemplazado por un enlace simbólico: el escritor lo rechaza
rename("$fr/keys", "$fr/keys.real");
mkdir("$fr/elsewhere", 0755);
symlink("$fr/elsewhere", "$fr/keys");
list($rc) = $scr(array('renewcertificate'));
check($rc == 1 && count(glob("$fr/elsewhere/*")) == 0 && count(glob("$fr/elsewhere/.*.tmp*")) == 0, 'owner writer refuses a symlinked keys directory');
unlink("$fr/keys");
rename("$fr/keys.real", "$fr/keys");
// validación de entrada de writepem (ejecutado directamente, como el usuario de prueba)
foreach (array(array(array('writepem', 'relative/dir'), "$CERT_D$KEY_D", 'relative directory'),
    array(array('writepem', "$fr/keys"), "not a pem\n", 'stdin without certificate and key'),
    array(array('writepem'), "$CERT_D$KEY_D", 'missing directory')) as $case) {
    $before = file_get_contents("$fr/keys/asterisk.pem");
    list($rc) = run_helper('ssl_certbot', 'sc_main', $case[0], $SC, $case[1]);
    check($rc == 1 && file_get_contents("$fr/keys/asterisk.pem") === $before, 'writepem rejects '.$case[2]);
}

// ================================================================ manage_geoip_key
echo "--- manage_geoip_key\n";
$gr = "$tmp/georoot";
mkdir("$gr/etc", 0755, TRUE);
mkdir("$gr/share/GeoIP", 0755, TRUE);
$GK = array('key_conf' => "$gr/etc/geoip_key.conf", 'csv_dir' => "$gr/share/GeoIP/GeoLite2-Country-CSV",
    'curl' => "$bin/curl", 'unzip' => '/usr/bin/unzip', 'url' => 'https://download.example.test/geo?license_key=');
$gk = function (array $argv) use ($GK) { return run_helper('manage_geoip_key', 'gk_main', $argv, $GK); };
$KEY = 'Ab12Cd_34EfGh56IjKl78';
list($rc) = $gk(array('save', $KEY));
check($rc == 0 && file_get_contents("$gr/etc/geoip_key.conf") === "LICENSE_KEY=$KEY\n", 'save: key stored as LICENSE_KEY=...');
check((fileperms("$gr/etc/geoip_key.conf") & 0777) == 0600, 'save: key file mode 0600');
list($rc, $out) = $gk(array('get'));
check($rc == 0 && $out === "$KEY\n", 'get: prints the stored key');
foreach (array("$KEY;rm -rf /", "$KEY\nLICENSE_KEY=other", 'short', '$(id)aaaaaaaaaaaaaaaa', "$KEY x") as $bad) {
    list($rc) = $gk(array('save', $bad));
    check($rc == 1 && file_get_contents("$gr/etc/geoip_key.conf") === "LICENSE_KEY=$KEY\n", 'save rejects '.json_encode($bad));
}
file_put_contents("$gr/etc/geoip_key.conf", "LICENSE_KEY=bad;key\n");
list($rc, $out) = $gk(array('get'));
check($rc == 0 && $out === '', 'get: an invalid stored key is not printed');
$gk(array('save', $KEY));

if (class_exists('ZipArchive') && is_executable('/usr/bin/unzip')) {
    $mkzip = function ($path, array $members) {
        $z = new ZipArchive();
        $z->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        foreach ($members as $n => $c) $z->addFromString($n, $c);
        $z->close();
    };
    $D = 'GeoLite2-Country-CSV_20261110/';
    $LOC = "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,is_in_european_union\n6252001,en,NA,\"North America\",US,\"United States\",0\n";
    $B4 = "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider\n8.8.8.0/24,6252001,6252001,,0,0\n";
    $B6 = "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider\n2001:4860::/32,6252001,6252001,,0,0\n";
    $good = "$tmp/good.zip";
    $mkzip($good, array($D.'GeoLite2-Country-Locations-en.csv' => $LOC, $D.'GeoLite2-Country-Blocks-IPv4.csv' => $B4,
        $D.'GeoLite2-Country-Blocks-IPv6.csv' => $B6, $D.'COPYRIGHT.txt' => "x\n", '../../evil.csv' => "pwned\n"));
    fixtures(array('curl' => array('copy' => $good)));
    list($rc, $out, $err) = $gk(array('download'));
    $c = calls();
    $csv = "$gr/share/GeoIP/GeoLite2-Country-CSV";
    check($rc == 0 && file_get_contents("$csv/GeoLite2-Country-Locations-en.csv") === $LOC &&
        file_get_contents("$csv/GeoLite2-Country-Blocks-IPv4.csv") === $B4 &&
        file_get_contents("$csv/GeoLite2-Country-Blocks-IPv6.csv") === $B6, 'download: the three CSV files are installed');
    check(count(glob("$csv/*")) == 3 && !file_exists("$gr/evil.csv") && !file_exists("$gr/share/evil.csv"), 'download: no other archive member is extracted (no path traversal)');
    check(isset($c[0]) && strpos(implode(' ', $c[0]['argv']), $KEY) === FALSE && strpos($c[0]['stdin'], $KEY) !== FALSE,
        'download: the key goes to curl on stdin, not on its command line');
    check(isset($c[0]) && in_array('=https', $c[0]['argv'], TRUE) && in_array('--fail', $c[0]['argv'], TRUE) && in_array('--max-filesize', $c[0]['argv'], TRUE),
        'download: curl restricted to https, --fail, --max-filesize');
    check(count(glob("$gr/share/GeoIP/.geolite2-*")) == 0, 'download: the work directory is removed');
    $bad = "$tmp/bad.zip";
    $mkzip($bad, array($D.'GeoLite2-Country-Locations-en.csv' => $LOC, $D.'GeoLite2-Country-Blocks-IPv4.csv' => "not,a,csv\n",
        $D.'GeoLite2-Country-Blocks-IPv6.csv' => $B6));
    fixtures(array('curl' => array('copy' => $bad)));
    list($rc) = $gk(array('download'));
    check($rc == 1 && file_get_contents("$csv/GeoLite2-Country-Blocks-IPv4.csv") === $B4, 'download: an unexpected CSV format is refused, installed data kept');
    fixtures(array('curl' => array('rc' => 22)));
    list($rc, , $err) = $gk(array('download'));
    check($rc == 1 && strpos($err, $KEY) === FALSE && is_dir($csv), 'download: curl failure reported without the key, installed data kept');
} else {
    echo "SKIP: download tests (ZipArchive or /usr/bin/unzip missing)\n";
}

// ===================================================================== anonymoussip
echo "--- anonymoussip\n";
$ar = "$tmp/anonroot";
mkdir("$ar/modules", 0755, TRUE);
$AS = array('chan_sip' => array("$ar/modules/chan_sip.so"), 'sip_general' => "$ar/sip_general_additional.conf",
    'issabel_conf' => "$ar/issabel.conf", 'asterisk' => "$ar/no-asterisk", 'mysql_dsn' => 'sqlite::memory:');
$as = function (array $argv) use ($AS) { return run_helper('anonymoussip', 'as_main', $argv, $AS); };
list($rc, $out) = $as(array('--enable'));
check($rc == 2 && strpos($out, 'not applicable') !== FALSE && !file_exists("$ar/sip_general_additional.conf"),
    '--enable without chan_sip: "not applicable", exit 2, nothing written');
list($rc) = $as(array('--conddisable'));
check($rc == 0 && !file_exists("$ar/sip_general_additional.conf"), '--conddisable without chan_sip: exit 0, sip_general_additional.conf not created');
list($rc, $out) = $as(array('--status'));
check($rc == 0 && $out === "not applicable\n", '--status without chan_sip: "not applicable"');
touch("$ar/modules/chan_sip.so");
file_put_contents("$ar/sip_general_additional.conf", "context=from-sip-external\n");
chmod("$ar/sip_general_additional.conf", 0664);
list($rc) = $as(array('--conddisable'));
check($rc == 0 && file_get_contents("$ar/sip_general_additional.conf") === "context=from-sip-external\nallowguest=no\n", '--conddisable with chan_sip: allowguest=no added');
check((fileperms("$ar/sip_general_additional.conf") & 0777) == 0664, 'mode of sip_general_additional.conf preserved');
list($rc) = $as(array('--enable'));
check($rc == 0 && file_get_contents("$ar/sip_general_additional.conf") === "context=from-sip-external\nallowguest=yes\n", '--enable: allowguest=yes');
list($rc) = $as(array('--conddisable'));
check($rc == 0 && strpos(file_get_contents("$ar/sip_general_additional.conf"), 'allowguest=yes') !== FALSE, '--conddisable keeps an explicit value');
list($rc, $out) = $as(array('--status'));
check($out === "enabled\n", '--status: enabled');
list($rc) = $as(array('--bogus'));
check($rc == 1, 'unknown option: exit 1');

// ===================================================================== setadminpwd
echo "--- setadminpwd\n";
$pr = "$tmp/pwdroot";
mkdir("$pr/etc/asterisk", 0755, TRUE);
file_put_contents("$pr/etc/amportal.conf", "AMPDBUSER=asteriskuser\nAMPDBPASS=oldpass\nAMPDBHOST=localhost\n");
chmod("$pr/etc/amportal.conf", 0640);
file_put_contents("$pr/etc/issabelpbx.conf", "<?php\n\$amp_conf['AMPDBUSER'] = 'asteriskuser';\n\$amp_conf['AMPDBPASS'] = 'oldpass';\n");
file_put_contents("$pr/etc/asterisk/res_odbc_additional.conf", "[asterisk]\nusername=>asteriskuser\npassword=>oldpass\n\n[asteriskcdrdb]\npassword=>oldpass\n");
$SP = array('etc' => "$pr/etc", 'asterisk_etc' => "$pr/etc/asterisk");
$sp = function (array $argv, $stdin = '') use ($SP) { return run_helper('setadminpwd', 'sp_main', $argv, $SP, $stdin); };
list($rc, $out) = $sp(array('--stdin'), "new Pass_1!\n");
check($rc == 0, 'setadminpwd --stdin: exit 0');
check(file_get_contents("$pr/etc/amportal.conf") === "AMPDBUSER=asteriskuser\nAMPDBPASS=new Pass_1!\nAMPDBHOST=localhost\n", 'amportal.conf: AMPDBPASS replaced');
check((fileperms("$pr/etc/amportal.conf") & 0777) == 0640, 'amportal.conf: mode preserved');
check(file_get_contents("$pr/etc/asterisk/res_odbc_additional.conf") === "[asterisk]\nusername=>asteriskuser\npassword=>new Pass_1!\n\n[asteriskcdrdb]\npassword=>new Pass_1!\n",
    'res_odbc_additional.conf: every password=> replaced');
check(strpos(file_get_contents("$pr/etc/issabelpbx.conf"), "\$amp_conf['AMPDBPASS'] = 'new Pass_1!';") !== FALSE, 'issabelpbx.conf: AMPDBPASS replaced');
check(strpos($out, 'CHANGED amportal.conf') !== FALSE && strpos($out, 'cdr_mysql') === FALSE && strpos($out, 'cbmysql') === FALSE,
    'missing cbmysql.conf/cdr_mysql.conf skipped');
$snap = file_get_contents("$pr/etc/amportal.conf");
foreach (array("a'b", 'a\\b', 'x$y', ' ', '') as $bad) {
    list($rc) = $sp(array('--stdin'), "$bad\n");
    check($rc == 1 && file_get_contents("$pr/etc/amportal.conf") === $snap, 'setadminpwd rejects '.json_encode($bad));
}
list($rc) = $sp(array('legacyArg1'));
check($rc == 0 && strpos(file_get_contents("$pr/etc/amportal.conf"), 'AMPDBPASS=legacyArg1') !== FALSE, 'legacy positional password still accepted');
file_put_contents("$pr/victim", "AMPDBPASS=keep\n");
unlink("$pr/etc/amportal.conf");
symlink("$pr/victim", "$pr/etc/amportal.conf");
list($rc, $out) = $sp(array('--stdin'), "another1\n");
check($rc == 1 && strpos($out, 'FAILED amportal.conf') !== FALSE && file_get_contents("$pr/victim") === "AMPDBPASS=keep\n", 'symlinked file refused, its target untouched');

echo "\n$passes passed, $failures failed (scratch: $tmp)\n";
rrmdir($tmp);
exit($failures ? 1 : 0);
