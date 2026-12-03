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
 * Pruebas del backend nftables de setup/usr/share/tlania/privileged/fwconfig
 * (tabla inet tlania, ver el encabezado de fwconfig para la estructura).
 *
 * Los comandos externos (nft, systemctl) se reemplazan por un stub que registra su
 * argv (JSON, una llamada por línea; para `nft -f FILE` también el contenido del archivo y
 * los permisos) y responde desde un mapa de fixtures indexado por el argv unido.
 * Los fixtures SQLite se construyen desde setup/db/install + setup/db/update.
 * Cuando `unshare -rn` funciona para el usuario actual, los rulesets generados
 * también se cargan con el nft real dentro de un espacio de nombres privado de usuario+red.
 *
 * Ejecutar: php tests/fw_nft_test.php   (salida 1 ante cualquier fallo)
 */
error_reporting(E_ALL);
ini_set('display_errors', '1');
set_error_handler(function ($no, $str, $file, $line) {
    if (!(error_reporting() & $no)) return FALSE;   // suprimido con @
    throw new ErrorException($str, 0, $no, $file, $line);
});

$ROOT = dirname(__DIR__);
$FWCONFIG = getenv('FW_TEST_FWCONFIG') ?: "$ROOT/setup/usr/share/tlania/privileged/fwconfig";   // anulación: ejecución RED contra otra copia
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
    if (!is_dir($d)) return;
    foreach (scandir($d) as $f) {
        if ($f == '.' || $f == '..') continue;
        $p = "$d/$f";
        (is_dir($p) && !is_link($p)) ? rrmdir($p) : unlink($p);
    }
    rmdir($d);
}

// ---------------------------------------------------------------- configuración de stubs
$tmp = rtrim(sys_get_temp_dir(), '/').'/tlania-fw-test-'.getmypid();
rrmdir($tmp);
mkdir($tmp, 0700, TRUE);
$bin = "$tmp/bin";
mkdir($bin, 0700);
mkdir("$tmp/run", 0700);
$stub = <<<'STUB'
<?php
$args = array_slice($argv, 1);   // drop stub.php; $args[0] is the stubbed program
$args[0] = basename($args[0]);
$rec = array('argv' => $args);
$i = array_search('-f', $args, TRUE);
if ($i !== FALSE && isset($args[$i + 1])) {
    $f = $args[$i + 1];
    $rec['file'] = (string)@file_get_contents($f);
    $rec['file_mode'] = sprintf('%o', fileperms($f) & 0777);
    $rec['dir_mode'] = sprintf('%o', fileperms(dirname($f)) & 0777);
    $args[$i + 1] = 'FILE';
}
file_put_contents(getenv('STUB_LOG'), json_encode($rec)."\n", FILE_APPEND);
$fx = json_decode((string)@file_get_contents(getenv('STUB_FIXTURES')), TRUE);
$key = implode(' ', $args);
if (is_array($fx) && isset($fx[$key])) {
    $r = $fx[$key];
    if (is_string($r)) $r = array('out' => $r);
    if (isset($r['out'])) echo $r['out'];
    if (isset($r['err'])) fwrite(STDERR, $r['err']);
    exit(isset($r['rc']) ? (int)$r['rc'] : 0);
}
// unknown nft listing: no such table/chain; anything else succeeds
if ($args[0] == 'nft' && in_array('list', $args, TRUE)) { fwrite(STDERR, "Error: No such file or directory\n"); exit(1); }
if ($args[0] == 'systemctl') exit(3);   // is-active: inactive
exit(0);
STUB;
file_put_contents("$tmp/stub.php", $stub);
foreach (array('nft', 'systemctl') as $c) {
    file_put_contents("$bin/$c", "#!/bin/sh\nexec ".escapeshellarg(PHP_BINARY).' '.escapeshellarg("$tmp/stub.php")." \"\$0\" \"\$@\"\n");
    chmod("$bin/$c", 0755);
}
putenv("STUB_LOG=$tmp/calls.log");
putenv("STUB_FIXTURES=$tmp/fixtures.json");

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
// Rulesets pasados a `nft -f` en la última ejecución
function loaded()
{
    $r = array();
    foreach (calls() as $c) if (isset($c['file'])) $r[] = $c;
    return $r;
}

ob_start();
require_once $FWCONFIG;
ob_end_clean();
check(function_exists('fw_main'), 'fwconfig loads in library mode (fw_main defined)');
if (!function_exists('fw_main')) {
    echo "\n$passes passed, $failures failed\n";
    exit(1);
}

$GEO = "$tmp/geoip";
$GLOBALS['TLANIA_PRIV_PATHS'] = array(
    'nft' => "$bin/nft", 'systemctl' => "$bin/systemctl",
    'iptables_db' => "$tmp/iptables.db", 'geoip_dir' => "$tmp/nogeoip", 'run_dir' => "$tmp/run",
);

// Ejecuta fw_main(); devuelve array(rc, stdout, stderr)
function run(array $args)
{
    $err = fopen('php://memory', 'w+');
    $GLOBALS['FW_STDERR'] = $err;
    @unlink($GLOBALS['tmp'].'/calls.log');
    ob_start();
    $rc = fw_main(array_merge(array('fwconfig'), $args));
    $out = ob_get_clean();
    rewind($err);
    $e = stream_get_contents($err);
    fclose($err);
    return array($rc, $out, $e);
}

// --------------------------------------------------------------- datos de prueba de la BD
function make_db($path, $old = FALSE)
{
    global $ROOT;
    @unlink($path);
    $pdo = new PDO("sqlite:$path");
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $schema = file_get_contents("$ROOT/setup/db/install/iptables/1_schema.sql");
    if ($old) {
        // tabla filter como se distribuía antes de 5.0 (sin countries/continents/state)
        $schema = preg_replace('/CREATE TABLE filter\(.*?\);/s', 'CREATE TABLE filter(
    id integer primary key, traffic varchar(15) not null, eth_in varchar(15) not null,
    eth_out varchar(15) not null, ip_source varchar(50), ip_destiny varchar(50),
    protocol varchar(10) not null, sport varchar(20), dport varchar(20), icmp_type varchar(50),
    number_ip varchar(25), target varchar(15) not null, rule_order integer not null,
    activated integer not null default 1);', $schema, 1);
        $schema = str_replace(',state) VALUES', ') VALUES', $schema);
        $schema = str_replace(",1,'Established,Related');", ',1);', $schema);
    }
    $pdo->exec($schema);
    $ups = glob("$ROOT/setup/db/update/iptables/version_sql/*.sql");
    usort($ups, function ($a, $b) { return (int)basename($a) - (int)basename($b); });
    foreach ($ups as $u) {
        if ($old && (int)basename($u) > 5) continue;
        $pdo->exec(file_get_contents($u));
    }
    return $pdo;
}

function db_set_active(PDO $pdo, $active)
{
    $pdo->exec('UPDATE tmp_execute SET first_time = '.($active ? 0 : 1));
}

// fixtures de nft -j
function nft_json(array $items)
{
    return json_encode(array('nftables' => array_merge(
        array(array('metainfo' => array('version' => '1.1.5', 'release_name' => 'Commodore Bullmoose #6', 'json_schema_version' => 1))),
        $items)));
}
function json_chain($name, array $rules = array())
{
    $items = array(array('chain' => array('family' => 'inet', 'table' => 'tlania', 'name' => $name, 'handle' => 3)));
    $h = 10;
    foreach ($rules as $expr) {
        $items[] = array('rule' => array('family' => 'inet', 'table' => 'tlania', 'chain' => $name, 'handle' => $h++, 'expr' => $expr));
    }
    return nft_json($items);
}
function geo_expr($set, $verdict)
{
    $fam = substr($set, -2) == 'v4' ? 'ip' : 'ip6';
    $e = array(array('match' => array('op' => '==',
        'left' => array('payload' => array('protocol' => $fam, 'field' => 'saddr')), 'right' => "@$set")));
    if ($verdict != 'return') {
        $e[] = array('match' => array('op' => 'in', 'left' => array('ct' => array('key' => 'state')), 'right' => 'new'));
    }
    $e[] = array($verdict => NULL);
    return $e;
}
$ACTIVE_FX = array('nft -j list chain inet tlania tlania_input' => json_chain('tlania_input'));

// -------------------------------------------------------------- datos de prueba de GeoIP
mkdir($GEO, 0700);
file_put_contents("$GEO/GeoLite2-Country-Locations-en.csv",
    "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,is_in_european_union\n".
    "1814991,en,AS,Asia,CN,China,0\n".
    "6252001,en,NA,\"North America\",US,\"United States\",0\n".
    "2921044,en,EU,Europe,DE,Germany,1\n".
    "3017382,en,EU,Europe,FR,France,1\n".
    "6255148,en,EU,Europe,,,0\n");
file_put_contents("$GEO/GeoLite2-Country-Blocks-IPv4.csv",
    "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider,is_anycast\n".
    "1.0.1.0/24,1814991,1814991,,0,0,\n".
    "1.0.2.0/23,1814991,1814991,,0,0,\n".
    "5.1.0.0/16,2921044,2921044,,0,0,\n".
    "8.8.8.0/24,,6252001,,0,0,1\n".
    "9.9.9.0/24,6252001,6252001,,0,0,\n".
    "2.0.0.0/16,3017382,3017382,,0,0,\n".
    "10.0.0.0/8;flush ruleset,1814991,1814991,,0,0,\n");
file_put_contents("$GEO/GeoLite2-Country-Blocks-IPv6.csv",
    "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider,is_anycast\n".
    "2001:db8::/32,6252001,6252001,,0,0,\n".
    "2a00:1450::/32,2921044,2921044,,0,0,\n");

// =================================================================== validadores
echo "--- validators\n";
check(fw_parse_addr('192.168.1.10') === array(4, '192.168.1.10'), 'IPv4 host');
check(fw_parse_addr('192.168.1.10/24') === array(4, '192.168.1.0/24'), 'IPv4 prefix, host bits cleared');
check(fw_parse_addr('10.1.2.3/255.255.0.0') === array(4, '10.1.0.0/16'), 'IPv4 dotted netmask');
check(fw_parse_addr('2001:DB8::1/32') === array(6, '2001:db8::/32'), 'IPv6 prefix canonical');
check(fw_parse_addr('::1') === array(6, '::1'), 'IPv6 host');
foreach (array('1.2.3.4; id', '1.2.3.4/33', '1.2.3.4/255.0.255.0', '999.1.1.1', '1.2.3', "1.2.3.4\n", ' 1.2.3.4',
        'fe80::1%eth0', '2001:db8::/129', '1.2.3.4/24/1', '$(id)', '') as $bad) {
    check(is_null(fw_parse_addr($bad)), 'address rejected: '.json_encode($bad));
}
check(fw_addr_field('0.0.0.0/0') === NULL && fw_addr_field('') === NULL && fw_addr_field('0.0.0.0/0.0.0.0') === NULL,
    '0.0.0.0/0 and empty are family-neutral (the GUI stores 0.0.0.0/0 for a blank address)');
check(fw_addr_field('::/0') === array(6, NULL) && fw_addr_field('::0/0') === array(6, NULL), '::/0 means any IPv6 address only');
check(fw_parse_port('5004:5082') === '5004-5082' && fw_parse_port('80') === '80', 'port and range');
check(is_null(fw_parse_port('0')) && is_null(fw_parse_port('70000')) && is_null(fw_parse_port('9:3'))
    && is_null(fw_parse_port('80,443')) && is_null(fw_parse_port('80;x')), 'invalid ports rejected');
check(fw_iface_field('eth0.100') === 'eth0.100' && fw_iface_field('ANY') === '' && fw_iface_field('') === '', 'interfaces');
check(fw_iface_field('eth0" accept') === FALSE && fw_iface_field('averyveryverylongif') === FALSE && fw_iface_field('eth*') === FALSE,
    'invalid interfaces rejected');
check(fw_parse_state('Established,Related') === array('established', 'related') && is_null(fw_parse_state('NEW;drop'))
    && is_null(fw_parse_state('')), 'states');

// golden: instalación por defecto
echo "--- --load (default install, active)\n";
$pdo = make_db("$tmp/iptables.db");
db_set_active($pdo, TRUE);
$pdo->exec("INSERT INTO whitelist (ip_address, note) VALUES ('203.0.113.5', 'office'), ('2001:db8:1::/48', 'v6 office'), ('198.51.100.7/24', 'net'), ('bad;flush ruleset', 'junk')");
fixtures(array());
list($rc, $out, $err) = run(array('--load'));
$l = loaded();
check($rc === 0, '--load exits 0');
check(count($l) == 1, '--load runs nft -f exactly once');
// el archivo dorado lleva al inicio el encabezado de licencia (comentarios y una línea en blanco);
// el conjunto de reglas que carga nft no lo incluye, por lo que se compara sin ese encabezado
$golden = preg_replace('/\A(?:#[^\n]*\n)+\n/', '', file_get_contents(__DIR__.'/fw_golden_default.nft'));
check(count($l) == 1 && $l[0]['file'] === $golden, 'default install ruleset matches tests/fw_golden_default.nft');
if (count($l) == 1 && $l[0]['file'] !== $golden) file_put_contents("$tmp/actual_default.nft", $l[0]['file']);
check(count($l) == 1 && $l[0]['file_mode'] === '600' && $l[0]['dir_mode'] === '700', 'ruleset file 0600 in a 0700 directory');
check(count(scandir("$tmp/run")) == 2, 'temporary directory removed after load');
check(strpos($err, 'whitelist entry skipped') !== FALSE, 'invalid whitelist entry reported');
check(count($l) == 1 && strpos($l[0]['file'], 'bad') === FALSE, 'invalid whitelist entry not emitted');
$c = calls();
check(isset($c[0]['argv']) && $c[0]['argv'] === array('systemctl', 'is-active', '--quiet', 'firewalld.service'), 'firewalld state checked first');

// Orden de la cadena base input: los bloqueos cortan los flujos establecidos, así que la
// whitelist y los sets de fail2ban van antes del accept de conntrack.
function input_chain($text)
{
    $r = array();
    $prefix = 'add rule inet tlania input ';
    foreach (explode("\n", $text) as $line) if (strpos($line, $prefix) === 0) $r[] = substr($line, strlen($prefix));
    return $r;
}
$INPUT_ORDER = array(
    'ip saddr @whitelist_v4 accept',
    'ip6 saddr @whitelist_v6 accept',
    'ip saddr @f2b_v4 drop',
    'ip6 saddr @f2b_v6 drop',
    'ct state established,related accept',
    'iif "lo" accept',
    'icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-router-solicit } accept',
    'ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept',
    'jump geoip',
    'jump tlania_input',
);
check(count($l) == 1 && input_chain($l[0]['file']) === $INPUT_ORDER,
    'input chain: whitelist -> f2b drop -> established/related -> lo -> ICMPv6 ND -> DHCPv6 -> geoip -> tlania_input');
if (count($l) == 1 && input_chain($l[0]['file']) !== $INPUT_ORDER) echo implode("\n", input_chain($l[0]['file']))."\n";
check(count($l) == 1 && strpos($l[0]['file'], "add rule inet tlania input ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept\n") !== FALSE,
    'DHCPv6 replies (fe80::/10 udp 547 -> 546) accepted in the base input chain');

// los sets f2b nunca se tocan
echo "--- fail2ban sets survive every ruleset\n";
function f2b_safe($text)
{
    foreach (explode("\n", $text) as $line) {
        if (preg_match('/^(flush|delete|destroy) (set|element) inet tlania f2b_/', $line)) return FALSE;
        if (preg_match('/^(flush|delete|destroy) (table|ruleset)/', $line)) return FALSE;
        if (preg_match('/^flush ruleset/', $line)) return FALSE;
    }
    return strpos($text, "add set inet tlania f2b_v4 { type ipv4_addr; flags timeout; }\n") !== FALSE
        && strpos($text, "add set inet tlania f2b_v6 { type ipv6_addr; flags timeout; }\n") !== FALSE;
}
$all = array(
    'active' => fw_generate_active(array(), array(), array(), array('geoip_cn_v4'))[0],
    'flush' => fw_generate_flush(array('geoip_cn_v4')),
    'geoip' => fw_generate_geoip_only(array(), array('geoip_cn_v4'))[0],
    'whitelist' => fw_generate_whitelist(array('1.2.3.4'))[0],
);
foreach ($all as $k => $text) {
    if ($k == 'geoip' || $k == 'whitelist') {
        check(strpos($text, 'f2b') === FALSE && strpos($text, 'flush chain inet tlania input') === FALSE, "$k update leaves f2b sets and base chains alone");
    } else {
        check(f2b_safe($text), "$k ruleset declares f2b sets with add and never flushes/deletes them");
    }
}

// ================================================================ salida de --flush
echo "--- --flush\n";
fixtures(array('nft -j list chain inet tlania geoip' => json_chain('geoip', array(geo_expr('geoip_cn_v4', 'drop'), geo_expr('geoip_cn_v6', 'drop')))));
list($rc, $out, $err) = run(array('--flush'));
$l = loaded();
$expect = "add table inet tlania
add set inet tlania f2b_v4 { type ipv4_addr; flags timeout; }
add set inet tlania f2b_v6 { type ipv6_addr; flags timeout; }
add chain inet tlania input { type filter hook input priority filter; policy accept; }
add chain inet tlania forward { type filter hook forward priority filter; policy accept; }
add chain inet tlania output { type filter hook output priority filter; policy accept; }
add chain inet tlania tlania_input
add chain inet tlania tlania_forward
add chain inet tlania tlania_output
add chain inet tlania geoip
add set inet tlania whitelist_v4 { type ipv4_addr; flags interval; auto-merge; }
add set inet tlania whitelist_v6 { type ipv6_addr; flags interval; auto-merge; }
flush chain inet tlania input
flush chain inet tlania forward
flush chain inet tlania output
flush chain inet tlania tlania_input
flush chain inet tlania tlania_forward
flush chain inet tlania tlania_output
flush chain inet tlania geoip
delete chain inet tlania tlania_input
delete chain inet tlania tlania_forward
delete chain inet tlania tlania_output
delete chain inet tlania geoip
flush set inet tlania whitelist_v4
flush set inet tlania whitelist_v6
delete set inet tlania geoip_cn_v4
delete set inet tlania geoip_cn_v6
add rule inet tlania input ip saddr @f2b_v4 drop
add rule inet tlania input ip6 saddr @f2b_v6 drop
";
check($rc === 0 && count($l) == 1 && $l[0]['file'] === $expect, '--flush keeps only the f2b drop path (and removes live GeoIP sets)');

// --load con el firewall marcado como inactivo -> misma tabla solo-f2b
db_set_active($pdo, FALSE);
fixtures(array());
list($rc) = run(array('--load'));
$l = loaded();
check($rc === 0 && count($l) == 1 && strpos($l[0]['file'], 'jump tlania_input') === FALSE
    && strpos($l[0]['file'], "add rule inet tlania input ip saddr @f2b_v4 drop\n") !== FALSE, '--load with first_time=1 installs the f2b-only table');
list($rc) = run(array('--boot'));
$l = loaded();
check($rc === 0 && count($l) == 1 && strpos($l[0]['file'], 'jump tlania_input') === FALSE, '--boot with the firewall inactive installs the f2b-only table');
db_set_active($pdo, TRUE);
list($rc) = run(array('--boot'));
$l = loaded();
check($rc === 0 && count($l) == 1 && $l[0]['file'] === $golden, '--boot with the firewall active loads the full ruleset');

// --boot sin una base de datos utilizable: tabla solo-f2b, salida distinta de cero
$GLOBALS['TLANIA_PRIV_PATHS']['iptables_db'] = "$tmp/missing-dir/iptables.db";
fixtures(array());
list($rc, $out, $err) = run(array('--boot'));
$l = loaded();
check($rc === 1 && count($l) == 1 && strpos($l[0]['file'], 'jump tlania_input') === FALSE && strpos($err, 'ERR:') !== FALSE,
    '--boot with an unreadable DB installs the f2b-only table and fails');
list($rc) = run(array('--load'));
check($rc === 1 && count(loaded()) == 0, '--load with an unreadable DB fails without touching nft');

// iptables.db ausente en un directorio existente: fwconfig corre como root y nunca la crea
// (quedaría vacía y propiedad de root en /var/www/db); --boot instala la tabla solo-f2b
$absent = "$tmp/absent-iptables.db";
$GLOBALS['TLANIA_PRIV_PATHS']['iptables_db'] = $absent;
list($rc, $out, $err) = run(array('--boot'));
$l = loaded();
clearstatcache();
check($rc === 1 && !file_exists($absent) && count($l) == 1 && strpos($l[0]['file'], 'jump tlania_input') === FALSE
    && strpos($l[0]['file'], "add rule inet tlania input ip saddr @f2b_v4 drop\n") !== FALSE
    && strpos($err, 'ERR:') !== FALSE && strpos($err, $absent) !== FALSE,
    '--boot with a missing DB: not created, f2b-only table installed, fails naming the file');
list($rc, $out, $err) = run(array('--load'));
clearstatcache();
check($rc === 1 && !file_exists($absent) && count(loaded()) == 0, '--load with a missing DB: not created, nft untouched');
list($rc) = run(array('--block_country', 'CN'));
clearstatcache();
check($rc === 1 && !file_exists($absent), '--block_country with a missing DB: not created, fails');
list($rc) = run(array('--save_wl'));
clearstatcache();
check($rc === 1 && !file_exists($absent), '--save_wl with a missing DB: not created, fails');
// un symlink en lugar de la base de datos no se sigue
$GLOBALS['TLANIA_PRIV_PATHS']['iptables_db'] = "$tmp/link-iptables.db";
symlink("$tmp/iptables.db", "$tmp/link-iptables.db");
list($rc, $out, $err) = run(array('--load'));
check($rc === 1 && count(loaded()) == 0 && strpos($err, 'ERR:') !== FALSE, '--load refuses a symlinked DB');
unlink("$tmp/link-iptables.db");
$GLOBALS['TLANIA_PRIV_PATHS']['iptables_db'] = "$tmp/iptables.db";

// ================================================================ firewalld
echo "--- firewalld refusal\n";
// firewalld en ejecución: las reglas de Tlania no se cargan, pero sí la tabla solo-f2b
// (tabla propia inet tlania, funciona junto a firewalld), de modo que los bloqueos de
// fail2ban siguen aplicándose. --load sale con 1 (reglas no cargadas), --boot sale con 0 (advertencia).
fixtures(array('systemctl is-active --quiet firewalld.service' => array('rc' => 0)));
list($rc, $out, $err) = run(array('--load'));
$l = loaded();
check($rc === 1 && count($l) == 1 && strpos($l[0]['file'], 'jump tlania_input') === FALSE
    && strpos($l[0]['file'], "add rule inet tlania input ip saddr @f2b_v4 drop\n") !== FALSE
    && strpos($err, 'firewalld is active') !== FALSE && strpos($err, 'Tlania firewall rules are not loaded') !== FALSE,
    '--load with firewalld active installs the f2b-only table, reports the rules are not loaded, exits 1');
list($rc, $out, $err) = run(array('--boot'));
$l = loaded();
check($rc === 0 && count($l) == 1 && strpos($l[0]['file'], 'jump tlania_input') === FALSE
    && strpos($l[0]['file'], "add rule inet tlania input ip6 saddr @f2b_v6 drop\n") !== FALSE
    && strpos($err, 'Tlania firewall rules are not loaded') !== FALSE,
    '--boot with firewalld active installs the f2b-only table with a warning, exits 0');
fixtures(array('systemctl is-active --quiet firewalld.service' => array('rc' => 0), 'nft -f FILE' => array('rc' => 1)));
list($rc, $out, $err) = run(array('--boot'));
check($rc === 1, '--boot with firewalld active fails when even the f2b-only table cannot be loaded');

// filas IPv6 / filas inválidas
echo "--- rule translation\n";
$pdo->exec('DELETE FROM filter');
$ins = $pdo->prepare('INSERT INTO filter (traffic, eth_in, eth_out, ip_source, ip_destiny, protocol, sport, dport, target, rule_order, activated, state) VALUES (?,?,?,?,?,?,?,?,?,?,1,?)');
$pdo->exec("INSERT INTO port (id, name, protocol, details, comment) VALUES (900, 'BAD', 'TCP', '22;flush ruleset', ''), (901, 'SSHALT', 'TCP', '2222', '')");
$rows = array(
    // traffic, eth_in, eth_out, src, dst, proto, sport, dport, target, state
    array('INPUT', 'eth0', '', '2001:db8::/32', '0.0.0.0/0', 'TCP', 'ANY', '5', 'ACCEPT', ''),     // ssh desde una red v6
    array('INPUT', 'ANY', '', '192.168.1.77/24', '', 'TCP', '', '901', 'ACCEPT', ''),
    array('INPUT', 'ANY', '', '10.0.0.1/255.255.255.0', '', 'UDP', 'ANY', '11', 'DROP', ''),
    array('INPUT', 'ANY', '', '2001:db8::5', '', 'ICMP', '', '', 'ACCEPT', ''),
    array('INPUT', 'ANY', '', '', '', 'ICMP', '', '', 'ACCEPT', ''),
    array('INPUT', 'ANY', '', '', '', 'STATE', '', '', 'ACCEPT', 'New'),
    array('FORWARD', 'eth1', 'eth2', '', '', 'IP', '', '', 'REJECT', ''),
    array('OUTPUT', '', 'eth0', '', '198.51.100.1', 'ALL', '', '', 'DROP', ''),
    // inválidas
    array('INPUT', 'eth0"; flush ruleset; "', '', '', '', 'ALL', '', '', 'ACCEPT', ''),
    array('INPUT', 'ANY', '', '1.2.3.4; flush ruleset', '', 'ALL', '', '', 'ACCEPT', ''),
    array('INPUT', 'ANY', '', '', '', 'ALL', '', '', 'LOG', ''),
    array('INPUT', 'ANY', '', '', '', 'XYZ', '', '', 'ACCEPT', ''),
    array('INPUT', 'ANY', '', '', '', 'STATE', '', '', 'ACCEPT', 'NEW;drop'),
    array('INPUT', 'ANY', '', '', '', 'TCP', '', '900', 'ACCEPT', ''),
    array('INPUT', 'ANY', '', '', '', 'TCP', '', '999', 'ACCEPT', ''),
    array('BOGUS', 'ANY', '', '', '', 'ALL', '', '', 'ACCEPT', ''),
    array('INPUT', 'ANY', '', '10.0.0.1', '2001:db8::1', 'ALL', '', '', 'ACCEPT', ''),
    array('OUTPUT', 'eth0', '', '', '', 'ALL', '', '', 'ACCEPT', ''),
    array('INPUT', 'ANY', '', '1.2.3.4', '', 'ICMPV6', '', '', 'ACCEPT', ''),
    array('INPUT', 'ANY', '', '::/0', '10.0.0.1', 'ALL', '', '', 'ACCEPT', ''),           // IPv6-any con una dirección IPv4
    // válido otra vez: reglas de familia (0.0.0.0/0 neutro = "cualquiera" de la GUI, ::/0 solo IPv6)
    array('INPUT', 'ANY', '', '::/0', '0.0.0.0/0', 'ALL', '', '', 'DROP', ''),
    array('INPUT', 'ANY', '', '::/0', '', 'ICMP', '', '', 'ACCEPT', ''),
    array('INPUT', 'ANY', '', '0.0.0.0/0', '0.0.0.0/0', 'UDP', '', '11', 'ACCEPT', ''),
    array('INPUT', 'ANY', '', '0.0.0.0/0', '192.0.2.1', 'ALL', '', '', 'DROP', ''),
    array('INPUT', 'ANY', '', '::/0', '2001:db8::9', 'ALL', '', '', 'DROP', ''),
);
foreach ($rows as $i => $r) {
    $ins->execute(array($r[0], $r[1], $r[2], $r[3], $r[4], $r[5], $r[6], $r[7], $r[8], $i + 1, $r[9]));
}
$pdo->exec("INSERT INTO filter (traffic, eth_in, eth_out, ip_source, ip_destiny, protocol, target, rule_order, activated) VALUES ('INPUT','ANY','','5.5.5.5','','ALL','DROP',50,0)");
fixtures(array());
list($rc, $out, $err) = run(array('--load'));
$l = loaded();
$text = count($l) ? $l[0]['file'] : '';
$want = array(
    'add rule inet tlania tlania_input iifname "eth0" ip6 saddr 2001:db8::/32 tcp dport 22 accept',
    'add rule inet tlania tlania_input ip saddr 192.168.1.0/24 tcp dport 2222 accept',
    'add rule inet tlania tlania_input ip saddr 10.0.0.0/24 udp dport 5004-5082 drop',
    'add rule inet tlania tlania_input ip6 saddr 2001:db8::5 meta l4proto ipv6-icmp accept',
    'add rule inet tlania tlania_input meta l4proto { icmp, ipv6-icmp } accept',
    'add rule inet tlania tlania_input ct state new accept',
    'add rule inet tlania tlania_input meta nfproto ipv6 drop',
    'add rule inet tlania tlania_input meta nfproto ipv6 meta l4proto ipv6-icmp accept',
    'add rule inet tlania tlania_input udp dport 5004-5082 accept',
    'add rule inet tlania tlania_input ip daddr 192.0.2.1 drop',
    'add rule inet tlania tlania_input ip6 daddr 2001:db8::9 drop',
    'add rule inet tlania tlania_forward iifname "eth1" oifname "eth2" reject',
    'add rule inet tlania tlania_output oifname "eth0" ip daddr 198.51.100.1 drop',
);
$got = array();
foreach (explode("\n", $text) as $line) if (preg_match('/^add rule inet tlania tlania_/', $line)) $got[] = $line;
check($rc === 0 && $got === $want, 'valid rows translated in rule_order (IPv4, IPv6, family-neutral, ::/0 IPv6 only), invalid rows not emitted');
if ($got !== $want) echo implode("\n", $got)."\n";
check(substr_count($err, 'rule skipped') == 12, 'each invalid row reported (12)');
check(strpos($err, 'filter id') !== FALSE && strpos($err, 'flush ruleset') === FALSE, 'reports name the row, not its raw content');
check(strpos($text, '5.5.5.5') === FALSE, 'deactivated rows are not emitted');
check(preg_match_all('/flush ruleset|LOG|XYZ|999|BOGUS/', $text) === 0, 'no invalid value reaches the ruleset');

// ==================================================================== GeoIP
echo "--- GeoIP\n";
$pdo->exec('DELETE FROM filter');
$pdo->exec("INSERT INTO filter (traffic, eth_in, eth_out, ip_source, ip_destiny, protocol, target, rule_order, activated, countries, continents) VALUES
    ('INPUT','ANY','','0.0.0.0/0','0.0.0.0/0','ALL','ACCEPT',1,1,NULL,NULL),
    ('INPUT','ANY','','0.0.0.0/0','0.0.0.0/0','GEOIP','ACCEPT',100001,1,'US',''),
    ('INPUT','ANY','','0.0.0.0/0','0.0.0.0/0','GEOIP','DROP',100002,1,'CN','EU'),
    ('INPUT','ANY','','0.0.0.0/0','0.0.0.0/0','GEOIP','DROP',100003,1,'C1',''),
    ('INPUT','ANY','','0.0.0.0/0','0.0.0.0/0','GEOIP','DROP',100004,1,'','XX'),
    ('OUTPUT','ANY','','0.0.0.0/0','0.0.0.0/0','GEOIP','DROP',100005,1,'DE','')");
// sin datos
fixtures(array());
list($rc, $out, $err) = run(array('--load'));
$l = loaded();
$text = count($l) ? $l[0]['file'] : '';
check($rc === 0 && strpos($text, 'geoip_') === FALSE && strpos($text, 'add rule inet tlania tlania_input accept') !== FALSE,
    'without GeoIP data the rest of the firewall loads, no GeoIP sets/rules');
check(strpos($err, 'GeoIP country data not found') !== FALSE && strpos($err, '5 GeoIP rule(s) skipped') !== FALSE, 'missing GeoIP data warned');
list($rc, $out) = run(array('--isactivegeoip'));
check($rc === 1 && strpos($out, 'not installed') !== FALSE, '--isactivegeoip fails without data');
// con el fixture CSV (archivos en un subdirectorio con fecha, como en el zip de MaxMind)
mkdir("$tmp/geozip");
rename($GEO, "$tmp/geozip/GeoLite2-Country-CSV_20261110");
$GLOBALS['TLANIA_PRIV_PATHS']['geoip_dir'] = "$tmp/geozip";
list($rc, $out) = run(array('--isactivegeoip'));
check($rc === 0 && $out === '', '--isactivegeoip succeeds with data (dated subdirectory)');
fixtures(array());
list($rc, $out, $err) = run(array('--load'));
$l = loaded();
$text = count($l) ? $l[0]['file'] : '';
$geoRules = array();
foreach (explode("\n", $text) as $line) if (strpos($line, 'add rule inet tlania geoip ') === 0) $geoRules[] = $line;
$wantGeo = array(
    'add rule inet tlania geoip ip saddr @geoip_us_v4 return',
    'add rule inet tlania geoip ip6 saddr @geoip_us_v6 return',
    'add rule inet tlania geoip ip saddr @geoip_de_v4 ct state new drop',
    'add rule inet tlania geoip ip6 saddr @geoip_de_v6 ct state new drop',
    'add rule inet tlania geoip ip saddr @geoip_fr_v4 ct state new drop',
    'add rule inet tlania geoip ip6 saddr @geoip_fr_v6 ct state new drop',
    'add rule inet tlania geoip ip saddr @geoip_cn_v4 ct state new drop',
    'add rule inet tlania geoip ip6 saddr @geoip_cn_v6 ct state new drop',
);
check($rc === 0 && $geoRules === $wantGeo, 'GeoIP rules: ACCEPT returns, DROP per country, continent EU expanded');
if ($geoRules !== $wantGeo) echo implode("\n", $geoRules)."\n";
check(strpos($text, "add set inet tlania geoip_cn_v4 { type ipv4_addr; flags interval; auto-merge; }\nflush set inet tlania geoip_cn_v4\nadd element inet tlania geoip_cn_v4 { 1.0.1.0/24, 1.0.2.0/23 }\n") !== FALSE,
    'country set built from the Blocks CSV');
check(strpos($text, 'add element inet tlania geoip_us_v4 { 8.8.8.0/24, 9.9.9.0/24 }') !== FALSE, 'registered_country_geoname_id used when geoname_id is empty');
check(strpos($text, 'add element inet tlania geoip_us_v6 { 2001:db8::/32 }') !== FALSE, 'IPv6 country set');
check(strpos($text, 'add element inet tlania geoip_cn_v6') === FALSE && strpos($text, "add set inet tlania geoip_cn_v6 {") !== FALSE,
    'empty country set declared without elements');
check(strpos($text, '10.0.0.0/8') === FALSE && strpos($text, 'flush ruleset') === FALSE, 'invalid CSV network ignored');
check(strpos($err, 'invalid country code') !== FALSE && strpos($err, 'invalid continent code') !== FALSE
    && strpos($err, 'only supported for INPUT') !== FALSE, 'invalid GeoIP rows reported');
check(strpos($text, "jump geoip\nadd rule inet tlania input jump tlania_input\n") !== FALSE, 'input jumps geoip before tlania_input');

// ============================================================== listado (JSON)
echo "--- nft -j parsing\n";
fixtures($ACTIVE_FX);
list($rc, $out) = run(array('--isactive'));
check($rc === 0 && $out === "TLANIA FIREWALL enabled\n", '--isactive enabled from nft -j chain listing');
fixtures(array());
list($rc, $out) = run(array('--isactive'));
check($rc === 1 && $out === "TLANIA FIREWALL disabled\n", '--isactive disabled when the chain is missing');
fixtures(array('nft -j list chain inet tlania tlania_input' => 'not json'));
list($rc, $out) = run(array('--isactive'));
check($rc === 1 && $out === "TLANIA FIREWALL disabled\n", '--isactive disabled on unparsable output');
fixtures(array('nft -j list chain inet tlania tlania_input' => json_chain('other')));
list($rc) = run(array('--isactive'));
check($rc === 1, '--isactive requires the tlania_input chain object');

$geoChain = json_chain('geoip', array(
    geo_expr('geoip_us_v4', 'return'), geo_expr('geoip_us_v6', 'return'),
    geo_expr('geoip_cn_v4', 'drop'), geo_expr('geoip_cn_v6', 'drop'),
    geo_expr('geoip_ru_v4', 'reject'), geo_expr('geoip_br_v4', 'accept'),
));
fixtures(array('nft -j list chain inet tlania geoip' => $geoChain));
list($rc, $out) = run(array('--listgeoblocked'));
check($rc === 0 && $out === 'CN,RU', '--listgeoblocked lists DROP/REJECT countries');
list($rc, $out) = run(array('--listgeopass'));
check($rc === 0 && $out === 'US,BR', '--listgeopass lists RETURN/ACCEPT countries');
fixtures(array());
list($rc, $out) = run(array('--listgeoblocked'));
check($rc === 0 && $out === '', '--listgeoblocked prints nothing without the chain');

$f2b4 = nft_json(array(array('set' => array('family' => 'inet', 'name' => 'f2b_v4', 'table' => 'tlania', 'type' => 'ipv4_addr',
    'handle' => 4, 'flags' => array('timeout'), 'elem' => array(
        array('elem' => array('val' => '1.0.1.5', 'timeout' => 600, 'expires' => 590)),
        array('elem' => array('val' => '9.9.9.9', 'timeout' => 600, 'expires' => 100)),
        '8.8.8.8',
        array('elem' => array('val' => '192.0.2.1', 'timeout' => 600, 'expires' => 100)),
    )))));
$f2b6 = nft_json(array(array('set' => array('family' => 'inet', 'name' => 'f2b_v6', 'table' => 'tlania', 'type' => 'ipv6_addr',
    'handle' => 5, 'flags' => array('timeout'), 'elem' => array(array('elem' => array('val' => '2a00:1450::1', 'timeout' => 60, 'expires' => 30)))))));
fixtures(array('nft -j list set inet tlania f2b_v4' => $f2b4, 'nft -j list set inet tlania f2b_v6' => $f2b6));
list($rc, $out) = run(array('--listfail2banblocked'));
$j = json_decode($out, TRUE);
check($rc === 0 && is_array($j) && $j == array('CN' => 1, 'US' => 2, 'ZZ' => 1, 'DE' => 1), '--listfail2banblocked counts bans per country from the f2b sets');
fixtures(array());
list($rc, $out) = run(array('--listfail2banblocked'));
check($rc === 0 && $out === '[]', '--listfail2banblocked prints [] with no bans');
// --homecountry busca las direcciones globales de este equipo en la base GeoIP
// local (sin consultas de red); las direcciones privadas, CGNAT o de loopback no cuentan
$GLOBALS['TLANIA_PRIV_ADDRS'] = array('127.0.0.1', '10.0.0.5', '100.64.0.1', 'fe80::1', '8.8.8.8');
list($rc, $out) = run(array('--homecountry'));
check($rc === 0 && $out === 'US,8.8.8.8' && count(calls()) == 0, '--homecountry: public address looked up in the local GeoIP data, no network call');
$GLOBALS['TLANIA_PRIV_ADDRS'] = array('192.168.1.2', '172.16.31.10', '100.64.0.1');
list($rc, $out) = run(array('--homecountry'));
check($rc === 0 && $out === 'ZZ' && count(calls()) == 0, '--homecountry: only private addresses (behind NAT) -> ZZ');
$GLOBALS['TLANIA_PRIV_ADDRS'] = array();
list($rc, $out) = run(array('--homecountry'));
check($rc === 0 && $out === 'ZZ' && count(calls()) == 0, '--homecountry answers ZZ without any network call');
unset($GLOBALS['TLANIA_PRIV_ADDRS']);
$tpl = file_get_contents("$ROOT/modules/sec_geoip_map/themes/default/map.tpl");
check(strpos($tpl, 'ipwhois') === FALSE && strpos($tpl, '$.ajax("//') === FALSE,
    'GeoIP map: the browser asks no third-party service for the server location');
check(strpos($tpl, 'homecountry=1') !== FALSE && strpos($tpl, 'addHomeFromCountry();') !== FALSE,
    'GeoIP map: home placed from the country the server reports');

// ============================================================= whitelist
echo "--- whitelist\n";
fixtures($ACTIVE_FX);
list($rc) = run(array('--add_wl', '192.0.2.44'));
$l = loaded();
$text = count($l) ? $l[0]['file'] : '';
check($rc === 0 && count($l) == 1 && strpos($text, 'flush set inet tlania whitelist_v4') !== FALSE
    && strpos($text, 'add element inet tlania whitelist_v4 { 203.0.113.5, 198.51.100.0/24, 192.0.2.44 }') !== FALSE
    && strpos($text, 'add element inet tlania whitelist_v6 { 2001:db8:1::/48 }') !== FALSE, '--add_wl updates the whitelist sets');
check(strpos($text, 'chain') === FALSE && strpos($text, 'f2b') === FALSE, '--add_wl does not reload chains');
list($rc) = run(array('--remove_wl', '203.0.113.5'));
$l = loaded();
$text = count($l) ? $l[0]['file'] : '';
check($rc === 0 && strpos($text, 'add element inet tlania whitelist_v4 { 198.51.100.0/24 }') !== FALSE, '--remove_wl drops the address from the set');
list($rc) = run(array('--remove_wl=2001:db8:1::/48'));
$l = loaded();
check($rc === 0 && count($l) == 1 && strpos($l[0]['file'], 'add element inet tlania whitelist_v6') === FALSE, '--remove_wl=IPv6 empties whitelist_v6');
fixtures(array());
list($rc) = run(array('--add_wl', '192.0.2.44'));
check($rc === 0 && count(loaded()) == 0, '--add_wl with the firewall inactive only validates');
fixtures($ACTIVE_FX);
list($rc) = run(array('--save_wl'));
check($rc === 0 && count(loaded()) == 1, '--save_wl resynchronises the sets');

// ======================================================== opciones de país
echo "--- country options\n";
$pdo->exec("DELETE FROM filter WHERE protocol = 'GEOIP'");
fixtures($ACTIVE_FX + array('nft -j list chain inet tlania geoip' => json_chain('geoip', array(geo_expr('geoip_ru_v4', 'drop')))));
list($rc) = run(array('--block_country=CN'));
$rowsCN = $pdo->query("SELECT target, rule_order, traffic, eth_in FROM filter WHERE protocol = 'GEOIP' AND countries = 'CN'")->fetchAll(PDO::FETCH_ASSOC);
check($rc === 0 && $rowsCN == array(array('target' => 'DROP', 'rule_order' => 100001, 'traffic' => 'INPUT', 'eth_in' => 'ANY')), '--block_country stores one DROP row (renumbered 100001)');
$l = loaded();
$text = count($l) ? $l[0]['file'] : '';
check(count($l) == 1 && strpos($text, "add chain inet tlania geoip\nflush chain inet tlania geoip\ndelete set inet tlania geoip_ru_v4\n") === 0
    && strpos($text, 'add rule inet tlania geoip ip saddr @geoip_cn_v4 ct state new drop') !== FALSE
    && strpos($text, 'tlania_input') === FALSE && strpos($text, 'f2b') === FALSE, '--block_country rebuilds only chain geoip and removes stale sets');
list($rc) = run(array('--whitelist_country', 'US'));
list($rc2) = run(array('--whitelist_country=CN'));
$r = $pdo->query("SELECT countries, target, rule_order FROM filter WHERE protocol = 'GEOIP' ORDER BY rule_order")->fetchAll(PDO::FETCH_ASSOC);
check($rc === 0 && $rc2 === 0 && $r == array(
    array('countries' => 'CN', 'target' => 'ACCEPT', 'rule_order' => 100001),
    array('countries' => 'US', 'target' => 'ACCEPT', 'rule_order' => 100002)), '--whitelist_country replaces the row; GeoIP rows renumbered, newest first');
list($rc) = run(array('--none_country=CN'));
$r = $pdo->query("SELECT countries FROM filter WHERE protocol = 'GEOIP'")->fetchAll(PDO::FETCH_COLUMN);
check($rc === 0 && $r === array('US'), '--none_country removes the row');

// ============================================================ intentos de inyección
echo "--- argv validation (no command may run)\n";
$evil = array("CN' OR '1'='1", 'CN; id', 'cn', 'CNN', '$(id)', "CN\n", '', "C'", 'C"');
$evilIp = array('1.2.3.4; nft flush ruleset', '1.2.3.4 } ; flush ruleset ; {', '$(id)', '`id`', "1.2.3.4\nflush ruleset",
    '1.2.3.4/33', '-1', '--load', '1.2.3.4/24 comment', 'fe80::1%eth0', '');
fixtures($ACTIVE_FX);
$dbBefore = md5_file("$tmp/iptables.db");
$ok = TRUE;
foreach (array('block_country', 'whitelist_country', 'none_country') as $opt) {
    foreach ($evil as $v) {
        foreach (array(array("--$opt=$v"), array("--$opt", $v)) as $args) {
            if ($v === '' && count($args) == 1) $args = array("--$opt=");
            list($rc) = run($args);
            if ($rc !== 1 || count(calls()) > 0) { $ok = FALSE; echo '  accepted: '.json_encode($args)."\n"; }
        }
    }
}
check($ok, 'country options reject non ISO-3166 alpha-2 values without running anything');
$ok = TRUE;
foreach (array('add_wl', 'remove_wl') as $opt) {
    foreach ($evilIp as $v) {
        foreach (array(array("--$opt=$v"), array("--$opt", $v)) as $args) {
            list($rc) = run($args);
            if ($rc !== 1 || count(calls()) > 0) { $ok = FALSE; echo '  accepted: '.json_encode($args)."\n"; }
        }
    }
}
check($ok, 'whitelist options reject invalid addresses without running anything');
check(md5_file("$tmp/iptables.db") === $dbBefore, 'rejected options leave iptables.db untouched');
$ok = TRUE;
foreach (array(array('--load=1'), array('--flush=x'), array('--isactive=;id'), array('--bogus'), array('-l'), array('load'),
        array('--load', '--flush'), array('--add_wl'), array('--LOAD'), array("--load\n"), array('--add_wl=1.2.3.4', '--load')) as $args) {
    list($rc) = run($args);
    if ($rc !== 1 || count(calls()) > 0) { $ok = FALSE; echo '  accepted: '.json_encode($args)."\n"; }
}
check($ok, 'malformed command lines rejected without running anything');
list($rc, $out, $err) = run(array());
check($rc === 1 && strpos($err, 'No action specified') !== FALSE, 'no action -> usage error');

// ================================================================ base de datos antigua
echo "--- old database migration\n";
$old = make_db("$tmp/iptables.db", TRUE);
$cols = array();
foreach ($old->query('PRAGMA table_info(filter)') as $c) $cols[] = $c['name'];
check(!in_array('countries', $cols) && !in_array('state', $cols), 'old fixture lacks state/countries/continents');
db_set_active($old, TRUE);
unset($old);
fixtures(array());
list($rc, $out, $err) = run(array('--load'));
$old = new PDO("sqlite:$tmp/iptables.db");
$cols = array();
foreach ($old->query('PRAGMA table_info(filter)') as $c) $cols[] = $c['name'];
check($rc === 0 && in_array('countries', $cols) && in_array('continents', $cols) && in_array('state', $cols), '--load migrates an old database');
check(count(loaded()) == 1 && strpos(loaded()[0]['file'], 'add rule inet tlania tlania_input reject') !== FALSE, 'old database rules load');
$new = make_db("$tmp/new.db");
$cols = array();
foreach ($new->query('PRAGMA table_info(filter)') as $c) $cols[] = $c['name'];
check(in_array('countries', $cols) && in_array('continents', $cols), 'install schema has filter.countries/continents');
unset($new, $old);

// punto de entrada de la CLI
echo "--- CLI\n";
$cli = escapeshellarg(PHP_BINARY).' '.escapeshellarg($FWCONFIG);
$o = array(); $rc = NULL;
exec("$cli --homecountry 2>&1", $o, $rc);
check($rc === 0 && preg_match('/^(ZZ|[A-Z]{2},\S+)$/', implode('', $o)) === 1, 'script runs from the command line');
$o = array();
exec("$cli --nope 2>&1", $o, $rc);
check($rc === 1 && implode('', $o) === 'ERR: unknown option', 'command line rejects unknown options');
// --flush desde la línea de comandos construye un ruleset (necesita FW_T) y luego falla
// como no root (sin acceso a /run, sin CAP_NET_ADMIN). Nunca ejecutar como root aquí.
if (function_exists('posix_geteuid') && posix_geteuid() != 0) {
    $o = array();
    exec("$cli --flush 2>&1", $o, $rc);
    $o = implode("\n", $o);
    check($rc === 1 && strpos($o, 'Undefined constant') === FALSE && strpos($o, 'Fatal') === FALSE && strpos($o, 'ERR:') !== FALSE,
        'command-line --flush generates the ruleset (FW_T defined before the entry point)');
} else {
    echo "SKIP: command-line --flush (running as root or no posix)\n";
}

// ============================================================ unidad de systemd
echo "--- tlania-firewall.service\n";
$unit = (string)@file_get_contents("$ROOT/setup/usr/lib/systemd/system/tlania-firewall.service");
foreach (array('Type=oneshot', 'RemainAfterExit=yes', 'ExecStart=/usr/share/tlania/privileged/fwconfig --boot',
        'Wants=network-pre.target', 'WantedBy=multi-user.target') as $k) {
    check(preg_match('/^'.preg_quote($k, '/').'$/m', $unit) === 1, "unit has $k");
}
check(preg_match('/^Before=.*\bnetwork-pre\.target\b.*\bfail2ban\.service\b/m', $unit) === 1, 'unit runs before network-pre.target and fail2ban.service');
check(preg_match('/^(Exec|After|Before|Wants|Requires).*iptables/m', $unit) === 0 && strpos($unit, 'ExecStop') === FALSE, 'unit has no iptables dependency and no ExecStop');

// nft real en un netns privado
echo "--- real nft (user+network namespace)\n";
$nftReal = trim((string)shell_exec('command -v nft 2>/dev/null'));
$unshare = trim((string)shell_exec('command -v unshare 2>/dev/null'));
$canNs = ($nftReal !== '' && $unshare !== '' && trim((string)shell_exec(escapeshellarg($unshare).' -rn '.escapeshellarg($nftReal).' list ruleset >/dev/null 2>&1 && echo ok')) === 'ok');
if (!$canNs) {
    echo "SKIP: unshare -rn with nft not available\n";
} else {
    $db = make_db("$tmp/ns.db");
    db_set_active($db, TRUE);
    $db->exec("INSERT INTO whitelist (ip_address) VALUES ('203.0.113.0/24'), ('2001:db8:1::/48')");
    $db->exec("INSERT INTO filter (traffic, eth_in, eth_out, ip_source, ip_destiny, protocol, target, rule_order, activated, countries, continents) VALUES
        ('INPUT','ANY','','0.0.0.0/0','0.0.0.0/0','GEOIP','DROP',100001,1,'CN','EU'),
        ('INPUT','ANY','','0.0.0.0/0','0.0.0.0/0','GEOIP','ACCEPT',100002,1,'US','')");
    $db->exec("INSERT INTO filter (traffic, eth_in, eth_out, ip_source, ip_destiny, protocol, sport, dport, target, rule_order, activated) VALUES
        ('INPUT','lo','','2001:db8::/32','','TCP','ANY','5','ACCEPT',0,1),
        ('INPUT','ANY','','::/0','0.0.0.0/0','ICMP','','','ACCEPT',0,1)");
    unset($db);
    $h = "$tmp/harness.php";
    file_put_contents($h, '<?php
$GLOBALS["TLANIA_PRIV_PATHS"] = array("nft" => '.var_export($nftReal, TRUE).', "systemctl" => '.var_export("$bin/systemctl", TRUE).',
    "iptables_db" => '.var_export("$tmp/ns.db", TRUE).', "geoip_dir" => '.var_export("$tmp/geozip", TRUE).', "run_dir" => '.var_export("$tmp/run", TRUE).');
ob_start(); require '.var_export($FWCONFIG, TRUE).'; ob_end_clean();
exit(fw_main($argv));
');
    $php = escapeshellarg(PHP_BINARY).' '.escapeshellarg($h);
    $nft = escapeshellarg($nftReal);
    $script = "set -e
$php --load
$nft add element inet tlania f2b_v4 '{ 192.0.2.7 timeout 1h }'
$nft add element inet tlania f2b_v6 '{ 2001:db8:dead::1 timeout 1h }'
$php --load
echo '== after reload'; $nft list set inet tlania f2b_v4; $nft list set inet tlania f2b_v6
$php --isactive
$php --listgeoblocked; echo
$php --listgeopass; echo
$php --block_country=FR
echo '== geoip'; $nft list chain inet tlania geoip
$php --add_wl 198.51.100.9
echo '== wl'; $nft list set inet tlania whitelist_v4
$php --listfail2banblocked; echo
$php --flush
echo '== after flush'; $nft list table inet tlania
$php --isactive || echo 'inactive-ok'
";
    file_put_contents("$tmp/ns.sh", $script);
    putenv("STUB_FIXTURES=$tmp/nofx.json");
    $out = (string)shell_exec(escapeshellarg($unshare).' -rn sh '.escapeshellarg("$tmp/ns.sh").' 2>&1; echo "rc=$?"');
    putenv("STUB_FIXTURES=$tmp/fixtures.json");
    $afterReload = substr($out, (int)strpos($out, '== after reload'));
    check(strpos($out, 'rc=0') !== FALSE, 'real nft accepts every generated ruleset');
    if (getenv('FW_TEST_VERBOSE') || strpos($out, 'rc=0') === FALSE) echo $out;
    check(strpos($afterReload, '192.0.2.7') !== FALSE && strpos($afterReload, '2001:db8:dead::1') !== FALSE, 'f2b elements survive a reload');
    check(strpos($out, "TLANIA FIREWALL enabled\n") !== FALSE, '--isactive parses real nft -j output');
    check(strpos($out, "DE,FR,CN\nUS\n") !== FALSE, '--listgeoblocked/--listgeopass parse real nft -j output');
    $geo = substr($out, (int)strpos($out, '== geoip'));
    check(strpos($geo, '@geoip_fr_v4') !== FALSE, '--block_country applies to the live geoip chain');
    check(strpos($out, '198.51.100.9') !== FALSE, '--add_wl applies to the live whitelist set');
    check(strpos($out, '{"ZZ":1,"US":1}') !== FALSE, '--listfail2banblocked reads real set elements');
    $fl = substr($out, (int)strpos($out, '== after flush'));
    check(strpos($fl, '192.0.2.7') !== FALSE && strpos($fl, 'tlania_input') === FALSE && strpos($fl, 'geoip_') === FALSE
        && !preg_match('/set whitelist_v[46] \{[^}]*elements/', $fl) && strpos($fl, '@whitelist') === FALSE
        && strpos($fl, 'ip saddr @f2b_v4 drop') !== FALSE, '--flush leaves only the f2b path (whitelist sets emptied) and keeps bans');
    check(strpos($out, 'inactive-ok') !== FALSE, '--isactive reports disabled after --flush');
}

// ------------------------------------------------------------------- limpieza
echo "\nscratch: $tmp\n";
echo "\n$passes passed, $failures failed\n";
if ($failures == 0) rrmdir($tmp);
exit($failures ? 1 : 0);
