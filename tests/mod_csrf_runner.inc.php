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
 * Proceso hijo de tests/mod_csrf_test.php: ejecuta UNA solicitud a través del
 * _moduleContent() real de UN módulo sec_* (cada módulo define su propio
 * getAction(), así que cada solicitud necesita su propio proceso).
 *
 * Cada clase backend (libs del framework y libs del módulo) se reemplaza por un
 * objeto nulo que registra, de modo que nada toca el sistema; se usan el index.php
 * real del módulo, su configuración y las libs compartidas de sec_ports (validación de entrada, helper
 * CSRF) tal como están instalados.
 *
 * Entrada (argv[1], JSON): module, method, get, post, header (X-CSRF-Token),
 * token ("valid" pone el token de sesión en post[sec_csrf]/header), returns
 * (Class::method => valor). Salida en stdout (JSON, impresa incluso tras un
 * error fatal): calls, assigns, code (estado HTTP), out (salida del módulo).
 */
error_reporting(E_ALL & ~E_DEPRECATED);
ini_set('display_errors', 'stderr');

$ROOT = dirname(__DIR__);
$case = json_decode($argv[1], TRUE);
$module = $case['module'];

// ------------------------------------------------------------ objetos nulos
class SecStub implements ArrayAccess, Countable, IteratorAggregate
{
    public static $calls = array();
    public static $assigns = array();
    public static $returns = array();

    function __construct(...$a) { if (static::class !== 'SecNull') self::$calls[] = static::class.'::__construct'; }
    static function ret($n) { return array_key_exists($n, self::$returns) ? self::$returns[$n] : new SecNull(); }
    function __call($m, $a)
    {
        $n = static::class.'::'.$m;
        self::$calls[] = $n;
        if ($m == 'assign' && isset($a[0]) && is_string($a[0])) {
            self::$assigns[$a[0]] = isset($a[1]) && (is_scalar($a[1]) || is_null($a[1])) ? $a[1] : '(non-scalar)';
        }
        return self::ret($n);
    }
    static function __callStatic($m, $a) { $n = static::class.'::'.$m; self::$calls[] = $n; return self::ret($n); }
    function __get($p) { return new SecNull(); }
    function __set($p, $v) { }
    function __isset($p) { return FALSE; }
    function __toString(): string { return ''; }
    function offsetExists($o): bool { return FALSE; }
    function offsetGet($o): mixed { return new SecNull(); }
    function offsetSet($o, $v): void { }
    function offsetUnset($o): void { }
    function count(): int { return 0; }
    function getIterator(): Iterator { return new ArrayIterator(array()); }
}
class SecNull extends SecStub { }

// ------------------------------------------------------------ stubs del framework
$STUBDIR = rtrim(sys_get_temp_dir(), '/').'/tlania-sec-csrftest-'.getmypid();
function stubFile($STUBDIR, $rel, array $classes)
{
    @mkdir(dirname("$STUBDIR/$rel"), 0700, TRUE);
    $code = "<?php\n";
    foreach ($classes as $c) $code .= "if (!class_exists('$c', FALSE)) { class $c extends SecStub { } }\n";
    file_put_contents("$STUBDIR/$rel", $code);
}
foreach (array(
    'libs/paloSantoGrid.class.php'    => array('paloSantoGrid'),
    'libs/paloSantoForm.class.php'    => array('paloForm'),
    'libs/paloSantoDB.class.php'      => array('paloDB'),
    'libs/paloSantoJSON.class.php'    => array('PaloSantoJSON'),
    'libs/paloSantoNetwork.class.php' => array('paloNetwork'),
    'libs/paloSantoACL.class.php'     => array('paloACL'),
    'libs/paloSantoConfig.class.php'  => array('paloConfig'),
    'libs/misc.lib.php'               => array(),
) as $rel => $classes) stubFile($STUBDIR, $rel, $classes);
// Las libs del módulo y las libs backend compartidas también se vuelven objetos nulos
$libs = glob("$ROOT/modules/*/libs/*.php");
foreach ($libs as $f) {
    $rel = substr($f, strlen($ROOT) + 1);
    if (preg_match('#/(paloSantoFirewallInput\.class|paloSantoSecurityCsrf\.lib)\.php$#', $rel)) continue;
    preg_match_all('/^\s*(?:abstract\s+|final\s+)?class\s+(\w+)/mi', file_get_contents($f), $m);
    stubFile($STUBDIR, $rel, $m[1]);
}
class_alias('paloNetwork', 'PaloNetwork');
register_shutdown_function(function () use ($STUBDIR) {
    exec('rm -rf '.escapeshellarg($STUBDIR));
});

set_include_path($STUBDIR.PATH_SEPARATOR.$ROOT.PATH_SEPARATOR.get_include_path());
require_once 'modules/sec_ports/libs/paloSantoFirewallInput.class.php';
// El framework carga sus libs antes de ejecutar cualquier módulo
foreach (glob("$STUBDIR/libs/*.php") as $f) require_once $f;

function _tr($s) { return $s; }
function load_language_module($m, $b = '') { }
function get_language($b = '') { return 'en'; }
function obtenerClaveAMIAdmin($b = '') { return 'amisecret'; }
function generarDSNSistema($u, $d, $b = '') { return "fake://$u@$d"; }
function getParameter($p)
{
    if (isset($_POST[$p])) return $_POST[$p];
    if (isset($_GET[$p])) return $_GET[$p];
    return NULL;
}

$arrConf = array(
    'theme' => 'default', 'templates_dir' => 'themes',
    'tlania_dsn' => array('acl' => 'fake://acl', 'settings' => 'fake://settings'),
    'dsn_conn_database' => 'fake://iptables', 'dsn_conn_database_countries' => 'fake://countries',
);
$arrLang = array();

// la solicitud
SecStub::$returns = isset($case['returns']) ? $case['returns'] : array();
$TOKEN = str_repeat('ab', 32);
$_SESSION = array('sec_csrf' => $TOKEN);
$_SERVER['REQUEST_METHOD'] = $case['method'];
$_SERVER['SCRIPT_FILENAME'] = "$ROOT/index.php";
$_SERVER['HTTP_HOST'] = 'pbx.example.com';
$_GET = isset($case['get']) ? $case['get'] : array();
$_POST = isset($case['post']) ? $case['post'] : array();
$tok = isset($case['token']) ? $case['token'] : 'none';
$where = isset($case['where']) ? $case['where'] : 'post';
if ($tok !== 'none') {
    $value = ($tok === 'valid') ? $TOKEN : str_repeat('0', 64);
    if ($where === 'header') $_SERVER['HTTP_X_CSRF_TOKEN'] = $value;
    elseif ($where === 'get') $_GET['sec_csrf'] = $value;
    else $_POST['sec_csrf'] = $value;
}
$_REQUEST = array_merge($_GET, $_POST);

$OUT = '';
register_shutdown_function(function () use (&$OUT) {
    $e = error_get_last();
    $code = http_response_code();
    while (ob_get_level() > 0) ob_end_clean();
    echo json_encode(array(
        'calls'   => SecStub::$calls,
        'assigns' => SecStub::$assigns,
        'code'    => ($code === FALSE) ? 200 : $code,
        'out'     => is_string($OUT) ? substr($OUT, 0, 2000) : '',
        'fatal'   => ($e && in_array($e['type'], array(E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR))) ? $e['message'] : NULL,
    )), "\n";
});

ob_start();
chdir($ROOT);
$smarty = new SecStub();
require "modules/$module/index.php";
$r = _moduleContent($smarty, $module);
$OUT = is_object($r) ? (string)$r : (string)$r;
