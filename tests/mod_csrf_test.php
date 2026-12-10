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
 * Protección CSRF de los módulos sec_*: toda acción que cambia estado debe ser
 * un POST que lleve el token de sesión (campo sec_csrf o encabezado X-CSRF-Token).
 * Para cada acción, una solicitud sin token, con un token incorrecto,
 * o como GET (incluso con el token correcto) se rechaza con HTTP 403 y
 * no llega a ninguna llamada backend que cambie estado; la misma solicitud con el
 * token válido llega al backend. Las acciones de solo lectura siguen funcionando sin
 * token. Cada solicitud ejecuta el código real del módulo en su propio proceso
 * (tests/mod_csrf_runner.inc.php) con el backend reemplazado por objetos
 * nulos que registran. Let's Encrypt (installcert.php) es un endpoint independiente
 * comprobado de la misma forma.
 * Ejecutar: php tests/mod_csrf_test.php   (salida 1 ante cualquier fallo)
 */
$ROOT = dirname(__DIR__);
$failures = 0;
$passes = 0;

function check($cond, $name)
{
    global $failures, $passes;
    if ($cond) { $passes++; echo "PASS: $name\n"; }
    else { $failures++; echo "FAIL: $name\n"; }
}

function run_case(array $case)
{
    $cmd = array(PHP_BINARY, '-d', 'display_errors=stderr', __DIR__.'/mod_csrf_runner.inc.php', json_encode($case));
    $p = proc_open($cmd, array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    proc_close($p);
    $lines = array_values(array_filter(explode("\n", trim($out))));
    $r = json_decode((string)end($lines), TRUE);
    if (!is_array($r)) $r = array('calls' => array(), 'assigns' => array(), 'code' => 0, 'out' => $out, 'fatal' => "no result: $err");
    $r['stderr'] = $err;
    return $r;
}

function hit(array $r, array $markers)
{
    foreach ($markers as $m) if (in_array($m, $r['calls'], TRUE)) return $m;
    return NULL;
}

/*
 * Acciones: etiqueta => array(module, request, markers[, returns])
 *  request: parámetros get/post (método POST salvo que la acción sea solo GET)
 *  markers: llamadas backend que solo hace el handler que cambia estado
 */
$ACTIONS = array(
    // ---- sec_rules (AJAX, rawmode)
    'sec_rules save' => array('sec_rules', array('post' => array('menu' => 'sec_rules', 'rawmode' => 'yes', 'save' => '1',
        'id_traffic' => 'INPUT', 'interface_in' => 'ANY', 'ip_source' => '192.0.2.7', 'mask_source' => '32',
        'id_protocol' => 'ALL', 'target' => 'ACCEPT')), array('paloSantoRules::saveRule')),
    'sec_rules update' => array('sec_rules', array('post' => array('menu' => 'sec_rules', 'rawmode' => 'yes', 'save' => '1', 'id' => '5',
        'id_traffic' => 'INPUT', 'interface_in' => 'ANY', 'ip_source' => '192.0.2.7', 'mask_source' => '32',
        'id_protocol' => 'ALL', 'target' => 'DROP')), array('paloSantoRules::updateRule')),
    'sec_rules sort' => array('sec_rules', array('post' => array('menu' => 'sec_rules', 'rawmode' => 'yes', 'action' => 'sort',
        'json' => '[{"oldPosition":1,"newPosition":2},{"oldPosition":2,"newPosition":1}]')), array('paloSantoRules::resort')),
    'sec_rules deleterules' => array('sec_rules', array('post' => array('menu' => 'sec_rules', 'rawmode' => 'yes', 'action' => 'deleterules',
        'rules' => '3,4')), array('paloSantoRules::deleteRule')),
    'sec_rules rule enable' => array('sec_rules', array('post' => array('menu' => 'sec_rules', 'rawmode' => 'yes', 'action' => 'Activate',
        'id' => '3')), array('paloSantoRules::setActivated')),
    'sec_rules rule disable' => array('sec_rules', array('post' => array('menu' => 'sec_rules', 'rawmode' => 'yes', 'action' => 'Desactivate',
        'id' => '3')), array('paloSantoRules::setDesactivated')),
    'sec_rules firewall activate' => array('sec_rules', array('post' => array('menu' => 'sec_rules', 'rawmode' => 'yes',
        'activatefirewall' => '1')), array('paloSantoRules::activateRules', 'paloSantoRules::noMoreFirstTime')),
    'sec_rules firewall deactivate' => array('sec_rules', array('post' => array('menu' => 'sec_rules', 'rawmode' => 'yes',
        'desactivatefirewall' => '1')), array('paloSantoRules::flushRules', 'paloSantoRules::setFirstTime')),
    // ---- sec_geoip_map (AJAX, rawmode)
    'sec_geoip_map block' => array('sec_geoip_map', array('post' => array('menu' => 'sec_geoip_map', 'rawmode' => 'yes', 'block' => 'AQ')),
        array('tlaniaGeoIPMap::countryAction')),
    'sec_geoip_map unblock (whitelist)' => array('sec_geoip_map', array('post' => array('menu' => 'sec_geoip_map', 'rawmode' => 'yes', 'unblock' => 'AQ')),
        array('tlaniaGeoIPMap::countryAction')),
    'sec_geoip_map noneblock (delist)' => array('sec_geoip_map', array('post' => array('menu' => 'sec_geoip_map', 'rawmode' => 'yes', 'noneblock' => 'AQ')),
        array('tlaniaGeoIPMap::countryAction')),
    // ---- sec_fb_admin
    'sec_fb_admin start' => array('sec_fb_admin', array('post' => array('start' => '1')), array('TlaniaF2BService::runHelper')),
    'sec_fb_admin stop' => array('sec_fb_admin', array('post' => array('stop' => '1')), array('TlaniaF2BService::runHelper')),
    'sec_fb_admin jail save' => array('sec_fb_admin', array('post' => array('save' => 'Save', 'mode' => 'edit', 'idtemp' => '2',
        'maxretry' => '5', 'bantime' => '10', 'ignoreip' => '127.0.0.1', 'enabled' => 'on')),
        array('TlaniaF2BService::updateJail'), array('TlaniaF2BService::normalizeIgnoreIp' => '127.0.0.1')),
    // ---- sec_fb_banned (unban ejecuta tlania-helper directamente: el mensaje del handler prueba que se ejecutó)
    'sec_fb_banned unban' => array('sec_fb_banned', array('post' => array('delete' => 'Unban', '1' => 'on')), array('@mb_message:Unbanned correctly')),
    // ---- sec_ports
    'sec_ports save' => array('sec_ports', array('post' => array('save' => 'Save', 'mode' => 'new', 'name' => 'GUITESTp',
        'protocol' => 'TCP', 'port' => '40001', 'port2' => '', 'comment' => 'x')), array('paloSantoPortService::savePuertos'),
        array('paloSantoPortService::hasPuerto' => FALSE, 'paloSantoPortService::hasPortName' => FALSE)),
    'sec_ports delete' => array('sec_ports', array('post' => array('delete' => 'Delete', '7' => 'on')), array('paloSantoPortService::deletePuerto'),
        array('paloSantoPortService::isPortInService' => FALSE)),
    // ---- sec_whitelist
    'sec_whitelist save' => array('sec_whitelist', array('post' => array('save' => 'Save', 'mode' => 'new', 'ip_address' => '192.0.2.88',
        'note' => 'x')), array('Tlaniawhitelist::savewhitelist'), array('Tlaniawhitelist::getwhitelistByIp' => FALSE)),
    'sec_whitelist delete' => array('sec_whitelist', array('post' => array('delete' => 'Delete', 'ips' => array('192.0.2.88'))),
        array('Tlaniawhitelist::deletewhitelist')),
    // ---- sec_geoip_key
    'sec_geoip_key save' => array('sec_geoip_key', array('post' => array('save_new' => 'Save', 'key' => 'abcdef0123456789')),
        array('tlaniaGeoIP_KEY::saveKey')),
    // ---- sec_weak_keys
    'sec_weak_keys save' => array('sec_weak_keys', array('post' => array('save' => 'Save', 'Extension' => '1001', 'Current_Secret' => '1001',
        'New_Secret' => 'GuiTestStr0ngKey9', 'Confirm_New_Secret' => 'GuiTestStr0ngKey9')),
        array('paloSantoWeakKeys::getWeakKeyById', 'paloSantoWeakKeys::saveNewKey')),
    // ---- sec_advanced_settings
    'sec_advanced_settings ipbx frontend' => array('sec_advanced_settings', array('post' => array('rawmode' => 'yes',
        'action' => 'update_status_ipbx_frontend', 'new_status_ipbx_frontend' => '1')),
        array('paloSantoAdvancedSecuritySettings::updateStatusTlaniaPBXFrontend')),
    'sec_advanced_settings anonymous sip' => array('sec_advanced_settings', array('post' => array('rawmode' => 'yes',
        'action' => 'update_status_anonymous_sip', 'new_status_anonymous_sip' => '1')),
        array('paloSantoAdvancedSecuritySettings::updateStatusAnonymousSIP')),
    'sec_advanced_settings password' => array('sec_advanced_settings', array('post' => array('update_advanced_security_settings' => 'Save',
        'status_ipbx_frontend' => 'on', 'oldstatus_ipbx_frontend' => '1', 'ipbx_password' => 'GuiTest.Pw123',
        'ipbx_confirm_passwrod' => 'GuiTest.Pw123')),
        array('paloSantoAdvancedSecuritySettings::changeTlaniaPBXPassword', 'paloSantoAdvancedSecuritySettings::updateStatusTlaniaPBXFrontend')),
    // ---- sec_portknock_if
    'sec_portknock_if unprotect' => array('sec_portknock_if', array('post' => array('unprotect' => '1', 'eth_in' => 'eth0')),
        array('paloSantoPortKnockInterfaces::removeProtectedInterface'),
        array('paloSantoPortKnockInterfaces::listProtectedInterfaces' => array('eth0' => array('eth_in' => 'eth0', 'udp_port' => 40123, 'num_auth' => 0)),
              'paloNetwork::obtener_interfases_red_fisicas' => array('eth0' => array('Name' => 'eth0')))),
    'sec_portknock_if set port' => array('sec_portknock_if', array('get' => array('action' => 'setport'),
        'post' => array('save' => 'Save', 'eth_in' => 'eth0', 'port' => '40123')),
        array('paloSantoPortKnockInterfaces::setProtectedInterfacePort'),
        array('paloNetwork::obtener_interfases_red_fisicas' => array('eth0' => array('Name' => 'eth0')))),
    'sec_portknock_if remove authorization' => array('sec_portknock_if', array('get' => array('action' => 'viewauths', 'eth_in' => 'eth0'),
        'post' => array('delete' => '1', 'id_user_ip' => '3-192.0.2.9')),
        array('paloSantoPortKnockInterfaces::removeAuthorizationsUserInterface')),
    // ---- sec_portknock_users
    'sec_portknock_users revoke' => array('sec_portknock_users', array('post' => array('delete' => '1', 'id_user' => '3')),
        array('paloSantoPortKnockUsers::deleteUserAuthorizations')),
    'sec_portknock_users apply' => array('sec_portknock_users', array('get' => array('action' => 'new'),
        'post' => array('id_user' => '3', 'apply' => '1', 'auth_port' => array('1' => 'on'))),
        array('paloSantoPortKnockUsers::insertAuthorization'),
        array('paloACL::getUsers' => array(array(3, 'guitest_pk', 'GUITEST')),
              'paloSantoPortService::ObtainPuertos' => array(array('id' => 1, 'name' => 'SSH', 'protocol' => 'TCP', 'details' => '22')))),
);

function marker_hit(array $r, array $markers)
{
    foreach ($markers as $m) {
        if (strpos($m, '@mb_message:') === 0) {
            if (isset($r['assigns']['mb_message']) && $r['assigns']['mb_message'] === substr($m, 12)) return $m;
        } elseif (in_array($m, $r['calls'], TRUE)) return $m;
    }
    return NULL;
}

foreach ($ACTIONS as $label => $a) {
    list($module, $req, $markers) = $a;
    $returns = isset($a[3]) ? $a[3] : array();
    $base = array('module' => $module, 'get' => isset($req['get']) ? $req['get'] : array(),
        'post' => isset($req['post']) ? $req['post'] : array(), 'returns' => (object)$returns);

    // la solicitud válida llega al backend (prueba que los markers son correctos)
    $r = run_case($base + array('method' => 'POST', 'token' => 'valid'));
    $ok = !is_null(marker_hit($r, $markers)) && $r['code'] != 403;
    check($ok, "$label: POST with the session token proceeds".($ok || is_null($r['fatal']) ? '' : " (fatal: {$r['fatal']})"));
    if ($module == 'sec_rules' || $module == 'sec_geoip_map') {
        $r = run_case($base + array('method' => 'POST', 'token' => 'valid', 'where' => 'header'));
        check(!is_null(marker_hit($r, $markers)) && $r['code'] != 403, "$label: POST with the X-CSRF-Token header proceeds");
    }

    $refused = array(
        'POST without token'                 => array('method' => 'POST', 'token' => 'none'),
        'POST with a wrong token'            => array('method' => 'POST', 'token' => 'wrong'),
        'POST with a wrong header token'     => array('method' => 'POST', 'token' => 'wrong', 'where' => 'header'),
        'GET with the token in the query'    => array('method' => 'GET', 'token' => 'valid', 'where' => 'get'),
    );
    foreach ($refused as $what => $how) {
        $c = $base + $how;
        if ($how['method'] == 'GET') { $c['get'] = array_merge($c['get'], $c['post']); $c['post'] = array(); }
        $r = run_case($c);
        $m = marker_hit($r, $markers);
        // Port knocking lee sus campos que cambian estado solo desde $_POST: un GET no es una acción ahí
        $need403 = !($how['method'] == 'GET' && strpos($module, 'sec_portknock_') === 0);
        check((!$need403 || $r['code'] == 403) && is_null($m), "$label: $what is refused".($need403 ? ' with 403' : '').
            " and changes nothing".($r['code'] == 403 || !$need403 ? '' : " (HTTP {$r['code']})").(is_null($m) ? '' : " (reached $m)"));
    }
}

// el rechazo responde el error normal del módulo
$r = run_case(array('module' => 'sec_rules', 'method' => 'POST', 'token' => 'none',
    'post' => array('menu' => 'sec_rules', 'rawmode' => 'yes', 'activatefirewall' => '1'), 'get' => array(), 'returns' => (object)array()));
$j = json_decode($r['out'], TRUE);
check(is_array($j) && $j['status'] === 'error' && strpos($j['message'], 'security token') !== FALSE,
    'sec_rules refusal answers JSON {status:error, message} like its other errors');
$r = run_case(array('module' => 'sec_advanced_settings', 'method' => 'POST', 'token' => 'none',
    'post' => array('rawmode' => 'yes', 'action' => 'update_status_ipbx_frontend', 'new_status_ipbx_frontend' => '1'), 'get' => array(), 'returns' => (object)array()));
check(in_array('PaloSantoJSON::set_message', $r['calls'], TRUE) && in_array('PaloSantoJSON::createJSON', $r['calls'], TRUE),
    'sec_advanced_settings refusal answers its PaloSantoJSON message');
$r = run_case(array('module' => 'sec_ports', 'method' => 'POST', 'token' => 'none',
    'post' => array('delete' => 'Delete', '7' => 'on'), 'get' => array(), 'returns' => (object)array()));
check(isset($r['assigns']['mb_message']) && strpos($r['assigns']['mb_message'], 'security token') !== FALSE
    && in_array('paloSantoGrid::fetchGrid', $r['calls'], TRUE),
    'form module refusal shows the error in mb_message over its normal list');

// las acciones de solo lectura no necesitan token
$READONLY = array(
    'sec_rules getRules'       => array('sec_rules', array('menu' => 'sec_rules', 'rawmode' => 'yes', 'action' => 'getRules'), 'paloSantoRules::ObtainRules'),
    'sec_rules isexecute'      => array('sec_rules', array('menu' => 'sec_rules', 'rawmode' => 'yes', 'action' => 'isexecute'), 'paloSantoRules::isExecutedInSystem'),
    'sec_rules edit form'      => array('sec_rules', array('menu' => 'sec_rules', 'rawmode' => 'yes', 'action' => 'edit', 'id' => '3'), 'paloSantoRules::getRule'),
    'sec_geoip_map blocked'    => array('sec_geoip_map', array('rawmode' => 'yes', 'blocked' => '1'), 'tlaniaGeoIPMap::helperLine'),
    'sec_fb_admin view'        => array('sec_fb_admin', array('action' => 'view', 'id' => '2'), 'TlaniaF2BService::loadJail'),
    'sec_ports list'           => array('sec_ports', array(), 'paloSantoGrid::fetchGrid'),
    'sec_portknock_if setport form' => array('sec_portknock_if', array('action' => 'setport', 'eth_in' => 'eth0'), 'paloForm::fetchForm'),
);
foreach ($READONLY as $label => $a) {
    $r = run_case(array('module' => $a[0], 'method' => 'GET', 'token' => 'none', 'get' => $a[1], 'post' => array(), 'returns' => (object)array()));
    check($r['code'] != 403 && in_array($a[2], $r['calls'], TRUE), "$label: read-only GET without token still works");
}

// las páginas llevan el token para el navegador
$r = run_case(array('module' => 'sec_ports', 'method' => 'GET', 'token' => 'none', 'get' => array(), 'post' => array(),
    'returns' => (object)array('paloSantoGrid::fetchGrid' => "<form class='x' method=\"POST\" action='?menu=sec_ports'><input name='a'></form>")));
check(strpos($r['out'], "method=\"POST\" action='?menu=sec_ports'><input type='hidden' name='sec_csrf' value='".str_repeat('ab', 32)."' />") !== FALSE,
    'POST forms of a module page get the hidden sec_csrf field');
check(strpos($r['out'], 'var sec_csrf = "'.str_repeat('ab', 32).'"') !== FALSE && strpos($r['out'], "setRequestHeader('X-CSRF-Token'") !== FALSE,
    'module page publishes the token and adds it to its AJAX requests');

// JS/plantillas envían los cambios de estado como POST
$js = file_get_contents("$ROOT/modules/sec_rules/themes/default/js/javascript.js");
check(!preg_match('/action=(Activate|Desactivate)/', $js) && substr_count($js, "type : 'POST',\n            data : { menu: 'sec_rules', action: '") == 2,
    'sec_rules JS enables/disables rules with POST');
$tpl = file_get_contents("$ROOT/modules/sec_geoip_map/themes/default/map.tpl");
check(!preg_match('/\$\.get\([^)]*(block|unblock|noneblock)=/', $tpl) && preg_match_all('/\$\.post\( "index\.php", \{ menu: "sec_geoip_map", rawmode: "yes", (noneblock|unblock|block): iso2 \}/', $tpl) == 3,
    'sec_geoip_map blocks/unblocks/delists countries with POST');

// endpoint de Let's Encrypt (script independiente)
$LE = rtrim(sys_get_temp_dir(), '/').'/tlania-sec-le-'.getmypid();
@mkdir($LE, 0700, TRUE);
$TOKEN = str_repeat('cd', 32);
// El endpoint incluye el framework por ruta absoluta (/var/www/html/...). Se ejecuta desde una copia
// cuyas inclusiones del framework apuntan a stubs bajo $LE, de modo que un tlania-framework instalado (el contenedor
// de CI de un repositorio hermano, un equipo de laboratorio) nunca mezcla sus clases reales con estos sustitutos
// (de lo contrario "Cannot redeclare class paloDB" hacía fallar todos los casos siguientes).
@mkdir("$LE/www/libs", 0700, TRUE); @mkdir("$LE/www/configs", 0700, TRUE);
file_put_contents("$LE/www/libs/misc.lib.php", "<?php\n");
file_put_contents("$LE/www/configs/default.conf.php", '<?php $arrConf = array("tlania_dsn" => array("acl" => "fake://acl"));'."\n");
file_put_contents("$LE/www/libs/paloSantoDB.class.php", '<?php class paloDB { function __construct($d) {} }'."\n");
file_put_contents("$LE/www/libs/paloSantoACL.class.php", '<?php class paloACL { function __construct($d) {} function isUserAdministratorGroup($u) { return TRUE; } }'."\n");
file_put_contents("$LE/www/libs/paloSantoNetwork.class.php", '<?php class paloNetwork { function obtener_configuracion_red() { echo "MUTATION:network\\n"; return FALSE; } }'."\n");
$LEDIR = "$ROOT/modules/sec_letsencrypt";
$src = str_replace('"/var/www/html/', '"'.$LE.'/www/', file_get_contents("$LEDIR/installcert.php"), $nfw);
$src = str_replace('__DIR__."', var_export($LEDIR, TRUE).'."', $src, $ndir);
file_put_contents("$LE/installcert.php", $src);
check($nfw == 5 && $ndir == 2 && strpos($src, '/var/www/html') === FALSE,
    'letsencrypt sandbox: the 5 framework includes point at the stubs, the 2 module includes at the module');
file_put_contents("$LE/prepend.php", '<?php
error_reporting(E_ALL & ~E_WARNING);
session_save_path('.var_export($LE, TRUE).');
session_name("tlaniaSession");
session_id("csrftest");
session_start();
$_SESSION = array("tlania_user" => "admin", "sec_csrf" => '.var_export($TOKEN, TRUE).');
session_write_close();
$c = json_decode(getenv("LE_CASE"), TRUE);
$_SERVER["REQUEST_METHOD"] = $c["method"];
$_POST = $c["post"];
if (isset($c["header"])) $_SERVER["HTTP_X_CSRF_TOKEN"] = $c["header"];
');
function le_case(array $c)
{
    global $LE, $LEDIR;
    $cmd = array(PHP_BINARY, '-d', 'auto_prepend_file='."$LE/prepend.php", '-d', 'session.use_cookies=0',
        '-d', 'display_errors=stderr', "$LE/installcert.php");
    $env = array('LE_CASE' => json_encode($c), 'PATH' => getenv('PATH'));
    $p = proc_open($cmd, array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, $LEDIR, $env);
    $out = stream_get_contents($pipes[1]);
    stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    proc_close($p);
    return $out;
}
foreach (array('renew' => array('renew' => '1'), 'new certificate' => array('domain' => 'pbx.example.com', 'email' => 'a@example.com')) as $what => $post) {
    // Sin certbot instalado, el endpoint responde LE_NO_CERTBOT una vez superada la guarda
    $ok = le_case(array('method' => 'POST', 'post' => $post + array('sec_csrf' => $TOKEN)));
    check(strpos($ok, 'security token') === FALSE && strpos($ok, 'POST request') === FALSE && $ok !== '',
        "letsencrypt $what: POST with the session token proceeds");
    $ok = le_case(array('method' => 'POST', 'post' => $post, 'header' => $TOKEN));
    check(strpos($ok, 'security token') === FALSE && $ok !== '', "letsencrypt $what: POST with the X-CSRF-Token header proceeds");
    foreach (array('without token' => array('method' => 'POST', 'post' => $post),
                   'with a wrong token' => array('method' => 'POST', 'post' => $post + array('sec_csrf' => str_repeat('0', 64))),
                   'as GET' => array('method' => 'GET', 'post' => $post + array('sec_csrf' => $TOKEN))) as $how => $c) {
        $out = le_case($c);
        $j = json_decode($out, TRUE);
        check(is_array($j) && (strpos($j['result'], 'security token') !== FALSE || strpos($j['result'], 'POST request') !== FALSE)
            && strpos($out, 'MUTATION') === FALSE, "letsencrypt $what $how is refused");
    }
}
exec('rm -rf '.escapeshellarg($LE));

echo "\n$passes passed, $failures failed\n";
exit($failures ? 1 : 0);
