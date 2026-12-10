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
 * Seguridad -> Configuración avanzada: cambiar la contraseña de base de datos de
 * tlaniaPBX toca ampusers, el usuario MariaDB asteriskuser (ALTER USER
 * confirma implícitamente: sin transacción) y los archivos de configuración (helper).
 * Cuando un paso posterior fallaba, los anteriores quedaban cambiados: MariaDB y los
 * archivos de configuración quedaban en desacuerdo y tlaniaPBX / CDR sobre ODBC ya no podían
 * conectarse. Los pasos anteriores ahora se deshacen con los valores leídos antes.
 * Ejecutar: php tests/mod_change_password_test.php   (salida 1 ante cualquier fallo)
 */
$fails = 0;
function check($name, $ok, $detail = '')
{
    global $fails;
    echo ($ok ? 'PASS' : 'FAIL').": $name".((!$ok && $detail !== '') ? "\n  $detail" : '')."\n";
    if (!$ok) $fails++;
}
$repo = dirname(__DIR__);
$scratch = sys_get_temp_dir().'/sec-chpw-'.getmypid();
@mkdir($scratch, 0700);
register_shutdown_function(function () use ($scratch) { exec('rm -rf '.escapeshellarg($scratch)); });
file_put_contents("$scratch/tlaniapbx.conf", "<?php\n\$amp_conf['AMPDBUSER'] = 'asteriskuser';\n\$amp_conf['AMPDBPASS']  = 'Old\\'Pw';\n");

class paloDB
{
    public $errMsg = '';
    public $connStatus = TRUE;
    public $queries = array();
    public $failOn = NULL;      // regex: genQuery falla cuando el SQL coincide
    function __construct($dsn = NULL) {}
    function genQuery($sql, $params = array())
    {
        $this->queries[] = array($sql, $params);
        if (!is_null($this->failOn) && preg_match($this->failOn, $sql)) { $this->errMsg = 'simulated failure'; return FALSE; }
        return TRUE;
    }
    function getFirstRowQuery($sql, $assoc = FALSE, $params = array())
    {
        return (strpos($sql, 'FROM ampusers') !== FALSE) ? array('password_sha1' => 'oldsha1') : array();
    }
}
if (!function_exists('_tr')) { function _tr($s) { return $s; } }
require_once "$repo/modules/sec_advanced_settings/libs/paloSantoChangePassword.class.php";

class TestSettings extends paloSantoAdvancedSecuritySettings
{
    public static $helperRc = 0;
    public static $helperCalls = 0;
    static function runHelper(array $argv, $stdin = '')
    {
        self::$helperCalls++;
        return array(self::$helperRc, self::$helperRc == 0 ? array('CHANGED /etc/amportal.conf') : array('ERR: failed'));
    }
}
function run_change($failOn, $helperRc)
{
    global $scratch;
    $db = new paloDB();
    $db->failOn = $failOn;
    TestSettings::$helperRc = $helperRc;
    TestSettings::$helperCalls = 0;
    $s = new TestSettings(array('ipbx_conf' => "$scratch/tlaniapbx.conf"), $db);
    $r = $s->changeTlaniaPBXPassword('N3w.Password', array());
    return array($r, $db->queries);
}
function q_has(array $queries, $sqlRe, $param = NULL)
{
    foreach ($queries as $q) {
        if (preg_match($sqlRe, $q[0]) && (is_null($param) || in_array($param, $q[1], TRUE))) return TRUE;
    }
    return FALSE;
}

// 1. todo funciona
list($r, $q) = run_change(NULL, 0);
check('all steps succeed: result true', is_array($r) && $r['result'] === TRUE, json_encode($r));
check('admin hash and asteriskuser set to the new password',
    q_has($q, '/UPDATE ampusers SET password_sha1=sha1\(\?\)/', 'N3w.Password') && q_has($q, "/ALTER USER 'asteriskuser'/", 'N3w.Password'));
check('nothing undone on success', !q_has($q, "/ALTER USER 'asteriskuser'/", "Old'Pw") && !q_has($q, '/password_sha1 = \?/', 'oldsha1'));

// 2. los archivos de configuración fallan tras cambiar MariaDB: ambos pasos anteriores se deshacen
list($r, $q) = run_change(NULL, 1);
check('files step fails: result false', (is_array($r) ? $r['result'] : $r) === FALSE);
check('asteriskuser gets its previous password back (read from tlaniapbx.conf)',
    q_has($q, "/ALTER USER 'asteriskuser'/", "Old'Pw"), json_encode($q));
check('admin keeps its previous hash', q_has($q, '/UPDATE ampusers SET password_sha1 = \? WHERE/', 'oldsha1'), json_encode($q));

// 3. ALTER USER falla: hash de admin deshecho, archivos intactos
list($r, $q) = run_change('/ALTER USER/', 0);
check('ALTER USER fails: result false', (is_array($r) ? $r['result'] : $r) === FALSE);
check('admin keeps its previous hash', q_has($q, '/UPDATE ampusers SET password_sha1 = \? WHERE/', 'oldsha1'));
check('configuration files not touched', TestSettings::$helperCalls == 0);

// búsqueda de chan_sip: primero el dir.asterisk_modules de la capa de plataforma (Debian: /usr/lib/asterisk/modules)
$plat = dirname($repo) . '/tlania-config_helpers/platform/TlaniaPlatform.class.php';
if (!is_file($plat)) {
    check('platform layer sibling ../tlania-config_helpers present (clone it next to this repo)', FALSE, $plat);
} else {
    if (!class_exists('TlaniaPlatform', FALSE)) require_once $plat;
    $mods = sys_get_temp_dir() . '/tlania-chansip-' . getmypid();
    @mkdir($mods, 0700);
    $GLOBALS['TLANIA_PLATFORM'] = array('dir.asterisk_modules' => $mods);
    check('anonymous SIP not applicable when chan_sip.so is absent from the layer module dir', paloSantoAdvancedSecuritySettings::isAnonymousSIPApplicable() === FALSE);
    touch("$mods/chan_sip.so");
    check('anonymous SIP applicable when chan_sip.so is in dir.asterisk_modules', paloSantoAdvancedSecuritySettings::isAnonymousSIPApplicable() === TRUE);
    unlink("$mods/chan_sip.so"); rmdir($mods);
    unset($GLOBALS['TLANIA_PLATFORM']);
}

echo $fails ? "$fails FAILED\n" : "ALL PASS\n";
exit($fails ? 1 : 0);
