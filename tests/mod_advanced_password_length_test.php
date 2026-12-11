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
/*
 * Seguridad -> Configuraciones Avanzadas (C-01): la página aceptaba una contraseña de tres
 * letras y con ella cambiaba la contraseña del usuario admin de la PBX, la de asteriskuser
 * en MariaDB y los archivos de configuración. Ahora una contraseña de menos de 12
 * caracteres se rechaza con un aviso en español y no se cambia nada: ni la base de datos
 * ni el helper. Una contraseña válida de 12 o más caracteres sigue aplicándose igual.
 * Ejecutar: php tests/mod_advanced_password_length_test.php   (salida 1 ante cualquier fallo)
 */
$fails = 0;
function check($name, $ok)
{
    global $fails;
    echo ($ok ? 'PASS' : 'FAIL').": $name\n";
    if (!$ok) $fails++;
}
$repo = dirname(__DIR__);

class paloDB
{
    public $errMsg = '';
    public $connStatus = TRUE;
    public $queries = array();
    function __construct($dsn = NULL) {}
    function genQuery($sql, $params = array()) { $this->queries[] = array($sql, $params); return TRUE; }
    function getFirstRowQuery($sql, $assoc = FALSE, $params = array())
    {
        $this->queries[] = array($sql, $params);
        return (strpos($sql, 'FROM ampusers') !== FALSE) ? array('password_sha1' => 'oldsha1') : array();
    }
}
class paloForm { function __construct($smarty, $fields) {} }
class C01Smarty {
    var $vars = array();
    function assign($k, $v = NULL) { $this->vars[$k] = $v; }
}
if (!function_exists('_tr')) { function _tr($s) { return $s; } }
function getParameter($p) { return isset($_POST[$p]) ? $_POST[$p] : NULL; }
function c01_view() { return 'FORM'; }
require_once "$repo/modules/sec_advanced_settings/libs/paloSantoChangePassword.class.php";

class C01Settings extends paloSantoAdvancedSecuritySettings
{
    public static $helperStdin = array();
    public static $lastDb = NULL;
    function __construct($arrConf, &$pDB = NULL)
    {
        if (is_null($pDB)) { $pDB = new paloDB(); }
        self::$lastDb = $pDB;
        parent::__construct($arrConf, $pDB);
    }
    static function runHelper(array $argv, $stdin = '')
    {
        self::$helperStdin[] = $stdin;
        return array(0, array('CHANGED amportal.conf', 'CHANGED tlaniapbx.conf'));
    }
}

// Solo se necesitan la acción de guardar y sus validaciones: tomarlas del código del módulo
$src = file_get_contents("$repo/modules/sec_advanced_settings/index.php");
$code = '';
foreach (array('updateAdvancedSecuritySettings', 'validatePassword', 'validateConfirmationPassword', 'createFieldForm') as $fn) {
    $ok = preg_match('/\nfunction '.$fn.'\(.*?\n}\n/s', $src, $m) === 1;
    check("$fn found in sec_advanced_settings/index.php", $ok);
    if ($ok) $code .= $m[0];
}
eval(str_replace(array('new paloSantoAdvancedSecuritySettings(', 'viewFormAdvancedSecuritySettings('),
                 array('new C01Settings(', 'c01_view('), $code));

function submit($password, $confirm = NULL)
{
    C01Settings::$helperStdin = array();
    C01Settings::$lastDb = NULL;
    $_POST = array('ipbx_password' => $password, 'ipbx_confirm_passwrod' => is_null($confirm) ? $password : $confirm,
                   'update_advanced_security_settings' => 'Save');
    $smarty = new C01Smarty();
    $pDB = NULL;
    updateAdvancedSecuritySettings($smarty, 'sec_advanced_settings', '', $pDB, array());
    return $smarty->vars;
}
function changed_anything()
{
    if (count(C01Settings::$helperStdin) > 0) return TRUE;
    if (is_null(C01Settings::$lastDb)) return FALSE;
    foreach (C01Settings::$lastDb->queries as $q) if (preg_match('/^\s*(UPDATE|ALTER)/i', $q[0])) return TRUE;
    return FALSE;
}

// 1. la contraseña de tres letras del recorrido: aviso y nada cambia
$vars = submit('abc');
check('3-letter password: validation error title', ($vars['mb_title'] ?? '') === 'Validation Error');
check('3-letter password: message asks for at least 12 characters',
    strpos($vars['mb_message'] ?? '', 'The password must have at least 12 characters') !== FALSE);
check('3-letter password: no database change and no helper call', !changed_anything());

// 2. 11 caracteres (uno menos del mínimo) tampoco cambia nada
$vars = submit('abcdefghijk');
check('11-character password: rejected without changes', ($vars['mb_title'] ?? '') === 'Validation Error' && !changed_anything());

// 3. comportamiento previo: los caracteres no permitidos siguen rechazándose
$vars = submit("abcdefghijkl'm");
check('forbidden character still rejected', strpos($vars['mb_message'] ?? '', 'Password may only contain') !== FALSE && !changed_anything());

// 4. comportamiento previo: una contraseña válida de 12 caracteres se aplica (admin, MariaDB y archivos)
$vars = submit('Valid.Pass-12');
check('12+ character password: success message', strpos($vars['mb_message'] ?? '', 'Password has been updated.') !== FALSE);
check('12+ character password: helper receives it once by stdin', C01Settings::$helperStdin === array("Valid.Pass-12\n"));
$q = C01Settings::$lastDb ? C01Settings::$lastDb->queries : array();
$admin = $alter = FALSE;
foreach ($q as $row) {
    if (strpos($row[0], 'UPDATE ampusers SET password_sha1=sha1(?)') !== FALSE && $row[1] === array('Valid.Pass-12')) $admin = TRUE;
    if (strpos($row[0], "ALTER USER 'asteriskuser'") !== FALSE && $row[1] === array('Valid.Pass-12')) $alter = TRUE;
}
check('12+ character password: admin and asteriskuser get the same new password', $admin && $alter);

// 5. la clase también se niega (otra vía de llamada): nada cambia
$db = new paloDB();
$s = new C01Settings(array(), $db);
C01Settings::$helperStdin = array();
$r = $s->changeTlaniaPBXPassword('abc', array());
$writes = 0;
foreach ($db->queries as $row) if (preg_match('/^\s*(UPDATE|ALTER)/i', $row[0])) $writes++;
check('changeTlaniaPBXPassword refuses a short password without touching anything',
    (is_array($r) ? $r['result'] : $r) === FALSE && $writes == 0 && count(C01Settings::$helperStdin) == 0);

check('GUI and class share the 12-character minimum', paloSantoAdvancedSecuritySettings::MIN_PASSWORD_LENGTH === 12 && strpos($src, 'strlen($ipbx_password) < 12') !== FALSE);

// 6. el aviso está traducido
$es = file_get_contents("$repo/modules/sec_advanced_settings/lang/es.lang");
check('es.lang translates the minimum length message', strpos($es, '"The password must have at least 12 characters." =>') !== FALSE);

echo $fails ? "$fails FAILED\n" : "ALL PASS\n";
exit($fails ? 1 : 0);
