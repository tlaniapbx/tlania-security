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
 * T3-27 (validación de beta.1): en la VM, el detalle de una jaula (Ver) muestra «Modificar» y
 * «Cancelar», y se informó que «Modificar» no guarda. El flujo del módulo es de dos pasos:
 * «Ver» (solo lectura) → «Modificar» abre la edición → «Guardar» guarda. Esta prueba fija ese
 * flujo: la plantilla ofrece «Modificar» solo en la vista y «Guardar» en la edición; la solicitud
 * de «Modificar» abre el formulario en modo edición sin guardar nada; «Guardar» (POST con el token
 * de sesión) actualiza la jaula y la aplica con el auxiliar privilegiado (F2BUpdateJails); sin el
 * token no guarda. El módulo corre en su propio proceso (tests/mod_csrf_runner.inc.php) con el
 * backend reemplazado por objetos nulos que registran.
 *
 * Uso: php tests/fb_admin_edit_save_test.php   (estado de salida 1 ante cualquier FAIL)
 */
$root = dirname(__DIR__);
$fails = 0;
function check($ok, $msg) { global $fails; echo ($ok ? 'PASS: ' : 'FAIL: ').$msg."\n"; if (!$ok) $fails++; }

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
    if (!is_array($r)) $r = array('calls' => array(), 'assigns' => array(), 'code' => 0, 'fatal' => "no result: $err");
    return $r;
}

function called(array $r, $name) { return in_array($name, $r['calls'], TRUE); }
function assigned(array $r, $key) { return isset($r['assigns'][$key]) ? $r['assigns'][$key] : NULL; }

$dir = "$root/modules/sec_fb_admin";
$JAIL = array('id' => '2', 'name' => 'sshd', 'maxretry' => '3', 'bantime' => '1', 'ignoreip' => '127.0.0.1', 'enabled' => '1');

// ---- plantilla: botones de cada modo
$tpl = (string)file_get_contents("$dir/themes/default/form.tpl");
function mode_block($tpl, $mode)
{
    return preg_match('/\{if \$MODE eq "'.$mode.'"\}(.*?)\{\/if\}/s', $tpl, $m) ? $m[1] : '';
}
$submit = function ($name, $var) { return '/<input[^>]*type="submit"[^>]*name="'.$name.'"[^>]*value="\{\$'.$var.'\}"/'; };
check(preg_match($submit('edit', 'EDIT'), mode_block($tpl, 'view')) === 1, 'view mode offers the Edit («Modificar») button');
check(preg_match($submit('save', 'SAVE'), mode_block($tpl, 'view')) === 0, 'view mode has no Save button (read-only)');
check(preg_match($submit('save', 'SAVE'), mode_block($tpl, 'edit')) === 1, 'edit mode offers the Save («Guardar») button');
check(preg_match($submit('edit', 'EDIT'), mode_block($tpl, 'edit')) === 0, 'edit mode does not offer Edit again');
check(preg_match('/<input[^>]*type="submit"[^>]*name="cancel"/', preg_replace('/\{if .*?\{\/if\}/s', '', $tpl)) === 1,
    'Cancel is offered in every mode');
check(strpos($tpl, 'name="mode" value="{$MODE}"') !== FALSE && strpos($tpl, 'name="idtemp" value="{$IDTEMP}"') !== FALSE,
    'the form carries the mode and the jail id to the next request');

$es = array();
foreach (file("$dir/lang/es.lang") as $line) {
    if (preg_match('/^\s*"([^"]+)"\s*=>\s*"([^"]*)"/', $line, $m)) $es[$m[1]] = $m[2];
}
check(isset($es['Edit']) && $es['Edit'] === 'Modificar', 'es.lang: "Edit" is «Modificar»');

// ---- Ver: solo lectura, sin token
$view = run_case(array('module' => 'sec_fb_admin', 'method' => 'GET', 'token' => 'none',
    'get' => array('menu' => 'sec_fb_admin', 'action' => 'view', 'id' => '2'), 'post' => array(),
    'returns' => (object)array('TlaniaF2BService::loadJail' => $JAIL)));
check($view['code'] != 403 && called($view, 'TlaniaF2BService::loadJail') && called($view, 'paloForm::setViewMode')
    && assigned($view, 'MODE') === 'view', 'View opens the jail read-only (MODE view)');
check(!called($view, 'TlaniaF2BService::updateJail') && !called($view, 'TlaniaF2BService::F2BUpdateJails'), 'View saves nothing');

// ---- Modificar: abre la edición, no guarda
$edit = run_case(array('module' => 'sec_fb_admin', 'method' => 'POST', 'token' => 'none', 'get' => array('menu' => 'sec_fb_admin'),
    'post' => array('edit' => 'Modificar', 'mode' => 'view', 'idtemp' => '2'),
    'returns' => (object)array('TlaniaF2BService::loadJail' => $JAIL)));
check($edit['code'] != 403 && called($edit, 'TlaniaF2BService::loadJail') && !called($edit, 'paloForm::setViewMode')
    && assigned($edit, 'MODE') === 'edit' && assigned($edit, 'IDTEMP') === '2',
    'Edit («Modificar») opens the same jail in edit mode (MODE edit, fields editable)');
check(!called($edit, 'TlaniaF2BService::updateJail') && !called($edit, 'TlaniaF2BService::F2BUpdateJails'),
    'Edit («Modificar») alone saves nothing');

// ---- Guardar: actualiza la base y aplica la jaula con el auxiliar privilegiado
$savePost = array('save' => 'Guardar', 'mode' => 'edit', 'idtemp' => '2', 'name' => 'sshd',
    'maxretry' => '7', 'bantime' => '24', 'ignoreip' => '127.0.0.1', 'enabled' => 'on');
$ret = (object)array('TlaniaF2BService::normalizeIgnoreIp' => '127.0.0.1', 'TlaniaF2BService::loadJail' => $JAIL);
$save = run_case(array('module' => 'sec_fb_admin', 'method' => 'POST', 'token' => 'valid', 'get' => array('menu' => 'sec_fb_admin'),
    'post' => $savePost, 'returns' => $ret));
check($save['code'] != 403 && called($save, 'TlaniaF2BService::updateJail') && called($save, 'TlaniaF2BService::F2BUpdateJails')
    && assigned($save, 'mb_message') === 'Update correctly',
    'Save («Guardar») stores the jail, applies it through fb_client and reports «Modificado correctamente»'
    .(empty($save['fatal']) ? '' : " (fatal: {$save['fatal']})"));

$bad = run_case(array('module' => 'sec_fb_admin', 'method' => 'POST', 'token' => 'valid', 'get' => array('menu' => 'sec_fb_admin'),
    'post' => array_merge($savePost, array('maxretry' => '0')), 'returns' => $ret));
check(!called($bad, 'TlaniaF2BService::updateJail') && assigned($bad, 'MODE') === 'edit',
    'Save with an invalid value is refused and keeps the edit form open');

$noTok = run_case(array('module' => 'sec_fb_admin', 'method' => 'POST', 'token' => 'none', 'get' => array('menu' => 'sec_fb_admin'),
    'post' => $savePost, 'returns' => $ret));
check($noTok['code'] == 403 && !called($noTok, 'TlaniaF2BService::updateJail'), 'Save without the session token is refused with 403');


/* ---- T17: la página muestra el archivo de jails, no una copia vieja (fb_client getjails) */
function call_index(array $r, $name) { $i = array_search($name, $r['calls'], TRUE); return $i === FALSE ? -1 : $i; }
$report = run_case(array('module' => 'sec_fb_admin', 'method' => 'GET', 'token' => 'none',
    'get' => array('menu' => 'sec_fb_admin'), 'post' => array(), 'returns' => (object)array()));
check(call_index($report, 'TlaniaF2BService::syncFromJailFile') >= 0
    && call_index($report, 'TlaniaF2BService::syncFromJailFile') < call_index($report, 'TlaniaF2BService::obtainJails'),
    'the jail list is refreshed from the jail file (syncFromJailFile) before it is read');
check(call_index($view, 'TlaniaF2BService::syncFromJailFile') >= 0
    && call_index($view, 'TlaniaF2BService::syncFromJailFile') < call_index($view, 'TlaniaF2BService::loadJail'),
    'View refreshes the jail from the jail file before loading it');
check(call_index($edit, 'TlaniaF2BService::syncFromJailFile') >= 0
    && call_index($edit, 'TlaniaF2BService::syncFromJailFile') < call_index($edit, 'TlaniaF2BService::loadJail'),
    'Edit refreshes the jail from the jail file before loading it (Save then writes what the admin saw)');
check(!called($bad, 'TlaniaF2BService::syncFromJailFile') && called($bad, 'paloForm::fetchForm'),
    'Save with an invalid value keeps what the admin typed (the form is not reloaded from the database)');

// ---- Activar / Desactivar: el resultado de fb_client se informa
foreach (array('start' => array('Fail2ban has been activated', 'Could not start fail2ban'),
               'stop' => array('Fail2ban has been deactivated', 'Could not stop fail2ban')) as $act => $msgs) {
    $okr = run_case(array('module' => 'sec_fb_admin', 'method' => 'POST', 'token' => 'valid', 'get' => array('menu' => 'sec_fb_admin'),
        'post' => array($act => '1'), 'returns' => (object)array('TlaniaF2BService::runHelper' => 0)));
    check(assigned($okr, 'mb_title') === 'Message' && assigned($okr, 'mb_message') === $msgs[0],
        "$act: success is reported with a translatable «Message» title");
    $kor = run_case(array('module' => 'sec_fb_admin', 'method' => 'POST', 'token' => 'valid', 'get' => array('menu' => 'sec_fb_admin'),
        'post' => array($act => '1'), 'returns' => (object)array('TlaniaF2BService::runHelper' => 1)));
    check(assigned($kor, 'mb_title') === 'Error' && assigned($kor, 'mb_message') === $msgs[1],
        "$act: a failure of fb_client is reported as an error, not as success");
}

// ---- formulario: el nombre no se edita; la lista blanca no es obligatoria
$idx = (string)file_get_contents("$dir/index.php");
check(preg_match('/"name"\s*=>\s*array\((?:(?!"maxretry").)*"EDITABLE"\s*=>\s*"no"/s', $idx) === 1,
    'the jail name is not editable (EDITABLE no; the key had trailing spaces and was ignored)');
check(called($edit, 'paloForm::setEditMode') && called($bad, 'paloForm::setEditMode'),
    'the edit form uses paloForm edit mode, the only mode where EDITABLE no applies');
check(preg_match('/\{\$ignoreip\.LABEL\}:\s*<\/b>/', $tpl) === 1, 'the whitelist field is not marked as required');

echo $fails ? "\n$fails failed\n" : "\nall passed\n";
exit($fails ? 1 : 0);
