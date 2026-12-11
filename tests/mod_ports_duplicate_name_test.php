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
 * sec_ports (C-14): «Definir Puertos» guardaba un puerto con un nombre que ya existía
 * (dos «SSH» en la lista). Un nombre repetido, sin distinguir mayúsculas, ahora se
 * rechaza con un aviso y no se guarda nada; un nombre nuevo y la edición de un puerto
 * que conserva su propio nombre siguen funcionando como antes.
 * Ejecutar: php tests/mod_ports_duplicate_name_test.php   (salida 1 ante cualquier fallo)
 */
require __DIR__.'/mod_bootstrap.inc.php';
require_once 'modules/sec_ports/libs/paloSantoFirewallInput.class.php';
require_once 'modules/sec_ports/libs/paloSantoPortService.class.php';

class C14Smarty {
    var $vars = array();
    function assign($k, $v = NULL) { $this->vars[$k] = $v; }
}
class paloForm {
    var $arrErroresValidacion = array();
    function __construct($smarty, $fields) {}
    function validateForm($post) { return TRUE; }
}
function c14_view() { return 'FORM'; }
function c14_report() { return 'REPORT'; }

// Solo se necesita savePuerto(): tomarlo del código fuente del módulo
$src = file_get_contents($ROOT.'/modules/sec_ports/index.php');
check(preg_match('/\nfunction savePuerto\(.*?\n}\n/s', $src, $m) === 1, 'savePuerto found in sec_ports/index.php');
check(preg_match('/\nfunction createFieldFormNew\(.*?\n}\n/s', $src, $f) === 1, 'createFieldFormNew found in sec_ports/index.php');
eval(str_replace(array('NewViewPuerto(', 'reportPuertos('), array('c14_view(', 'c14_report('), $m[0].$f[0]));

$db = new FakePaloDB();
$db->exec("CREATE TABLE port (id INTEGER PRIMARY KEY, name TEXT, protocol TEXT, details TEXT, comment TEXT)");
$db->exec("CREATE TABLE filter (id INTEGER PRIMARY KEY, protocol TEXT, sport TEXT, dport TEXT, icmp_type TEXT, number_ip TEXT, activated INTEGER)");
$db->exec("CREATE TABLE tmp_execute (exec_in_sys INTEGER)");
$db->exec("INSERT INTO port VALUES (5, 'SSH', 'TCP', '22', '22'), (6, 'HTTP', 'TCP', '80', '80')");

function save_port(array $post)
{
    global $db;
    $smarty = new C14Smarty();
    $_POST = $post + array('save' => 'Save', 'port2' => '', 'type' => '', 'code' => '', 'protocol_number' => '', 'comment' => '');
    $ret = savePuerto($smarty, 'sec_ports', '', $db, array());
    return array($ret, $smarty->vars);
}
function count_name($name)
{
    global $db;
    return (int)$db->getFirstRowQuery('SELECT COUNT(*) FROM port WHERE name = ?', FALSE, array($name))[0];
}

// 1. nombre repetido: aviso y nada guardado
list($ret, $vars) = save_port(array('mode' => 'new', 'name' => 'SSH', 'protocol' => 'TCP', 'port' => '2222'));
check($ret === 'FORM' && ($vars['mb_title'] ?? '') === 'Validation Error', 'duplicate name: form shown again with a validation error');
check(strpos($vars['mb_message'] ?? '', 'A port with this name is already defined') !== FALSE, 'duplicate name: message says the name already exists');
check(count_name('SSH') === 1 && (int)$db->getFirstRowQuery("SELECT COUNT(*) FROM port WHERE details = '2222'")[0] === 0, 'duplicate name: no port saved');

// 2. mismo nombre con otras mayúsculas
list($ret, $vars) = save_port(array('mode' => 'new', 'name' => 'ssh', 'protocol' => 'TCP', 'port' => '2222'));
check($ret === 'FORM' && (int)$db->getFirstRowQuery("SELECT COUNT(*) FROM port WHERE details = '2222'")[0] === 0, 'duplicate name ignoring case: rejected');

// 3. editar otro puerto para ponerle un nombre existente
list($ret, $vars) = save_port(array('mode' => 'edit', 'idtemp' => '6', 'name' => 'SSH', 'protocol' => 'TCP', 'port' => '80'));
check($ret === 'FORM' && count_name('HTTP') === 1, 'renaming another port to an existing name: rejected');

// 4. comportamiento previo: un nombre nuevo se guarda
list($ret, $vars) = save_port(array('mode' => 'new', 'name' => 'SSH-ALT', 'protocol' => 'TCP', 'port' => '2223'));
check($ret === 'REPORT' && ($vars['mb_message'] ?? '') === 'Save correctly' && count_name('SSH-ALT') === 1, 'new unique name: saved');

// 5. comportamiento previo: editar un puerto conservando su propio nombre
list($ret, $vars) = save_port(array('mode' => 'edit', 'idtemp' => '5', 'name' => 'SSH', 'protocol' => 'TCP', 'port' => '2200'));
check($ret === 'REPORT' && $db->getFirstRowQuery('SELECT details FROM port WHERE id = 5')[0] === '2200', 'editing a port that keeps its own name: saved');

finish();
