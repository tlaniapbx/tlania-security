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
 * SG-B: Tlania ya no instala cyrus (IMAP), pero el grupo «cyrus» seguía en los grupos fijos de
 * Fail2Ban: setup/installer.php lo creaba en la tabla jails de una instalación nueva y
 * TlaniaF2BService::$jailGroups lo daba por grupo válido (creaTablaSiNoExiste, F2BUpdateJails).
 * Los grupos son los que tienen jails en jail.d/tlania.conf: asterisk, sshd, postfix y apache.
 *
 * Uso: php tests/fb_jail_groups_test.php   (estado de salida 1 ante cualquier FAIL)
 */
require __DIR__.'/f2b_testlib.inc.php';

$CLASS = "$REPO/modules/sec_fb_admin/libs/TlaniaF2Bservice.class.php";
$GROUPS = array('asterisk', 'sshd', 'postfix', 'apache');

function _tr($s) { return $s; }

// sustituto de paloDB: sin tabla jails, registra las consultas
class FakeDB
{
    public $errMsg = '';
    public $connStatus = FALSE;
    public $queries = array();
    function fetchTable($q, $assoc = FALSE, $params = array()) { return array(); }
    function getFirstRowQuery($q, $assoc = FALSE, $params = array()) { return array(0); }
    function genQuery($q, $params = array()) { $this->queries[] = array($q, $params); return TRUE; }
}

$sb = new Sandbox('groups');
$helper = $sb->stub('tlania-helper');
$copy = $sb->helper($CLASS, array('/usr/bin/tlania-helper' => $helper));
ok(!is_null($copy), 'TlaniaF2Bservice.class.php exists');
if (!is_null($copy)) {
    require $copy;
    ok(TlaniaF2BService::$jailGroups === $GROUPS,
        'TlaniaF2BService::$jailGroups lists only the groups with jails '.json_encode(TlaniaF2BService::$jailGroups));

    // la tabla que crea el módulo cuando falta: una fila por grupo, con los mismos valores de fábrica
    $db = new FakeDB();
    $svc = new TlaniaF2BService($db);
    $svc->creaTablaSiNoExiste();
    $inserted = array();
    foreach ($db->queries as $q)
        if (stripos($q[0], 'INSERT INTO jails') === 0) $inserted[] = $q[1][0];
    ok($inserted === $GROUPS, 'creaTablaSiNoExiste() creates one row per jail group, without cyrus '.json_encode($inserted));
    ok(count($db->queries) === 5 && strpos($db->queries[1][0], "VALUES (?,5,12,'127.0.0.1 ::1',1)") !== FALSE,
        'creaTablaSiNoExiste() keeps the factory values (maxretry 5, bantime 12 h, ignoreip 127.0.0.1 ::1, enabled)');
}

// installer.php: la lista de grupos con que se llena la tabla jails de una instalación nueva
$src = file_get_contents("$REPO/setup/installer.php");
ok(preg_match('/foreach \(array\(([^)]*)\) as \$jail\)/', $src, $m) === 1, 'installer.php fills the jails table from a fixed group list');
$list = isset($m[1]) ? array_map(function ($s) { return trim($s, " '\""); }, explode(',', $m[1])) : array();
ok($list === $GROUPS, 'installer.php creates only the groups with jails '.json_encode($list));

// fb_client (root): grupos de $JAIL_GROUPS, los mismos que la interfaz web
$fb = file_get_contents("$REPO/setup/usr/share/tlania/privileged/fb_client");
ok(preg_match('/^\$JAIL_GROUPS = array\((.*?)^\);/ms', $fb, $m) === 1, 'fb_client defines $JAIL_GROUPS');
preg_match_all("/^\s*'([a-z0-9-]+)'\s*=>/m", isset($m[1]) ? $m[1] : '', $k);
ok($k[1] === $GROUPS, 'fb_client $JAIL_GROUPS has only the groups with jails '.json_encode($k[1]));
ok(stripos($fb, 'cyrus') === FALSE, 'fb_client does not mention cyrus');

finish();
