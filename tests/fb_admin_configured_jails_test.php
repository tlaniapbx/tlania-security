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
 * sec_fb_admin (SG-2): Fail2Ban › Administrador mostraba la fila «cyrus» como «Activada: Sí»
 * aunque fail2ban no tiene ningún jail de ese grupo (cyrus-imap no está en jail.d/tlania.conf).
 * La tabla jails trae los cinco grupos fijos del instalador; la página debe listar solo los
 * grupos con al menos un jail en el archivo (los que devuelve fb_client getjails). Si fb_client
 * falla, la lista sigue como antes: todas las filas de la tabla.
 *
 * Uso: php tests/fb_admin_configured_jails_test.php   (estado de salida 1 ante cualquier FAIL)
 */
require __DIR__.'/f2b_testlib.inc.php';

$CLASS = "$REPO/modules/sec_fb_admin/libs/TlaniaF2Bservice.class.php";

function _tr($s) { return $s; }

// sustituto de paloDB: la tabla jails tal como la deja el instalador
class FakeDB
{
    public $errMsg = '';
    public $connStatus = FALSE;
    public $rows;
    public $queries = array();
    function __construct($rows) { $this->rows = $rows; }
    function fetchTable($q, $assoc = FALSE, $params = array())
    {
        if (preg_match('/LIMIT/i', $q)) return array_slice($this->rows, (int)$params[1], (int)$params[0]);
        return $this->rows;
    }
    function getFirstRowQuery($q, $assoc = FALSE, $params = array()) { return array(count($this->rows)); }
    function genQuery($q, $params = array()) { $this->queries[] = array($q, $params); return TRUE; }
}

function row($id, $name) {
    return array('id' => "$id", 'name' => $name, 'maxretry' => '5', 'bantime' => '12', 'ignoreip' => '127.0.0.1 ::1', 'enabled' => '1');
}
function names($rows) { return array_map(function ($r) { return $r['name']; }, $rows); }

$ROWS = array(row(1, 'asterisk'), row(2, 'sshd'), row(3, 'postfix'), row(4, 'apache'), row(5, 'cyrus'));
// salida real de fb_client getjails en la beta.1: ningún jail del grupo cyrus
$GETJAILS = '';
foreach (array('asterisk', 'sshd', 'postfix', 'apache') as $g)
    $GETJAILS .= "$g\tenabled\ttrue\n$g\tmaxretry\t5\n$g\tbantime\t43200\n$g\tignoreip\t127.0.0.1 ::1\n";

$sb = new Sandbox('configured');
$helper = $sb->stub('tlania-helper');
$copy = $sb->helper($CLASS, array('/usr/bin/tlania-helper' => $helper));
ok(!is_null($copy), 'TlaniaF2Bservice.class.php exists');
if (!is_null($copy)) {
    require $copy;

    // Regla reparada: tras leer el archivo, la lista y el total omiten los grupos sin jails en fail2ban
    $sb->stubOutput('tlania-helper', $GETJAILS);
    $db = new FakeDB($ROWS);
    $svc = new TlaniaF2BService($db);
    $svc->syncFromJailFile();
    ok(names($svc->obtainJails(20, 0)) === array('asterisk', 'sshd', 'postfix', 'apache'),
        'the jail list omits the cyrus group that has no jail in fail2ban '.json_encode(names($svc->obtainJails(20, 0))));
    ok((int)$svc->obtainNumJails() === 4, 'the jail count matches the listed groups (got '.$svc->obtainNumJails().')');
    ok(names($svc->obtainJails(2, 3)) === array('apache'), 'paging works over the listed groups');
    ok(names($svc->obtainJails()) === array('asterisk', 'sshd', 'postfix', 'apache'), 'obtainJails() without paging omits it too');

    // Comportamiento previo: si fb_client falla no se sabe qué hay en el archivo y se listan todas las filas
    unlink("$sb->dir/bin/tlania-helper.out");
    $sb->stubExit('tlania-helper', 1);
    $db2 = new FakeDB($ROWS);
    $svc2 = new TlaniaF2BService($db2);
    ok($svc2->syncFromJailFile() === FALSE, 'syncFromJailFile still reports a fb_client failure');
    ok(names($svc2->obtainJails(20, 0)) === array('asterisk', 'sshd', 'postfix', 'apache', 'cyrus')
        && (int)$svc2->obtainNumJails() === 5, 'without the jail file every row of the jails table is listed, as before');
    $db3 = new FakeDB($ROWS);
    $svc3 = new TlaniaF2BService($db3);
    ok(count($svc3->obtainJails()) === 5, 'without syncFromJailFile every row is listed, as before');
}

finish();
