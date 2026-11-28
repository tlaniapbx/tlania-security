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
 * sec_fb_admin TlaniaF2BService: constructor de PHP 8, validación de whitelist y
 * el argv de fb_client enviado mediante tlania-helper cuando se guarda un jail.
 *
 * Uso: php tests/f2b_module_test.php   (estado de salida 1 ante cualquier FAIL)
 */
require __DIR__.'/f2b_testlib.inc.php';

$CLASS = "$REPO/modules/sec_fb_admin/libs/TlaniaF2Bservice.class.php";

function _tr($s) { return $s; }

// sustituto de paloDB: fetchTable devuelve la tabla jails
class FakeDB
{
    public $errMsg = '';
    public $connStatus = FALSE;
    public $rows;
    function __construct($rows) { $this->rows = $rows; }
    public $queries = array();
    function fetchTable($q, $assoc = FALSE, $params = array()) { return $this->rows; }
    function genQuery($q, $params = array()) { $this->queries[] = array($q, $params); return TRUE; }
}

$sb = new Sandbox('module');
$helper = $sb->stub('tlania-helper');
$copy = $sb->helper($CLASS, array('/usr/bin/tlania-helper' => $helper));
ok(!is_null($copy), 'TlaniaF2Bservice.class.php exists');
$code = (string)@file_get_contents($CLASS);
ok(!preg_match('/function\s+TlaniaF2BService\s*\(/i', $code) && strpos($code, 'function __construct') !== FALSE,
    'constructor is __construct (PHP4 constructor removed)');
ok(strpos($code, '${') === FALSE, 'no ${} string embeds');
ok(!preg_match('/\b(exec|system|shell_exec|passthru|fopen)\s*\(/', $code), 'no shell execution and no direct jail file write');

if (!is_null($copy)) {
    require $copy;
    ok(TlaniaF2BService::normalizeIgnoreIp(" 127.0.0.1,10.0.0.0/8\n2001:db8::/32 ") === '127.0.0.1 10.0.0.0/8 2001:db8::/32',
        'whitelist normalized to single spaces');
    ok(TlaniaF2BService::normalizeIgnoreIp('') === '', 'empty whitelist accepted');
    foreach (array('1.2.3.4 evil.example.com', '10.0.0.0/33', "1.2.3.4\n[sshd]", '1.2.3.4;id') as $bad) {
        ok(is_null(TlaniaF2BService::normalizeIgnoreIp($bad)), 'whitelist rejected: '.str_replace("\n", '\n', $bad));
    }

    $db = new FakeDB(array(
        array('id' => '1', 'name' => 'asterisk', 'maxretry' => '5', 'bantime' => '12', 'ignoreip' => '127.0.0.1 10.0.0.0/8', 'enabled' => '1'),
        array('id' => '2', 'name' => 'sshd', 'maxretry' => '3', 'bantime' => '1', 'ignoreip' => '127.0.0.1', 'enabled' => '0'),
        array('id' => '3', 'name' => 'evil; id', 'maxretry' => '3', 'bantime' => '1', 'ignoreip' => '', 'enabled' => '1'),
        array('id' => '4', 'name' => 'postfix', 'maxretry' => '3', 'bantime' => '1', 'ignoreip' => '1.2.3.4;id', 'enabled' => '1'),
    ));
    $svc = new TlaniaF2BService($db);
    ok($svc->F2BUpdateJails($db, '1') === TRUE, 'F2BUpdateJails succeeds');
    ok($sb->calls() === array(array('tlania-helper', 'fb_client', 'setjail', 'asterisk', '--enabled=1',
        '--maxretry=5', '--bantime=43200', '--ignoreip=127.0.0.1 10.0.0.0/8')),
        'saving jail 1 runs only fb_client setjail asterisk with hours converted to seconds (argv)');
    $sb->reset();
    $svc->F2BUpdateJails($db);
    $names = array_map(function ($c) { return $c[3]; }, $sb->calls());
    ok($names === array('asterisk', 'sshd', 'postfix'), 'unknown jail names in the database are never sent');
    $calls = $sb->calls();
    ok(isset($calls[2][7]) && $calls[2][7] === '--ignoreip=127.0.0.1 ::1', 'invalid stored ignoreip falls back to the default "127.0.0.1 ::1"');
    $empty = new FakeDB(array());
    $svc2 = new TlaniaF2BService($empty);
    $svc2->creaTablaSiNoExiste();
    $ins = array_values(array_filter($empty->queries, function ($q) { return strpos($q[0], 'INSERT') === 0; }));
    ok(count($ins) == 5 && strpos($ins[0][0], "'127.0.0.1 ::1'") !== FALSE, 'default jails created with ignoreip "127.0.0.1 ::1"');
    $sb->reset();
    $sb->stubExit('tlania-helper', 1);
    ok($svc->isActive() === FALSE && $sb->calls() === array(array('tlania-helper', 'fb_client', 'isactive')),
        'isActive() asks fb_client isactive and reports a stopped service');
}

finish();
