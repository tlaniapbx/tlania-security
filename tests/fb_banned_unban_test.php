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
 * T17 (recorrido de Fail2Ban desde la web): IPs Bloqueadas lista los bloqueos de todos los jails
 * conocidos con una sola llamada (TlaniaF2BService::banned(), fb_client banned; antes faltaban
 * roundcube-auth y casi todos los apache-*) y Desbloquear quita solo los pares jail+IP marcados
 * que siguen bloqueados (TlaniaF2BService::selectedBans()), nunca por número de fila. El módulo
 * corre en su propio proceso (tests/mod_csrf_runner.inc.php) con el backend reemplazado por
 * objetos nulos que registran.
 *
 * Uso: php tests/fb_banned_unban_test.php   (estado de salida 1 ante cualquier FAIL)
 */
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
function count_calls(array $r, $name) { return count(array_keys($r['calls'], $name, TRUE)); }
function assigned(array $r, $key) { return isset($r['assigns'][$key]) ? $r['assigns'][$key] : NULL; }

$BANNED = array(array('jail' => 'sshd', 'ip' => '198.51.100.23'), array('jail' => 'roundcube-auth', 'ip' => '203.0.113.50'));

$list = run_case(array('module' => 'sec_fb_banned', 'method' => 'GET', 'token' => 'none',
    'get' => array('menu' => 'sec_fb_banned'), 'post' => array(),
    'returns' => (object)array('paloSantoGrid::calculateOffset' => 0, 'TlaniaF2BService::banned' => $BANNED)));
check(count_calls($list, 'TlaniaF2BService::banned') == 1 && empty($list['fatal']),
    'the list of banned addresses comes from one TlaniaF2BService::banned() call (fb_client banned)'
    .(empty($list['fatal']) ? '' : " (fatal: {$list['fatal']})"));

$post = array('delete' => 'Desbloquear', '1' => 'roundcube-auth 203.0.113.50');
$del = run_case(array('module' => 'sec_fb_banned', 'method' => 'POST', 'token' => 'valid', 'get' => array('menu' => 'sec_fb_banned'),
    'post' => $post, 'returns' => (object)array('paloSantoGrid::calculateOffset' => 0, 'TlaniaF2BService::banned' => $BANNED,
        'TlaniaF2BService::selectedBans' => array($BANNED[1]), 'TlaniaF2BService::unban' => 0)));
check(called($del, 'TlaniaF2BService::selectedBans') && count_calls($del, 'TlaniaF2BService::unban') == 1
    && assigned($del, 'mb_message') === 'Unbanned correctly',
    'Unban removes each checked pair still banned and reports «Desbloqueado correctamente»');

$fail = run_case(array('module' => 'sec_fb_banned', 'method' => 'POST', 'token' => 'valid', 'get' => array('menu' => 'sec_fb_banned'),
    'post' => $post, 'returns' => (object)array('paloSantoGrid::calculateOffset' => 0, 'TlaniaF2BService::banned' => $BANNED,
        'TlaniaF2BService::selectedBans' => array($BANNED[1]), 'TlaniaF2BService::unban' => 1)));
check(assigned($fail, 'mb_title') === 'ERROR' && assigned($fail, 'mb_message') === 'Could not unban: roundcube-auth 203.0.113.50',
    'a failed unban names the jail and address');

$noTok = run_case(array('module' => 'sec_fb_banned', 'method' => 'POST', 'token' => 'none', 'get' => array('menu' => 'sec_fb_banned'),
    'post' => $post, 'returns' => (object)array('paloSantoGrid::calculateOffset' => 0, 'TlaniaF2BService::banned' => $BANNED,
        'TlaniaF2BService::selectedBans' => array($BANNED[1]), 'TlaniaF2BService::unban' => 0)));
check(!called($noTok, 'TlaniaF2BService::unban'), 'Unban without the session token unbans nothing');

echo $fails ? "\n$fails failed\n" : "\nall passed\n";
exit($fails ? 1 : 0);
