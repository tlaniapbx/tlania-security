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
 * fwconfig sin firewalld (Debian 13 no incluye firewalld): fw_firewalld_active()
 * conserva su comportamiento e informa "not active" sin ningún error cuando la unidad no
 * existe, de modo que --load/--boot continúan con las reglas de Tlania. systemctl es un stub; no se necesita root.
 * (fw_nft_test.php permanece idéntico byte por byte: este archivo solo fija la comprobación de firewalld.)
 *
 * Ejecutar: php tests/fw_firewalld_absent_test.php   (salida 1 ante cualquier fallo)
 */
error_reporting(E_ALL);
ini_set('display_errors', '1');
set_error_handler(function ($no, $str, $file, $line) {
    if (!(error_reporting() & $no)) return FALSE;
    throw new ErrorException($str, 0, $no, $file, $line);
});
$ROOT = dirname(__DIR__);
$FWCONFIG = getenv('FW_TEST_FWCONFIG') ?: "$ROOT/setup/usr/share/tlania/privileged/fwconfig";
$failures = 0;
$passes = 0;
function check($cond, $name)
{
    global $failures, $passes;
    if ($cond) { $passes++; echo "PASS: $name\n"; }
    else { $failures++; echo "FAIL: $name\n"; }
}

$tmp = rtrim(sys_get_temp_dir(), '/').'/tlania-fw-firewalld-test-'.getmypid();
@mkdir($tmp, 0700, TRUE);
// stub de systemctl: registra argv, termina con $SC_RC e imprime $SC_ERR en stderr
file_put_contents("$tmp/systemctl", "#!/bin/sh\nprintf '%s\\n' \"\$*\" >> \"\$SC_LOG\"\n".
    "[ -n \"\$SC_ERR\" ] && printf '%s\\n' \"\$SC_ERR\" >&2\nexit \${SC_RC:-0}\n");
chmod("$tmp/systemctl", 0755);
putenv("SC_LOG=$tmp/systemctl.log");

ob_start();
require_once $FWCONFIG;
ob_end_clean();
check(function_exists('fw_firewalld_active') && function_exists('fw_firewalld_fallback'), 'fwconfig loads in library mode');
$GLOBALS['TLANIA_PRIV_PATHS'] = array('systemctl' => "$tmp/systemctl", 'nft' => "$tmp/no-nft");
$GLOBALS['FW_STDERR'] = fopen('php://memory', 'w+');

foreach (array(
    array(4, 'Unit firewalld.service could not be found.', FALSE, 'unit does not exist (Debian 13)'),
    array(3, '', FALSE, 'installed and inactive'),
    array(0, '', TRUE, 'active'),
) as $c) {
    list($rc, $err, $active, $what) = $c;
    putenv("SC_RC=$rc"); putenv("SC_ERR=$err");
    @unlink("$tmp/systemctl.log");
    check(fw_firewalld_active() === $active, "firewalld $what: fw_firewalld_active() is ".var_export($active, TRUE));
    check(trim((string)@file_get_contents("$tmp/systemctl.log")) === 'is-active --quiet firewalld.service',
        "firewalld $what: one call, systemctl is-active --quiet firewalld.service");
}
putenv('SC_RC=4'); putenv('SC_ERR=Unit firewalld.service could not be found.');
@unlink("$tmp/systemctl.log");
check(fw_firewalld_fallback(FALSE) === NULL && fw_firewalld_fallback(TRUE) === NULL,
    'no firewalld unit: no fallback, --load/--boot go on with the Tlania rules');
rewind($GLOBALS['FW_STDERR']);
check(stream_get_contents($GLOBALS['FW_STDERR']) === '', 'no firewalld unit: nothing written to stderr');

foreach (array('systemctl', 'systemctl.log') as $f) @unlink("$tmp/$f");
@rmdir($tmp);
echo "\n$passes passed, $failures failed\n";
exit($failures ? 1 : 0);
