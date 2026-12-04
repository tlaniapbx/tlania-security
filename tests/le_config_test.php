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
 * sec_letsencrypt: su configs/default.conf.php venía copiado del módulo Meet (module_name 'meet' y la base
 * /var/www/db/meet.db). Tlania Meet se retiró de esta versión (EXT-001) y este módulo no usa ninguna base:
 * la configuración debe nombrar al propio módulo y no apuntar a meet.db.
 *
 * Uso: php tests/le_config_test.php   (termina con 1 ante cualquier FAIL)
 */
error_reporting(E_ALL);

$top = dirname(__DIR__);
$fails = 0;
function check($name, $ok)
{
    global $fails;
    echo ($ok ? 'ok' : 'FAIL').": $name\n";
    if (!$ok) $fails++;
}

$arrConf = array('tlania_dbdir' => '/var/www/db');
$arrConfModule = array();
include "$top/modules/sec_letsencrypt/configs/default.conf.php";
check("sec_letsencrypt config names its own module", ($arrConfModule['module_name'] ?? NULL) === 'sec_letsencrypt');
check("sec_letsencrypt config keeps the themes templates directory", ($arrConfModule['templates_dir'] ?? NULL) === 'themes');
check("sec_letsencrypt config points at no database (no meet.db)", ($arrConfModule['dsn_conn_database'] ?? NULL) === '');
$hits = trim((string)shell_exec('grep -rl "meet\\.db" '.escapeshellarg("$top/modules/sec_letsencrypt").' 2>/dev/null'));
check("no sec_letsencrypt file mentions meet.db", $hits === '');

echo $fails ? "$fails FAIL\n" : "PASS\n";
exit($fails ? 1 : 0);
