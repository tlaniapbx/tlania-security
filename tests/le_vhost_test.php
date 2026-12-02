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
 * sec_letsencrypt: el módulo lee el vhost SSL de Apache desde la capa de plataforma
 * (file.apache_ssl_vhost) en lugar de /etc/httpd/conf.d/ssl.conf, mediante le_ssl_vhost().
 * El stub web /var/www/html/libs/TlaniaPlatform.class.php se reemplaza aquí por la clase del
 * clon hermano ../tlania-config_helpers (o TLANIA_CONFIG_HELPERS), cargada primero.
 *
 * Ejecutar: php tests/le_vhost_test.php   (salida 1 ante cualquier fallo)
 */
error_reporting(E_ALL);
ini_set('display_errors', '1');
$warnings = array();
set_error_handler(function ($no, $str) use (&$warnings) { $warnings[] = $str; return TRUE; });

$ROOT = dirname(__DIR__);
$CFG = getenv('TLANIA_CONFIG_HELPERS') ?: dirname($ROOT).'/tlania-config_helpers';
$failures = 0;
$passes = 0;
function check($cond, $name)
{
    global $failures, $passes;
    if ($cond) { $passes++; echo "PASS: $name\n"; }
    else { $failures++; echo "FAIL: $name\n"; }
}
if (!is_file("$CFG/platform/TlaniaPlatform.class.php") || !is_file("$CFG/platform/platform.d/debian13.conf")) {
    echo "FAIL: the platform layer is not at $CFG (clone tlania-config_helpers next to this repository or set TLANIA_CONFIG_HELPERS)\n";
    exit(1);
}
require_once "$CFG/platform/TlaniaPlatform.class.php";
require_once "$ROOT/modules/sec_letsencrypt/libs/letsencrypt.lib.php";

check(function_exists('le_ssl_vhost'), 'le_ssl_vhost() exists');
if (function_exists('le_ssl_vhost')) {
    $GLOBALS['TLANIA_PLATFORM_FILE'] = "$CFG/platform/platform.d/debian13.conf";
    check(le_ssl_vhost() === '/etc/apache2/sites-available/tlania-ssl.conf', 'Debian data: the vhost of file.apache_ssl_vhost');
    $GLOBALS['TLANIA_PLATFORM'] = array('file.apache_ssl_vhost' => '/srv/test/ssl.conf');
    check(le_ssl_vhost() === '/srv/test/ssl.conf', 'the injected platform value wins');
    $GLOBALS['TLANIA_PLATFORM'] = array('file.apache_ssl_vhost' => '');
    check(le_ssl_vhost() === NULL, 'no platform value: NULL (the page still renders)');
    unset($GLOBALS['TLANIA_PLATFORM'], $GLOBALS['TLANIA_PLATFORM_FILE']);
}

// le_has_server_name(): se conserva el comportamiento anterior, y NULL (ningún vhost conocido) es "sin ServerName"
$tmp = sys_get_temp_dir().'/tlania-le-vhost-test-'.getmypid();
@mkdir($tmp, 0700);
file_put_contents("$tmp/with.conf", "<VirtualHost *:443>\n\tServerName pbx.example.com\n</VirtualHost>\n");
file_put_contents("$tmp/without.conf", "<VirtualHost *:443>\n#ServerName x.example.com\n</VirtualHost>\n");
check(le_has_server_name("$tmp/with.conf") === TRUE, 'an active ServerName is found');
check(le_has_server_name("$tmp/without.conf") === FALSE, 'a commented ServerName does not count');
check(le_has_server_name("$tmp/missing.conf") === FALSE, 'a missing file has no ServerName');
check(le_has_server_name(NULL) === FALSE, 'NULL has no ServerName');
foreach (array('with.conf', 'without.conf') as $f) unlink("$tmp/$f");
rmdir($tmp);

foreach (array('index.php', 'installcert.php') as $f) {
    $src = file_get_contents("$ROOT/modules/sec_letsencrypt/$f");
    check(strpos($src, '/etc/httpd') === FALSE && strpos($src, 'le_has_server_name(le_ssl_vhost())') !== FALSE,
        "$f checks ServerName in le_ssl_vhost(), not /etc/httpd/conf.d/ssl.conf");
}
check(count($warnings) == 0, 'no PHP warning or deprecation: '.implode(' | ', $warnings));

echo "\n$passes passed, $failures failed\n";
exit($failures ? 1 : 0);
