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
 * Los títulos del menú de GeoIP se muestran en español: «GeoIP KEY» debe verse como «Clave de GeoIP».
 * El menú traduce la descripción de menu.xml con el langmenu/es.lang del módulo, así que también se
 * traducen las instalaciones existentes (la base de menús conserva la descripción en inglés como clave).
 *
 * Uso: php tests/menu_titles_es_test.php   (termina con 1 ante cualquier FAIL)
 */
error_reporting(E_ALL);
$root = dirname(__DIR__);
$fail = 0;
function check($cond, $msg) {
    global $fail;
    echo ($cond ? 'PASS: ' : 'FAIL: ') . $msg . "\n";
    if (!$cond) { $fail = 1; }
}
function menu_es($file) {
    $arrLangMenu = array();
    if (is_file($file)) { include $file; }
    return $arrLangMenu;
}

$menu = file_get_contents("$root/menu.xml");
check(preg_match('/menuid="sec_geoip_key"\s+desc="([^"]*)"/', $menu, $m) === 1, 'menu.xml declara sec_geoip_key');
$desc = isset($m[1]) ? $m[1] : '';

$es = menu_es("$root/modules/sec_geoip_key/langmenu/es.lang");
check(isset($es[$desc]) && $es[$desc] === 'Clave de GeoIP', 'langmenu/es.lang traduce el título del menú a «Clave de GeoIP»');

$arrLangModule = array();
$f = "$root/modules/sec_geoip_key/lang/es.lang";
if (is_file($f)) { include $f; }
check(isset($arrLangModule[$desc]) && $arrLangModule[$desc] === 'Clave de GeoIP', 'lang/es.lang usa «Clave de GeoIP» como título de la página');

/* el título hermano ya traducido sigue igual */
$map = menu_es("$root/modules/sec_geoip_map/langmenu/es.lang");
check(isset($map['GeoIP Map']) && $map['GeoIP Map'] === 'Mapa GeoIP', 'el título «GeoIP Map» conserva su traducción');

exit($fail);
