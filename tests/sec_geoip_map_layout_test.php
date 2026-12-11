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
 * NUEVA-1: el mapa GeoIP (sec_geoip_map) se dibujaba pero no se veía. El fondo de estrellas y
 * #chartdiv tenían position:absolute (top:135px) directamente dentro de div.neo-module-content;
 * el tema tania3 hace esa tarjeta position:relative con overflow:hidden, así que, sin contenido en
 * flujo, la tarjeta medía 0 px de alto y recortaba el mapa (temas claro y oscuro).
 * El módulo ahora envuelve el fondo y el mapa en div.tlania-geomap, un bloque en flujo y relativo
 * cuya altura fija resize(); las capas absolutas se colocan dentro de él desde top:0.
 *
 * Uso: php tests/sec_geoip_map_layout_test.php   (estado de salida 1 ante cualquier FAIL)
 */
error_reporting(E_ALL);
$root = dirname(__DIR__);
$fails = 0;
function check($cond, $msg) {
    global $fails;
    echo ($cond ? 'PASS' : 'FAIL').": $msg\n";
    if (!$cond) $fails++;
}
function read($path) { return is_file($path) ? (string)file_get_contents($path) : ''; }

$theme = "$root/modules/sec_geoip_map/themes/default";
$tpl = read("$theme/map.tpl");
$css = read("$theme/css/geo.css");
$js  = read("$theme/js/javascript.js");

// map.tpl: las estrellas, el centelleo y el mapa están dentro del contenedor en flujo
$p = strpos($tpl, "<div class='tlania-geomap'>");
check($p !== FALSE, 'map.tpl: the map is wrapped in div.tlania-geomap');
$end = ($p === FALSE) ? FALSE : strpos($tpl, '</div><!-- tlania-geomap -->', $p);
check($end !== FALSE, 'map.tpl: div.tlania-geomap is closed after the map');
if ($p !== FALSE && $end !== FALSE) {
    $inner = substr($tpl, $p, $end - $p);
    foreach (array("<div class='stars'></div>", "<div class='twinkling'></div>", '<div id="chartdiv"') as $el) {
        check(strpos($inner, $el) !== FALSE, "map.tpl: $el is inside div.tlania-geomap");
    }
}
// El aviso de base GeoIP ausente (SEG-006) sigue fuera del mapa, en flujo, antes de él
$w = strpos($tpl, "class='geoip-unavailable'");
check($w !== FALSE && $p !== FALSE && $w < $p, 'map.tpl: the missing GeoIP database notice stays above the map');

// geo.css: el contenedor es relativo y ocupa espacio; las capas no se desplazan 135 px
check(preg_match('/\.tlania-geomap\s*\{[^}]*position:\s*relative;[^}]*\}/s', $css) === 1,
    'geo.css: div.tlania-geomap is position:relative (the layers are placed inside it)');
check(preg_match('/\.tlania-geomap\s*\{[^}]*min-height:\s*\d+px;[^}]*\}/s', $css) === 1,
    'geo.css: div.tlania-geomap has a minimum height, so the card never collapses to 0 px');
check(strpos($css, 'top:135px') === FALSE && preg_match('/\.stars, \.twinkling, \.chart\s*\{[^}]*top:\s*0;/s', $css) === 1,
    'geo.css: stars, twinkling and the map start at the top of div.tlania-geomap');
// Comportamiento previo: el mapa sigue sobre el campo de estrellas
check(strpos($css, '#chartdiv.chart {') !== FALSE, 'geo.css: the map still stays absolute over the star field');

// javascript.js: resize() da la altura al contenedor y el mapa la ocupa completa
check(preg_match('/function resize\(\) \{[^}]*\$\(\'\.tlania-geomap\'\)[^}]*\.height\(wh\)/s', $js) === 1,
    'javascript.js: resize() sets the height of div.tlania-geomap');
check(preg_match('/function resize\(\) \{.*?chart\.updateSize\(\)/s', $js) === 1,
    'javascript.js: resize() still redraws the map at the new size');

exit($fails > 0 ? 1 : 0);
