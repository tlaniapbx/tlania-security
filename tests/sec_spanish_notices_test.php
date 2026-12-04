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
 * Textos en español de Definir Puertos, GeoIP KEY y Mapa GeoIP (prueba de la interfaz web):
 *  SEG-004  la confirmación de borrado de puertos que paloSantoGrid::deleteList pasa por _tr() tiene traducción
 *           (la clave terminaba en ".?" y no coincidía con la de los archivos de idioma); GeoIP KEY sin erratas
 *           ("aqui", "obteber") ni texto en inglés; la confirmación de desbloqueo de IP de sec_fb_banned tiene traducción
 *           (su clave terminaba en ".?" y no existía en ningún archivo de idioma) y las demás confirmaciones de los
 *           módulos sec_* están en español con signos de interrogación de apertura y cierre.
 *  SEG-006  sin datos GeoLite2 el Mapa GeoIP explica que faltan los datos de MaxMind y enlaza a GeoIP KEY.
 *
 * Uso: php tests/sec_spanish_notices_test.php   (estado de salida 1 ante cualquier FAIL)
 */
$root = dirname(__DIR__);
$fails = 0;
function check($ok, $msg) { global $fails; echo ($ok ? 'PASS: ' : 'FAIL: ').$msg."\n"; if (!$ok) $fails++; }
function lang($path) { $arrLangModule = array(); include $path; return $arrLangModule; }

// SEG-004: confirmación de borrado de puertos
$index = (string)file_get_contents("$root/modules/sec_ports/index.php");
check(preg_match('/deleteList\("([^"]+)"/', $index, $m) === 1, 'sec_ports/index.php: deleteList has a confirmation message');
$confirm = isset($m[1]) ? $m[1] : '';
$es = lang("$root/modules/sec_ports/lang/es.lang");
check(isset($es[$confirm]) && $es[$confirm] === '¿Está seguro de que desea eliminar los puertos seleccionados?',
    "sec_ports es.lang: \"$confirm\" is translated to Spanish");
foreach (array('en', 'br', 'fa', 'fr', 'ru', 'uk') as $l) {
    $tr = lang("$root/modules/sec_ports/lang/$l.lang");
    check(isset($tr[$confirm]), "sec_ports $l.lang: the confirmation keeps its translation");
}

// SEG-004: GeoIP KEY
$es = lang("$root/modules/sec_geoip_key/lang/es.lang");
$text = implode("\n", $es);
check(!preg_match('/\baqui\b|obteber|License Key|\bKey\b/u', $text), 'sec_geoip_key es.lang: no typos ("aqui", "obteber") nor English words');
check(isset($es['key']) && $es['key'] === 'Clave de licencia obtenida en maxmind.com', 'sec_geoip_key es.lang: "key" label in Spanish');
check(isset($es['maxmind signup']) && $es['maxmind signup'] === 'Puede registrarse aquí para obtener una clave de licencia gratuita',
    'sec_geoip_key es.lang: "maxmind signup" without typos');
check(isset($es['updated']) && $es['updated'] === 'Clave actualizada', 'sec_geoip_key es.lang: "updated" in Spanish');

// SEG-004: confirmación de desbloqueo de IP (sec_fb_banned)
$fbIndex = (string)file_get_contents("$root/modules/sec_fb_banned/index.php");
check(preg_match('/deleteList\("([^"]+)"/', $fbIndex, $m) === 1, 'sec_fb_banned/index.php: deleteList has a confirmation message');
$confirm = isset($m[1]) ? $m[1] : '';
check(substr($confirm, -2) !== '.?', 'sec_fb_banned/index.php: the confirmation key does not end in ".?"');
$es = lang("$root/modules/sec_fb_banned/lang/es.lang");
$en = lang("$root/modules/sec_fb_banned/lang/en.lang");
check(isset($es[$confirm]) && $es[$confirm] === '¿Seguro que desea desbloquear las direcciones marcadas?',
    "sec_fb_banned es.lang: \"$confirm\" is translated to Spanish");
check(isset($en[$confirm]), 'sec_fb_banned en.lang: the confirmation has its English text');
check(isset($es['Country']) && $es['Country'] === 'País', 'sec_fb_banned es.lang: "Country" column in Spanish');
check(isset($es['Unban']) && $es['Unban'] === 'Desbloquear', 'sec_fb_banned es.lang: the "Unban" button keeps its translation');

// SEG-004: el resto de las confirmaciones de los módulos sec_* (deleteList y confirmSubmit)
$sources = array_merge(glob("$root/modules/sec_*/index.php"), glob("$root/modules/sec_*/themes/default/js/javascript.js"));
$found = 0;
foreach ($sources as $src) {
    $module = basename(strpos($src, '/themes/') !== FALSE ? dirname(dirname(dirname(dirname($src)))) : dirname($src));
    $code = (string)file_get_contents($src);
    preg_match_all('/(?:deleteList\(\s*(?:_tr\()?|confirmSubmit\(_tr\()([\'"])(Are you sure[^\'"]*)\1/', $code, $mm);
    $es = lang("$root/modules/$module/lang/es.lang");
    foreach ($mm[2] as $key) {
        $found++;
        $t = isset($es[$key]) ? $es[$key] : NULL;
        check($t !== NULL && preg_match('/^¿.+\?$/u', $t) === 1 && strpos($t, "'") === FALSE,
            "$module es.lang: \"$key\" is in Spanish with opening and closing question marks");
    }
}
check($found >= 7, "sec_* modules: all confirmations were found ($found)");

// SEG-006: aviso del Mapa GeoIP sin datos GeoLite2
$geoIndex = (string)file_get_contents("$root/modules/sec_geoip_map/index.php");
$tpl = (string)file_get_contents("$root/modules/sec_geoip_map/themes/default/map.tpl");
$hintKey = 'To download the MaxMind GeoLite2 country data, save your free MaxMind license key in Security > Firewall > GeoIP KEY.';
$linkKey = 'Open GeoIP KEY';
check(strpos($geoIndex, "_tr('$hintKey')") !== FALSE && strpos($geoIndex, "_tr('$linkKey')") !== FALSE,
    'sec_geoip_map/index.php: the missing data notice says where to set the key');
check(strpos($geoIndex, "tlaniaGeoIPMap::geoipAvailable()") !== FALSE, 'sec_geoip_map/index.php: the notice depends on the GeoIP data check');
check(preg_match('/<a href="index\.php\?menu=sec_geoip_key"[^>]*>\{\$GEOIP_KEY_LINK\|escape:\'html\'\}<\/a>/', $tpl) === 1,
    'map.tpl: the notice links to GeoIP KEY');
check(strpos($tpl, "{\$GEOIP_UNAVAILABLE|escape:'html'}") !== FALSE && strpos($tpl, "{\$GEOIP_KEY_HINT|escape:'html'}") !== FALSE,
    'map.tpl: the notice texts are escaped');
$es = lang("$root/modules/sec_geoip_map/lang/es.lang");
$en = lang("$root/modules/sec_geoip_map/lang/en.lang");
check(isset($es[$hintKey]) && $es[$hintKey] === 'Para descargar los datos de países GeoLite2 de MaxMind, guarde su clave de licencia gratuita de MaxMind en Seguridad > Cortafuegos > GeoIP KEY.',
    'sec_geoip_map es.lang: the notice explains the MaxMind GeoLite2 data and where to set the key');
check(isset($es[$linkKey]) && $es[$linkKey] === 'Abrir GeoIP KEY', 'sec_geoip_map es.lang: link text in Spanish');
check(isset($en[$hintKey]) && isset($en[$linkKey]), 'sec_geoip_map en.lang: the notice has its English text');
$old = 'GeoIP data not installed: country rules are not applied until the GeoLite2 country data is available';
check(isset($es[$old]) && strpos($geoIndex, "_tr('$old')") !== FALSE, 'sec_geoip_map: the previous "data not installed" notice is kept');

exit($fails ? 1 : 0);
