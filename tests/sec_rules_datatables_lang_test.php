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
 * NUEVA-3: en Reglas del cortafuegos (sec_rules) la tabla GeoIP vacía mostraba el texto por omisión
 * de DataTables en inglés, «No data available in table». Las dos tablas de la página (#rulestable y
 * #geoiptable) reciben ahora la opción language con los textos de DataTables pasados por _tr(), y el
 * catálogo lang/es.lang los trae en español. El archivo de DataTables (código de terceros) no cambia.
 *
 * Uso: php tests/sec_rules_datatables_lang_test.php   (estado de salida 1 ante cualquier FAIL)
 */
error_reporting(E_ALL);
$root = dirname(__DIR__);
$fails = 0;
function check($cond, $msg) {
    global $fails;
    echo ($cond ? 'PASS' : 'FAIL').": $msg\n";
    if (!$cond) $fails++;
}
function catalog($root, $l) {
    $arrLangModule = array();
    include "$root/modules/sec_rules/lang/$l.lang";
    return $arrLangModule;
}

$js = (string)@file_get_contents("$root/modules/sec_rules/themes/default/js/javascript.js");

// Cada tabla de la página usa los textos traducidos
foreach (array('rulestable', 'geoiptable') as $t) {
    $p = strpos($js, "$('#$t').DataTable( {");
    check($p !== FALSE, "javascript.js: #$t is still a DataTable");
    if ($p === FALSE) continue;
    $q = strpos($js, "\n    } );", $p);
    $init = substr($js, $p, $q === FALSE ? 0 : $q - $p);
    check(strpos($init, 'language: dtLanguage()') !== FALSE, "javascript.js: #$t gets its texts from dtLanguage()");
}

// dtLanguage() traduce los textos de DataTables que se ven en una tabla vacía o cargando
$texts = array('emptyTable' => 'No data available in table', 'zeroRecords' => 'No matching records found',
    'loadingRecords' => 'Loading...', 'processing' => 'Processing...');
check(preg_match('/function dtLanguage\(\) \{(.*?)\n\}/s', $js, $m) === 1, 'javascript.js: defines dtLanguage()');
$body = isset($m[1]) ? $m[1] : '';
foreach ($texts as $opt => $en) {
    check(strpos($body, "$opt: _tr('$en')") !== FALSE, "javascript.js: dtLanguage() sets $opt to _tr('$en')");
}

// Catálogo: español en es.lang; en.lang deja el texto original de DataTables
$es = catalog($root, 'es');
$en = catalog($root, 'en');
foreach ($texts as $opt => $txt) {
    check(isset($es[$txt]) && $es[$txt] !== '' && $es[$txt] !== $txt, "es.lang: \"$txt\" is translated");
    check(!isset($en[$txt]) || $en[$txt] === $txt, "en.lang: \"$txt\" stays as in DataTables");
}
check(isset($es['No data available in table']) && $es['No data available in table'] === 'No hay reglas registradas.',
    'es.lang: the empty table says «No hay reglas registradas.»');

exit($fails > 0 ? 1 : 0);
