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
/*
 * T3-47: en Cortafuegos › Nueva regla, el protocolo GeoIP listaba continentes y países en inglés
 * (Africa, Algeria…): createFieldForm() de sec_rules mostraba tal cual los nombres de countries.db.
 * Esta prueba comprueba:
 *  (a) createFieldForm() arma las opciones con secRulesGeoipOptions() y el traductor _tr;
 *  (b) lang/es.lang de sec_rules traduce cada continente y cada país de countries.db (los mismos
 *      que crea setup/db/install/countries/1_schema.sql), sin traducciones vacías;
 *  (c) con es.lang: «Africa» se muestra «África», «Algeria» «Argelia», «Germany» «Alemania», los
 *      países quedan ordenados por el nombre en español y los valores siguen siendo los códigos;
 *  (d) se conserva lo anterior con la interfaz en inglés (traductor identidad): mismos códigos,
 *      mismos nombres en inglés y mismo orden alfabético.
 * Uso: php tests/sec_rules_geoip_names_es_test.php   (termina con 1 ante cualquier FAIL)
 */
error_reporting(E_ALL);
$fails = 0;
function check($name, $ok, $detail = '')
{
    global $fails;
    echo ($ok ? 'PASS' : 'FAIL').": $name".($ok || $detail === '' ? '' : " -- $detail")."\n";
    if (!$ok) $fails++;
}

$top = dirname(__DIR__);
$lib = "$top/modules/sec_rules/libs/secRulesGeoipNames.lib.php";

/* (a) */
$index = file_get_contents("$top/modules/sec_rules/index.php");
check('createFieldForm() builds the GeoIP options with secRulesGeoipOptions() and _tr',
    preg_match('/secRulesGeoipOptions\(\s*\$arrCountries\s*,\s*\$arrContinents\s*,\s*\'_tr\'\s*\)/', $index) === 1);
check('index.php loads the GeoIP names library',
    strpos($index, 'modules/sec_rules/libs/secRulesGeoipNames.lib.php') !== false);
check('GeoIP names library exists', is_readable($lib));
if (!is_readable($lib)) { echo "RESULT: $fails failed\n"; exit(1); }
require_once $lib;

/* filas de countries.db tal como las crea el esquema de instalación */
$sql = file_get_contents("$top/setup/db/install/countries/1_schema.sql");
preg_match_all("/INSERT INTO \"continents\" VALUES\('([A-Z]{2})','((?:[^']|'')*)'\)/", $sql, $mc, PREG_SET_ORDER);
preg_match_all("/INSERT INTO \"countries\" VALUES\(\d+,'([A-Z0-9]{2})','((?:[^']|'')*)','(?:[^']|'')*','[^']*',\d+,'([A-Z]{2})'/", $sql, $mp, PREG_SET_ORDER);
$continents = array(); $contName = array();
foreach ($mc as $r) { $n = str_replace("''", "'", $r[2]); $continents[] = array('code' => $r[1], 'name' => $n); $contName[$r[1]] = $n; }
$countries = array();
foreach ($mp as $r) { $countries[] = array('continent' => $contName[$r[3]], 'code' => $r[1], 'country' => str_replace("''", "'", $r[2]), 'cc' => $r[3]); }
check('schema rows parsed', count($continents) === 7 && count($countries) > 200, count($continents).'/'.count($countries));
// mismo orden que la consulta: ORDER BY continent_code, countries.name
usort($countries, function ($a, $b) { return strcmp($a['cc'], $b['cc']) ?: strcmp($a['country'], $b['country']); });

/* (b) */
$arrLangModule = array();
include "$top/modules/sec_rules/lang/es.lang";
$es = $arrLangModule;
$missing = array();
foreach (array_merge(array_column($continents, 'name'), array_column($countries, 'country')) as $n) {
    if (!isset($es[$n]) || trim($es[$n]) === '') $missing[] = $n;
}
check('es.lang translates every continent and country of countries.db', empty($missing),
    count($missing).' missing: '.implode(', ', array_slice($missing, 0, 10)));

/* (c) */
$trEs = function ($s) use ($es) { return isset($es[$s]) ? $es[$s] : $s; };
list($paises, $conts) = secRulesGeoipOptions($countries, $continents, $trEs);
check('continent Africa is shown as «África»', ($conts['AF'] ?? null) === 'África', var_export($conts['AF'] ?? null, true));
check('country Algeria is shown as «Argelia» under «África»', ($paises['África']['DZ'] ?? null) === 'Argelia');
check('country Germany is shown as «Alemania» under «Europa»', ($paises['Europa']['DE'] ?? null) === 'Alemania');
check('country Mexico is shown as «México» under «América del Norte»', ($paises['América del Norte']['MX'] ?? null) === 'México');
$codesEs = array(); foreach ($paises as $l) $codesEs = array_merge($codesEs, array_keys($l));
sort($codesEs);
$codesDb = array_column($countries, 'code'); sort($codesDb);
check('option values are still the country codes', $codesEs === $codesDb);
check('continent option values are still the continent codes', array_keys($conts) === array_column($continents, 'code'));
$eu = array_values($paises['Europa'] ?? array());
$sorted = $eu; usort($sorted, function ($a, $b) { return strcmp(secRulesGeoipSortKey($a), secRulesGeoipSortKey($b)); });
check('countries are sorted by their Spanish name', $eu === $sorted && array_search('Alemania', $eu) < array_search('Austria', $eu));

/* (d) */
list($paisesEn, $contsEn) = secRulesGeoipOptions($countries, $continents, function ($s) { return $s; });
$before = array(); foreach ($countries as $r) $before[$r['continent']][$r['code']] = $r['country'];
$contsBefore = array(); foreach ($continents as $r) $contsBefore[$r['code']] = $r['name'];
check('English UI: same continents as before', $contsEn === $contsBefore);
$ascii = function ($l) { return array_filter($l, function ($n) { return preg_match('/^[A-Za-z ,.()\'-]+$/', $n); }); };
$sameOrder = true;
foreach ($before as $c => $l) {
    if (!isset($paisesEn[$c]) || ($paisesEn[$c] != $l)) { $sameOrder = false; break; }
    if (array_keys($ascii($paisesEn[$c])) !== array_keys($ascii($l))) { $sameOrder = false; break; }
}
check('English UI: same countries, names and alphabetical order as before', $sameOrder);

echo $fails === 0 ? "RESULT: all passed\n" : "RESULT: $fails failed\n";
exit($fails === 0 ? 0 : 1);
