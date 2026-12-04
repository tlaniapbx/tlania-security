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
 * QA-016: los interruptores de Configuraciones Avanzadas (sec_advanced_settings) decían «ON/OFF» en inglés
 * (etiquetas fijas en el JavaScript). index.php pasa las etiquetas traducidas en dos campos ocultos sin nombre
 * y el JavaScript las lee; en español «Sí» y «No», en inglés siguen «On» y «Off», y sin los campos el
 * interruptor conserva «On» y «Off».
 *
 * Uso: php tests/sec_onoff_labels_test.php   (estado de salida 1 ante cualquier FAIL)
 */
$root = dirname(__DIR__);
$fails = 0;
function check($ok, $msg) { global $fails; echo ($ok ? 'PASS: ' : 'FAIL: ').$msg."\n"; if (!$ok) $fails++; }
function lang($path) { $arrLangModule = array(); include $path; return $arrLangModule; }

$dir = "$root/modules/sec_advanced_settings";
$es = lang("$dir/lang/es.lang");
$en = lang("$dir/lang/en.lang");
check(($es['Switch on'] ?? '') === 'Sí' && ($es['Switch off'] ?? '') === 'No', 'es.lang: switch labels are «Sí» and «No»');
check(($en['Switch on'] ?? '') === 'On' && ($en['Switch off'] ?? '') === 'Off', 'en.lang: switch labels stay «On» and «Off»');
$php = (string)file_get_contents("$dir/index.php");
check(preg_match('/assign\("LBL_SWITCH_ON", htmlspecialchars\(_tr\("Switch on"\)/', $php)
    && preg_match('/assign\("LBL_SWITCH_OFF", htmlspecialchars\(_tr\("Switch off"\)/', $php),
    'index.php passes the translated labels to the template');
$tpl = (string)file_get_contents("$dir/themes/default/form.tpl");
check(strpos($tpl, '<input type="hidden" id="LBL_SWITCH_ON" value="{$LBL_SWITCH_ON}" />') !== FALSE
    && strpos($tpl, '<input type="hidden" id="LBL_SWITCH_OFF" value="{$LBL_SWITCH_OFF}" />') !== FALSE,
    'form.tpl carries the labels in hidden fields without a name (not submitted)');
$js = (string)file_get_contents("$dir/themes/default/js/javascript.js");
check(!preg_match('/label(On|Off):\s*"(On|Off)"/', $js), 'javascript.js: no fixed English labels');
check(strpos($js, "labelOn:\t$('#LBL_SWITCH_ON').val() || 'On',") !== FALSE
    && strpos($js, "labelOff:\t$('#LBL_SWITCH_OFF').val() || 'Off',") !== FALSE,
    'javascript.js: labels read from the page, «On»/«Off» when missing');

echo $fails ? "\n$fails check(s) failed\n" : "\nall checks passed\n";
exit($fails ? 1 : 0);
