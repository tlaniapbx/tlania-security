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
 * SEG-019 (validación de beta.1): la página de Fail2Ban (menu=sec_fb_admin) cargaba fb_allowed.js y
 * remote.js, copiados de otros módulos, con interruptores de etiqueta fija «On» en inglés. Ninguno de sus
 * selectores (chkoldavailability, chkoldecho, #SMTP_Server…) existe en esta página: el único campo de
 * casilla es «Habilitado» de la jaula (chkoldenabled), que se dibuja como casilla normal. Se quitan esos
 * guiones muertos; el filtro de la lista blanca, la casilla de la jaula y el botón que sigue el estado real
 * del servicio (isActive) no cambian.
 *
 * Uso: php tests/fb_admin_switch_labels_test.php   (estado de salida 1 ante cualquier FAIL)
 */
$root = dirname(__DIR__);
$fails = 0;
function check($ok, $msg) { global $fails; echo ($ok ? 'PASS: ' : 'FAIL: ').$msg."\n"; if (!$ok) $fails++; }

$dir = "$root/modules/sec_fb_admin";
$php = (string)file_get_contents("$dir/index.php");
$jsFiles = glob("$dir/themes/default/js/*.js");
$fixed = array();
$dead = array();
foreach ($jsFiles as $f) {
    if (basename($f) === 'onoff_switch.js') continue;   // el componente, no una página
    $js = (string)file_get_contents($f);
    if (preg_match('/label(On|Off):\s*"(On|Off)"/', $js)) $fixed[] = basename($f);
    preg_match_all('/input\[name=chkold([A-Za-z0-9_]+)\]/', $js, $m);
    foreach (array_unique($m[1]) as $field) {
        if (!preg_match('/"'.preg_quote($field, '/').'"\s*=>\s*array\(/', $php)) $dead[] = basename($f).": chkold$field";
    }
}
check(count($fixed) === 0, 'no page script has a fixed English switch label'.($fixed ? ' ('.implode(', ', $fixed).')' : ''));
check(count($dead) === 0, 'every switch selector targets a field of this page'.($dead ? ' ('.implode(', ', $dead).')' : ''));

// Comportamiento previo
$main = (string)@file_get_contents("$dir/themes/default/js/javascript.js");
check(strpos($main, '$("#ignoreipfield").on(\'keydown\'') !== FALSE, 'previous behavior: javascript.js keeps the whitelist key filter');
check(preg_match('/"enabled"\s*=>\s*array\(.*?"INPUT_TYPE"\s*=>\s*"CHECKBOX"/s', $php) === 1, 'previous behavior: the jail «Enabled» field stays a checkbox');
check(substr_count($php, "if(\$result['enabled'] == '1') {\n            \$_POST['enabled'] = 'on';") === 2,
    'previous behavior: the jail checkbox follows the stored jail state (edit and view)');
check(preg_match('/if \(\$iJails->isActive\(\)\) \{\s*\$oGrid->customAction\("stop",_tr\("Disable fail2ban"\)\);\s*\} else \{\s*\$oGrid->customAction\("start",_tr\("Enable fail2ban"\)\);/', $php) === 1,
    'previous behavior: the start/stop action follows the real service state');

echo $fails ? "\n$fails check(s) failed\n" : "\nall checks passed\n";
exit($fails ? 1 : 0);
