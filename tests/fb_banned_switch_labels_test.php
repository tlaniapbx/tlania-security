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
 * En la validación de beta.1 (segunda parte), la página de IP bloqueadas de Fail2Ban
 * (menu=sec_fb_banned) cargaba las mismas copias fb_allowed.js y remote.js, con interruptores de
 * etiqueta fija «On» en inglés. Ninguno de sus selectores (chkoldavailability, chkoldecho,
 * #SMTP_Server…) existe en esta página, que solo tiene la tabla de IP con casillas por fila y el
 * formulario de protocolos. Se quitan esos guiones muertos; la tabla, el desbloqueo y javascript.js no
 * cambian.
 *
 * Uso: php tests/fb_banned_switch_labels_test.php   (estado de salida 1 ante cualquier FAIL)
 */
$root = dirname(__DIR__);
$fails = 0;
function check($ok, $msg) { global $fails; echo ($ok ? 'PASS: ' : 'FAIL: ').$msg."\n"; if (!$ok) $fails++; }

$dir = "$root/modules/sec_fb_banned";
$php = (string)file_get_contents("$dir/index.php");
$tpl = (string)file_get_contents("$dir/themes/default/form.tpl");
$fixed = array();
$dead = array();
foreach (glob("$dir/themes/default/js/*.js") as $f) {
    if (basename($f) === 'onoff_switch.js') continue;   // el componente, no una página
    $js = (string)file_get_contents($f);
    if (preg_match('/label(On|Off):\s*"(On|Off)"/', $js)) $fixed[] = basename($f);
    preg_match_all('/input\[name=chkold([A-Za-z0-9_]+)\]/', $js, $m);
    foreach (array_unique($m[1]) as $field) {
        if (!preg_match('/"'.preg_quote($field, '/').'"\s*=>\s*array\(/', $php)
            && strpos($tpl, 'name="chkold'.$field.'"') === FALSE) $dead[] = basename($f).": chkold$field";
    }
}
check(count($fixed) === 0, 'no page script has a fixed English switch label'.($fixed ? ' ('.implode(', ', $fixed).')' : ''));
check(count($dead) === 0, 'every switch selector targets a field of this page'.($dead ? ' ('.implode(', ', $dead).')' : ''));

// Comportamiento previo
$main = (string)@file_get_contents("$dir/themes/default/js/javascript.js");
check(strpos($main, 'function hideField(opcion)') !== FALSE, 'previous behavior: javascript.js is kept');
// T17: la casilla la arma TlaniaF2BService::banCheckbox() (nombre = número de fila, valor = "JAIL IP";
// tests/f2b_module_test.php fija su HTML)
check(strpos($php, "\$arrTmp[0] = TlaniaF2BService::banCheckbox(\$value['id'], \$value['jail'], \$value['ip']);") !== FALSE,
    'previous behavior: each banned IP row keeps its checkbox named by row id');
check(strpos($php, '$oGrid->deleteList("Are you sure you wish to unban the selected IP addresses?","delete",_tr("Unban"));') !== FALSE,
    'previous behavior: the grid keeps the Unban action');

echo $fails ? "\n$fails check(s) failed\n" : "\nall checks passed\n";
exit($fails ? 1 : 0);
