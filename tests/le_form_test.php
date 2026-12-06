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
 * sec_letsencrypt: el formulario se puede usar aunque se entre a la interfaz por dirección IP.
 *  - new.tpl: el aviso "no acceda por IP" es solo informativo; el formulario (dominio, correo,
 *    botones) queda fuera de ese bloque {if} y no en su rama {else}.
 *  - le_prefill_domain(): el campo Dominio solo se rellena con un FQDN válido; un nombre de
 *    host corto como "tlania" deja el campo vacío.
 *
 * Ejecutar: php tests/le_form_test.php   (salida 1 ante cualquier fallo)
 */
error_reporting(E_ALL);
ini_set('display_errors', '1');

$ROOT = dirname(__DIR__);
$failures = 0;
$passes = 0;
function check($cond, $name)
{
    global $failures, $passes;
    if ($cond) { $passes++; echo "PASS: $name\n"; }
    else { $failures++; echo "FAIL: $name\n"; }
}

/* Devuelve [inicio, fin, ¿tiene {else} propio?] del bloque {if} que abre en $start. */
function tpl_if_block($tpl, $start)
{
    $depth = 0;
    $hasElse = FALSE;
    preg_match_all('/\{(\/?if\b|else\})/', $tpl, $m, PREG_OFFSET_CAPTURE, $start);
    foreach ($m[1] as $tok) {
        list($t, $pos) = $tok;
        if ($t === 'if') $depth++;
        elseif ($t === '/if') { $depth--; if ($depth === 0) return array($start, $pos, $hasElse); }
        elseif ($t === 'else}' && $depth === 1) $hasElse = TRUE;
    }
    return array($start, NULL, $hasElse);
}

$tpl = file_get_contents("$ROOT/modules/sec_letsencrypt/themes/default/new.tpl");
$open = strpos($tpl, "{if \$NO_HOSTNAME_NOTICE ne ''}");
check($open !== FALSE, 'new.tpl still shows the access-by-IP notice');
if ($open !== FALSE) {
    list(, $close, $hasElse) = tpl_if_block($tpl, $open);
    check($close !== NULL, 'the notice {if} block is closed');
    check(!$hasElse, 'the notice block has no {else}: the form does not depend on it');
    foreach (array('id="domain"', 'id="email"', 'id="btninstall"', 'id="btnrenew"') as $field) {
        $p = strpos($tpl, $field);
        check($p !== FALSE && $close !== NULL && $p > $close, "$field is rendered outside the notice block");
    }
}

require_once "$ROOT/modules/sec_letsencrypt/libs/letsencrypt.lib.php";
check(function_exists('le_prefill_domain'), 'le_prefill_domain() exists');
if (function_exists('le_prefill_domain')) {
    check(le_prefill_domain("tlania\n") === '', 'short host name "tlania": empty field');
    check(le_prefill_domain('') === '', 'empty host name: empty field');
    check(le_prefill_domain("PBX.Cliente.MX\n") === 'pbx.cliente.mx', 'valid FQDN: prefilled, trimmed and lowercased');
    check(le_prefill_domain('172.16.21.202') === '', 'IP address: empty field');
}

$index = file_get_contents("$ROOT/modules/sec_letsencrypt/index.php");
check(strpos($index, 'le_prefill_domain(') !== FALSE, 'index.php prefills the domain through le_prefill_domain()');

echo "\n$passes passed, $failures failed\n";
exit($failures ? 1 : 0);
