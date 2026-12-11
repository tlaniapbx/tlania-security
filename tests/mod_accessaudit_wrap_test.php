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
 * Seguridad › Auditoría: cada mensaje iba dentro de un <pre> sin ajuste de línea, así que la
 * columna Mensaje forzaba una tabla de unos 1330 px dentro de una tarjeta de unos 1050 px a
 * 1366×900 y el texto se cortaba a la derecha (validación beta.1, MX-4 / H F-05).
 * Reglas:
 *   - El <pre> de cada mensaje ajusta las líneas largas (white-space: pre-wrap) y puede partir
 *     una palabra o dirección sin espacios (overflow-wrap: anywhere), para que la tabla quepa.
 *   - Las palabras se parten por los espacios (word-break: normal), no letra por letra como hace
 *     el estilo de <pre> de Bootstrap (word-break: break-all).
 *   - Comportamiento previo: el texto se escapa y el resaltado de búsqueda se sigue aplicando
 *     sobre el texto escapado; los saltos de línea del mensaje se conservan.
 * Ejecutar: php tests/mod_accessaudit_wrap_test.php   (salida 1 ante cualquier fallo)
 */
require __DIR__.'/mod_bootstrap.inc.php';

$src = file_get_contents($ROOT.'/modules/sec_accessaudit/index.php');
$src = preg_replace('/^<\?php/', '', $src);
$src = preg_replace('/\?>\s*$/', '', $src);
eval($src);

$long = 'Inicio de sesión correcto en la interfaz web. Se aceptó la contraseña de admin desde 192.0.2.10.';
$out = formatLogEntry($long, NULL);
$pre = preg_match('/^<pre\b([^>]*)>/', $out, $m) ? $m[1] : NULL;
check(!is_null($pre), 'the message is still wrapped in a <pre> element');
check(!is_null($pre) && preg_match('/white-space\s*:\s*pre-wrap/', $pre) === 1,
    'long messages wrap inside the cell (white-space: pre-wrap)');
check(!is_null($pre) && preg_match('/overflow-wrap\s*:\s*anywhere/', $pre) === 1,
    'a long word or address without spaces can break (overflow-wrap: anywhere)');
check(!is_null($pre) && preg_match('/word-break\s*:\s*normal/', $pre) === 1,
    'words break at spaces, not letter by letter (word-break: normal)');

// Comportamiento previo
$out = formatLogEntry('login from <b>x</b>', '<script>');
check(strpos($out, '<script>') === FALSE && strpos($out, '&lt;b&gt;x&lt;/b&gt;') !== FALSE, 'the message is still escaped');
$out = formatLogEntry('user <b> logged', '<b>');
check(strpos($out, '<span style="background:#ffff00;">&lt;b&gt;</span>') !== FALSE, 'search highlight still matches the escaped text');
$out = formatLogEntry("line one\nline two", NULL);
check(strpos($out, "line one\nline two") !== FALSE, 'line breaks in the message are kept');

finish();
