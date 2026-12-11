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
 * QA-002 y SEG-014: Auditoría (sec_accessaudit) muestra en español el tipo y el mensaje de cada evento.
 * El registro audit.log no cambia (fail2ban y otras herramientas leen el texto en inglés): la
 * traducción se hace al mostrar, con las cadenas de lang/es.lang. Con el catálogo en inglés la
 * salida queda idéntica a la línea registrada, y las líneas desconocidas se muestran tal cual.
 *
 * SEG-014: la columna «Fecha» muestra el mes con la abreviatura del idioma activo («dic 04»),
 * derivada de los nombres de mes del catálogo general (la misma regla que el campo de fecha del
 * framework); el registro y la salida en inglés («Dec 04») no cambian.
 *
 * REGRESIÓN-2: el mensaje «User … applied changes from …» del tipo PBX también se traduce.
 *
 * Uso: php tests/sec_accessaudit_spanish_test.php   (estado de salida 1 ante cualquier FAIL)
 */
$CATALOG = array();
function _tr($s) { global $CATALOG; return isset($CATALOG[$s]) ? $CATALOG[$s] : $s; }
require __DIR__.'/mod_bootstrap.inc.php';

function lang_catalog($l)
{
    global $ROOT;
    $arrLangModule = array();
    include "$ROOT/modules/sec_accessaudit/lang/$l.lang";
    return $arrLangModule;
}

// Nombres de mes del catálogo general del framework (lang/<idioma>.lang), que se mezcla con el
// del módulo en la interfaz
function month_catalog($l)
{
    if ($l !== 'es') return array();
    return array('January' => 'Enero', 'February' => 'Febrero', 'March' => 'Marzo', 'April' => 'Abril',
        'May' => 'May', 'May (month name)' => 'Mayo', 'June' => 'Junio', 'July' => 'Julio',
        'August' => 'Agosto', 'September' => 'Septiembre', 'October' => 'Octubre',
        'November' => 'Noviembre', 'December' => 'Diciembre');
}

$src = file_get_contents($ROOT.'/modules/sec_accessaudit/index.php');
$src = preg_replace('/^<\?php/', '', $src);
$src = preg_replace('/\?>\s*$/', '', $src);
eval($src);
check(function_exists('translateAuditEntry'), 'index.php defines translateAuditEntry()');
if (!function_exists('translateAuditEntry')) finish();

// Líneas tal como las escriben el framework y el módulo asterisk_cli/PBX (tipo, mensaje)
$cases = array(
    array('LOGIN', 'Web Interface login successful. Accepted password for admin from 10.0.0.5.',
          'Inicio de sesión', 'Inicio de sesión correcto en la interfaz web. Se aceptó la contraseña de admin desde 10.0.0.5.'),
    array('LOGIN', 'Web Interface login successful. Accepted password for admin from 10.0.0.5 using two factor authentication.',
          'Inicio de sesión', 'Inicio de sesión correcto en la interfaz web. Se aceptó la contraseña de admin desde 10.0.0.5 con autenticación de dos factores.'),
    array('LOGIN', 'Authentication Failure to Web Interface login. Failed two factore code for admin from 10.0.0.5.',
          'Inicio de sesión', 'Falló la autenticación en la interfaz web. Código de dos factores incorrecto de admin desde 10.0.0.5.'),
    array('LOGIN', 'Authentication Failure to Web Interface login. Invalid user pepe from 10.0.0.5.',
          'Inicio de sesión', 'Falló la autenticación en la interfaz web. El usuario pepe no existe; acceso desde 10.0.0.5.'),
    array('LOGIN', 'Authentication Failure to Web Interface login. Failed password for admin from 10.0.0.5.',
          'Inicio de sesión', 'Falló la autenticación en la interfaz web. Contraseña incorrecta de admin desde 10.0.0.5.'),
    array('LOGOUT', 'Web Interface logout successful. Accepted logout for admin from 10.0.0.5.',
          'Cierre de sesión', 'Cierre de sesión correcto en la interfaz web de admin desde 10.0.0.5.'),
    array('NAVIGATION', 'User admin visited "PBX >> Configuración PBX" from 10.0.0.5.',
          'Navegación', 'El usuario admin visitó «PBX >> Configuración PBX» desde 10.0.0.5.'),
    array('PBX', 'User admin performed an action [Added extension 100] from 10.0.0.5.',
          'PBX', 'El usuario admin realizó una acción [Added extension 100] desde 10.0.0.5.'),
    // REGRESIÓN-2: «Aplicar cambios» de la PBX (tlania_tlaniapbx_auth.php)
    array('PBX', 'User admin applied changes from 10.0.0.5.',
          'PBX', 'El usuario admin aplicó cambios desde 10.0.0.5.'),
    array('ASTCLI', "'core show version' from 10.0.0.5.",
          'Consola de Asterisk', "'core show version' desde 10.0.0.5."),
);

$CATALOG = array_merge(month_catalog('es'), lang_catalog('es'));
foreach ($cases as $c) {
    list($tipo, $linea) = translateAuditEntry($c[0], $c[1]);
    check($tipo === $c[2], "es: type {$c[0]} is shown as \"{$c[2]}\" (got \"$tipo\")");
    check($linea === $c[3], "es: \"{$c[1]}\" is shown in Spanish (got \"$linea\")");
}
// Línea desconocida y línea sin tipo: se muestran sin cambios
check(translateAuditEntry('OTHER', 'Something else from 1.2.3.4.') === array('OTHER', 'Something else from 1.2.3.4.'),
    'es: unknown type and message are shown unchanged');
check(translateAuditEntry('', '[Nov 15 10:00:01] free text') === array('', '[Nov 15 10:00:01] free text'),
    'es: lines without a type are shown unchanged');
// La traducción del mensaje depende del tipo: un texto de NAVIGATION con tipo LOGIN no se traduce
check(translateAuditEntry('LOGIN', 'User admin visited "X" from 1.2.3.4.')[1] === 'User admin visited "X" from 1.2.3.4.',
    'es: messages are only translated under their own type');

// Inglés: la salida es idéntica a lo registrado (comportamiento previo)
check(function_exists('translateAuditDate'), 'index.php defines translateAuditDate()');
if (function_exists('translateAuditDate')) {
    // SEG-014: fecha tal como la escribe audit.log («Mmm dd hh:mm:ss»)
    $dates = array('Dec 04 10:23:45' => 'dic 04 10:23:45', 'Jan 15 08:00:01' => 'ene 15 08:00:01',
        'Apr  1 00:00:00' => 'abr  1 00:00:00', 'May 30 23:59:59' => 'may 30 23:59:59',
        'Aug 09 12:00:00' => 'ago 09 12:00:00');
    foreach ($dates as $in => $out) {
        check(translateAuditDate($in) === $out, "es: date \"$in\" is shown as \"$out\" (got \"".translateAuditDate($in)."\")");
    }
    check(translateAuditDate('') === '', 'es: empty date stays empty');
    check(translateAuditDate('2026-12-04 10:23:45') === '2026-12-04 10:23:45', 'es: dates without a month name are shown unchanged');
}

// Inglés: la salida es idéntica a lo registrado (comportamiento previo)
$CATALOG = array_merge(month_catalog('en'), lang_catalog('en'));
foreach ($cases as $c) {
    check(translateAuditEntry($c[0], $c[1]) === array($c[0], $c[1]), "en: {$c[0]} line is shown exactly as logged");
}
if (function_exists('translateAuditDate')) {
    check(translateAuditDate('Dec 04 10:23:45') === 'Dec 04 10:23:45', 'en: date is shown exactly as logged');
}

finish();
