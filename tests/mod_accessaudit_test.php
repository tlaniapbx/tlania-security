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
 * sec_accessaudit sin el paquete reports: la clase se carga, informa un
 * mensaje claro y la página nunca llega a un fatal "class not found".
 * Con un parser presente, las líneas de log se analizan y el resaltado de búsqueda se
 * HTML-escaped.
 * Ejecutar: php tests/mod_accessaudit_test.php   (salida 1 ante cualquier fallo)
 */
require __DIR__.'/mod_bootstrap.inc.php';

// No hay modules/asterisk_log en este árbol: falta LogParser_Full
$threw = FALSE;
try {
    require_once 'modules/sec_accessaudit/libs/paloSantoAccessAudit.class.php';
    $a = new paloSantoAccessaudit();
} catch (Throwable $e) { $threw = $e->getMessage(); }
check($threw === FALSE, 'class loads and constructs without LogParser_Full'.($threw ? ": $threw" : ''));
check(isset($a) && is_null($a->astLog), 'astLog is NULL without the parser');
check(isset($a) && $a->errMsg === 'The audit log viewer needs the Asterisk log module (tlania-reports package), which is not installed',
    'missing parser reports a clear message');
check(isset($a) && $a->ObtainNumAccessLogs('2026-01-01') === array(0) && $a->ObtainAccessLogs(100, 0, '2026-01-01') === array(),
    'queries degrade to empty results');

// Con un parser: un LogParser_Full falso alimentado desde un array de líneas
if (TRUE) {   // condicional: se declara solo tras las comprobaciones de parser ausente
class LogParser_Full
{
    public $lines; public $i = 0;
    function __construct($dir = '', $name = '') { $this->lines = $GLOBALS['FAKE_LOG']; }
    function listarFechas() { return array('2026-11-15'); }
    function numeroBytesMensajesFecha($f) { return 1000; }
    function posicionarMensaje($f, $off) { $this->i = 0; }
    function obtenerPosicionMensaje() { return array('2026-11-15', $this->i * 10); }
    function siguienteMensaje() { return isset($this->lines[$this->i]) ? $this->lines[$this->i++] : NULL; }
}
}
$GLOBALS['FAKE_LOG'] = array(
    '[Nov 15 10:00:01] LOGIN admin: Web Interface login successful. Accepted request from 10.0.0.5.',
    '[Nov 15 10:00:09] LOGOUT admin: Web Interface logout successful.',
);
$b = new paloSantoAccessaudit();
check(is_object($b->astLog), 'parser is used when available');
$rows = $b->ObtainAccessLogs(1000, 0, '2026-11-15');
check(count($rows) == 2 && $rows[0]['tipo'] === 'LOGIN' && $rows[0]['origen'] === 'admin', 'log lines are parsed');

$src = file_get_contents($ROOT.'/modules/sec_accessaudit/index.php');
$src = preg_replace('/^<\?php/', '', $src);
$src = preg_replace('/\?>\s*$/', '', $src);
eval($src);
$out = formatLogEntry('login from <b>x</b>', '<script>');
check(strpos($out, '<script>') === FALSE, 'search highlight is escaped');
$out = formatLogEntry('user <b> logged', '<b>');
check(strpos($out, '<span style="background:#ffff00;">&lt;b&gt;</span>') !== FALSE, 'highlight matches the escaped text');

finish();
