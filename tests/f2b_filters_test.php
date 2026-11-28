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
 * Filtros de fail2ban asterisk-ami y tlania-gui contra las líneas de log de ejemplo
 * guardadas dentro de cada filtro ("# MATCH: line" / "# NOMATCH: line", tomadas de
 * Asterisk 24.0.0 y del escritor de audit.log del framework).
 *
 * Con fail2ban-regex instalado, las muestras pasan por él; si no, el
 * failregex se comprueba con una emulación: interpolación %(name)s desde el
 * filtro, eliminación de fecha de fail2ban (la fecha entre corchetes pasa a "[]"), un
 * __prefix_line simplificado y <HOST> como dirección IPv4/IPv6.
 *
 * Uso: php tests/f2b_filters_test.php   (estado de salida 1 ante cualquier FAIL)
 */
require __DIR__.'/f2b_testlib.inc.php';

$FILTERS = array(
    'asterisk-ami'  => array('203.0.113.5', '2001:db8::5', '198.51.100.7'),
    'tlania-gui'   => array('203.0.113.9', '2001:db8::9', '198.51.100.9', '203.0.113.10'),
);

function samples($file, $kind)
{
    $r = array();
    foreach (file($file, FILE_IGNORE_NEW_LINES) as $line) {
        if (strpos($line, "# $kind: ") === 0) $r[] = substr($line, strlen("# $kind: "));
    }
    return $r;
}

// Host emulado capturado por el failregex de $file para $line, o NULL
function emulatedHost($file, $line)
{
    $conf = parseF2bConf($file);
    $def = $conf['Definition'];
    $def['__prefix_line'] = '(?:\[\])?\s*';
    $expand = function ($s) use (&$expand, $def) {
        return preg_replace_callback('/%\((\w+)\)s/', function ($m) use ($expand, $def) {
            return $expand($def[$m[1]]);
        }, $s);
    };
    $host = '(?P<host>(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:]+)';
    // fail2ban recorta la fecha coincidente de la línea, dejando sus corchetes
    $line = preg_replace('/^\[[^\]]+\]/', '[]', $line);
    foreach (explode("\n", $def['failregex']) as $re) {
        $re = str_replace('<HOST>', $host, $expand(trim($re)));
        $m = NULL;
        if (preg_match('/'.str_replace('/', '\/', $re).'/', $line, $m)) return $m['host'];
    }
    return NULL;
}

$regexBin = trim((string)shell_exec('command -v fail2ban-regex 2>/dev/null'));
echo ($regexBin !== '') ? "INFO: using $regexBin\n" : "INFO: fail2ban-regex not installed, emulating the failregex\n";

// fail2ban-regex resuelve "before = common.conf" junto al archivo del filtro: los filtros se
// copian a un directorio temporal con el common.conf del sistema (/etc/fail2ban/filter.d)
$f2bTmp = NULL;
if ($regexBin !== '') {
    $common = '/etc/fail2ban/filter.d/common.conf';
    if (!is_readable($common)) {
        echo "FAIL: fail2ban-regex installed but $common is missing\n";
        exit(1);
    }
    $f2bTmp = sys_get_temp_dir().'/f2b_filters_test.'.getmypid();
    if (!mkdir($f2bTmp, 0700) || !copy($common, "$f2bTmp/common.conf")) {
        echo "FAIL: cannot prepare $f2bTmp\n";
        exit(1);
    }
    register_shutdown_function(function () use ($f2bTmp) {
        array_map('unlink', glob("$f2bTmp/*"));
        rmdir($f2bTmp);
    });
}

foreach ($FILTERS as $name => $hosts) {
    $file = "$REPO/setup/etc/fail2ban/filter.d/$name.conf";
    $match = is_file($file) ? samples($file, 'MATCH') : array();
    $nomatch = is_file($file) ? samples($file, 'NOMATCH') : array();
    $regexFile = $file;
    if ($f2bTmp !== NULL && is_file($file)) {
        $regexFile = "$f2bTmp/$name.conf";
        copy($file, $regexFile);
    }
    ok(count($match) == count($hosts) && count($nomatch) > 0, "$name.conf carries its sample lines");
    foreach ($match as $i => $line) {
        if ($regexBin !== '') {
            $out = shell_exec(escapeshellarg($regexBin).' '.escapeshellarg($line).' '.escapeshellarg($regexFile).' 2>&1');
            ok(preg_match('/Lines: 1 lines, 0 ignored, 1 matched/', (string)$out), "$name matches: $line");
        } else {
            $h = emulatedHost($file, $line);
            ok(isset($hosts[$i]) && $h === $hosts[$i], "$name matches host ".(isset($hosts[$i]) ? $hosts[$i] : '?').": $line");
        }
    }
    foreach ($nomatch as $line) {
        if ($regexBin !== '') {
            $out = shell_exec(escapeshellarg($regexBin).' '.escapeshellarg($line).' '.escapeshellarg($regexFile).' 2>&1');
            ok(preg_match('/Lines: 1 lines, 0 ignored, 0 matched/', (string)$out), "$name ignores: $line");
        } else {
            ok(is_null(emulatedHost($file, $line)), "$name ignores: $line");
        }
    }
}

finish();
