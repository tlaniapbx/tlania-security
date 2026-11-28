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
 * Helpers compartidos de las pruebas de fail2ban (f2b_*) y portknock (pk_*).
 *
 * Los helpers root llaman a rutas absolutas (/usr/sbin/nft, /usr/bin/fail2ban-client,
 * /var/www/db/...). Un Sandbox copia un helper en un directorio temporal con
 * esas rutas reemplazadas por stubs que registran su argv (y stdin), de modo que las
 * pruebas no necesitan root, red, acceso al kernel nft ni docker.
 *
 * TEST_REPO=<dir> ejecuta las pruebas contra otro checkout (RED sobre la base).
 */
error_reporting(E_ALL);
ini_set('display_errors', 'stderr');

$REPO = getenv('TEST_REPO') ? rtrim(getenv('TEST_REPO'), '/') : dirname(__DIR__);
$fails = 0;

$SCRATCH = rtrim(sys_get_temp_dir(), '/').'/security-f2b-test.'.bin2hex(random_bytes(6));
mkdir($SCRATCH, 0700);
register_shutdown_function(function () use ($SCRATCH) { rmTree($SCRATCH); });

function ok($cond, $desc)
{
    global $fails;
    if ($cond) {
        echo "PASS: $desc\n";
    } else {
        echo "FAIL: $desc\n";
        $fails++;
    }
}

function finish()
{
    global $fails;
    echo ($fails == 0) ? "ALL PASS\n" : "$fails FAILURE(S)\n";
    exit($fails == 0 ? 0 : 1);
}

function rmTree($path)
{
    if (is_link($path) || is_file($path)) { unlink($path); return; }
    if (!is_dir($path)) return;
    foreach (scandir($path) as $e) if ($e != '.' && $e != '..') rmTree("$path/$e");
    rmdir($path);
}

class Sandbox
{
    public $dir;
    public $log;

    function __construct($name)
    {
        global $SCRATCH;
        $this->dir = "$SCRATCH/$name";
        mkdir($this->dir, 0700, TRUE);
        mkdir("$this->dir/bin");
        $this->log = "$this->dir/calls.log";
        touch($this->log);
    }

    /* Binario stub: registra "name\0arg1\0arg2...\n" (y su stdin, ver
     * stdinOf()), imprime <name>.out, sale con <name>.rc. Con
     * $passthrough ejecuta luego los argumentos posteriores a "--" (runuser). */
    function stub($name, $passthrough = FALSE)
    {
        $path = "$this->dir/bin/$name";
        $q = function ($s) { return escapeshellarg($s); };
        $script = "#!/bin/bash\n".
            "{ printf '%s' ".$q($name)."; for a in \"\$@\"; do printf '\\0%s' \"\$a\"; done; printf '\\n'; } >> ".$q($this->log)."\n".
            "n=\$(wc -l < ".$q($this->log)."); cat > ".$q("$this->dir/stdin.")."\$n\n".
            "[ -f ".$q("$path.out")." ] && cat ".$q("$path.out")."\n";
        if ($passthrough) {
            $script .= "while [ \$# -gt 0 ] && [ \"\$1\" != \"--\" ]; do shift; done; shift\nexec \"\$@\"\n";
        } else {
            $script .= "[ -f ".$q("$path.rc")." ] && exit \$(cat ".$q("$path.rc").")\nexit 0\n";
        }
        file_put_contents($path, $script);
        chmod($path, 0755);
        return $path;
    }

    function stubOutput($name, $out) { file_put_contents("$this->dir/bin/$name.out", $out); }
    function stubExit($name, $rc) { file_put_contents("$this->dir/bin/$name.rc", "$rc"); }
    // stdin de la llamada número $i de calls() (desde 0)
    function stdinOf($i)
    {
        $f = "$this->dir/stdin.".($i + 1);
        return is_file($f) ? file_get_contents($f) : NULL;
    }

    // Copia un helper reemplazando rutas literales entre comillas ('...' => '...')
    function helper($src, array $replace)
    {
        if (!is_file($src)) return NULL;
        $code = file_get_contents($src);
        foreach ($replace as $from => $to) {
            // Nunca ejecutar un helper que llamaría al comando real (p. ej. una versión
            // antigua que usa la ruta dentro de una cadena de shell)
            if (strpos($code, "'$from'") === FALSE && strpos($code, $from) !== FALSE) {
                echo "INFO: ".basename($src)." uses $from in a form the test cannot stub; not run\n";
                return NULL;
            }
            $code = str_replace("'$from'", var_export($to, TRUE), $code);
        }
        $dst = "$this->dir/".basename($src);
        file_put_contents($dst, $code);
        chmod($dst, 0755);
        return $dst;
    }

    // Llamadas registradas: lista de arrays argv (argv[0] = nombre del stub)
    function calls()
    {
        $calls = array();
        foreach (file($this->log, FILE_IGNORE_NEW_LINES) as $line) $calls[] = explode("\0", $line);
        return $calls;
    }

    function reset()
    {
        file_put_contents($this->log, '');
        foreach (glob("$this->dir/stdin.*") as $f) unlink($f);
    }
}

// Ejecuta php <script> args...; devuelve array(estado de salida, stdout, stderr)
function runPhp($script, array $args, $stdin = NULL)
{
    if (is_null($script)) return array(255, '', 'missing script');
    $cmd = array_merge(array(PHP_BINARY, '-d', 'error_reporting=E_ALL', '-d', 'display_errors=stderr', $script), $args);
    $p = proc_open($cmd, array(0 => is_null($stdin) ? array('file', '/dev/null', 'r') : array('pipe', 'r'),
        1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes);
    if (!is_null($stdin)) { fwrite($pipes[0], $stdin); fclose($pipes[0]); }
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    return array(proc_close($p), $out, $err);
}

/* Lector mínimo de fail2ban (configparser de Python): [section], "key = value",
 * líneas de comentario '#'/';', líneas de continuación con sangría unidas con "\n". */
function parseF2bConf($file)
{
    if (!is_file($file)) return FALSE;
    $conf = array();
    $section = NULL;
    $key = NULL;
    foreach (file($file, FILE_IGNORE_NEW_LINES) as $line) {
        if (preg_match('/^\s*[#;]/', $line) || trim($line) === '') { $key = NULL; continue; }
        $regs = NULL;
        if (preg_match('/^\[([^\]]+)\]\s*$/', $line, $regs)) {
            $section = $regs[1];
            $conf[$section] = array();
            $key = NULL;
        } elseif (preg_match('/^\s+(\S.*)$/', $line, $regs) && !is_null($key)) {
            $conf[$section][$key] .= "\n".rtrim($regs[1]);
        } elseif (!is_null($section) && preg_match('/^([^=:\s]+)\s*[=:]\s*(.*)$/', $line, $regs)) {
            $key = $regs[1];
            $conf[$section][$key] = rtrim($regs[2]);
        }
    }
    return $conf;
}
