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
 * Bootstrap compartido de las pruebas de módulos (tests/mod_*_test.php).
 *  - E_ALL con cada notice/deprecation convertido en fallo
 *  - stubs del framework (_tr, getParameter, paloNetwork) en un directorio temporal
 *  - FakePaloDB: la interfaz paloDB sobre un PDO SQLite en memoria
 *  - stub del runner de helper que registra el argv de tlania-helper
 * Los archivos temporales viven en sys_get_temp_dir(), fuera del repositorio.
 */
error_reporting(E_ALL);
ini_set('display_errors', '1');
set_error_handler(function ($no, $str, $file, $line) {
    if (!(error_reporting() & $no)) return FALSE;   // suprimido con @
    throw new ErrorException($str, 0, $no, $file, $line);
});

$ROOT = dirname(__DIR__);
$failures = 0;
$passes = 0;

function check($cond, $name)
{
    global $failures, $passes;
    if ($cond) { $passes++; echo "PASS: $name\n"; }
    else { $failures++; echo "FAIL: $name\n"; }
}

function finish()
{
    global $failures, $passes;
    echo "\n$passes passed, $failures failed\n";
    exit($failures ? 1 : 0);
}

// Directorio temporal con stubs del framework resolubles como "libs/..." mediante include_path
$MOD_TMP = rtrim(sys_get_temp_dir(), '/').'/tlania-sec-modtest-'.getmypid();
@mkdir("$MOD_TMP/libs", 0700, TRUE);
file_put_contents("$MOD_TMP/libs/paloSantoNetwork.class.php", <<<'PHP'
<?php
class paloNetwork {
    function obtener_interfases_red() { return array('eth0' => array('Name' => 'eth0')); }
}
PHP
);
set_include_path($ROOT.PATH_SEPARATOR.$MOD_TMP.PATH_SEPARATOR.get_include_path());
register_shutdown_function(function () use ($MOD_TMP) {
    @unlink("$MOD_TMP/libs/paloSantoNetwork.class.php");
    @rmdir("$MOD_TMP/libs");
    @rmdir($MOD_TMP);
});

if (!function_exists('_tr')) {
    function _tr($s) { return $s; }
}
if (!function_exists('getParameter')) {
    function getParameter($p)
    {
        if (isset($_POST[$p])) return $_POST[$p];
        if (isset($_GET[$p])) return $_GET[$p];
        return NULL;
    }
}

/** Equivalente de paloDB sobre SQLite (mismas convenciones de retorno que paloDB). */
class FakePaloDB
{
    public $conn;
    public $errMsg = '';
    public $connStatus = FALSE;
    public $queries = array();

    function __construct()
    {
        $this->conn = new PDO('sqlite::memory:');
        $this->conn->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    }

    private function _run($query, $param)
    {
        $this->queries[] = array($query, $param);
        try {
            $st = $this->conn->prepare($query);
            $st->execute(is_array($param) ? array_values($param) : array());
            $this->errMsg = '';
            return $st;
        } catch (PDOException $e) {
            $this->errMsg = $e->getMessage();
            return FALSE;
        }
    }

    function genQuery($query, $param = NULL)
    {
        return $this->_run($query, $param) !== FALSE;
    }

    function genExec($query, $param = NULL)
    {
        return $this->genQuery($query, $param);
    }

    function fetchTable($query, $arr_colnames = FALSE, $param = NULL)
    {
        $st = $this->_run($query, $param);
        if ($st === FALSE) return FALSE;
        return $st->fetchAll($arr_colnames ? PDO::FETCH_ASSOC : PDO::FETCH_NUM);
    }

    function getFirstRowQuery($query, $arr_colnames = FALSE, $param = NULL)
    {
        $r = $this->fetchTable($query, $arr_colnames, $param);
        if ($r === FALSE) return FALSE;
        return count($r) > 0 ? $r[0] : array();
    }

    function exec($sql)
    {
        $this->conn->exec($sql);
    }
}

/** Instala un runner de helper que registra. $answers asocia "argv unido" => array(rc, líneas). */
$HELPER_CALLS = array();
function stub_helper(array $answers = array())
{
    global $HELPER_CALLS;
    $HELPER_CALLS = array();
    paloSantoSecurityHelper::$runner = function (array $argv) use ($answers) {
        global $HELPER_CALLS;
        $HELPER_CALLS[] = $argv;
        $key = implode(' ', array_slice($argv, 1));
        return isset($answers[$key]) ? $answers[$key] : array(0, array());
    };
}
?>
