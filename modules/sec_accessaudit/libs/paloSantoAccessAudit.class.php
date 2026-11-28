<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-15, last modification 2026-11-21.
 *
 * SPDX-FileCopyrightText: Copyright (c) 2021 Issabel Foundation
 * SPDX-FileCopyrightText: Copyright (c) 2006 Palosanto Solutions S. A.
 * SPDX-FileCopyrightText: The Initial Developer of the Original Code is PaloSanto Solutions
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only
 */
  /* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Issabel version 4.0.3                                                |
  | http://www.issabel.org                                               |
  +----------------------------------------------------------------------+
  | Copyright (c) 2021 Issabel Foundation                                |
  | Copyright (c) 2006 Palosanto Solutions S. A.                         |
  +----------------------------------------------------------------------+
  | The contents of this file are subject to the General Public License  |
  | (GPL) Version 2 (the "License"); you may not use this file except in |
  | compliance with the License. You may obtain a copy of the License at |
  | http://www.opensource.org/licenses/gpl-license.php                   |
  |                                                                      |
  | Software distributed under the License is distributed on an "AS IS"  |
  | basis, WITHOUT WARRANTY OF ANY KIND, either express or implied. See  |
  | the License for the specific language governing rights and           |
  | limitations under the License.                                       |
  +----------------------------------------------------------------------+
  | The Initial Developer of the Original Code is PaloSanto Solutions    |
  +----------------------------------------------------------------------+
  $Id: paloSantoAccessAudit.class.php, Thu 20 May 2021 03:45:02 PM EDT, nicolas@issabel.com
*/

// LogParser_Full viene con el módulo de log de Asterisk de tlania-reports
define('TLANIA_ACCESSAUDIT_PARSER', 'modules/asterisk_log/libs/LogParser_Full.class.php');
if (!class_exists('LogParser_Full', FALSE) && stream_resolve_include_path(TLANIA_ACCESSAUDIT_PARSER) !== FALSE)
    include_once TLANIA_ACCESSAUDIT_PARSER;

class paloSantoAccessaudit{
    var $_DB;
    var $errMsg = '';
    var $astLog = NULL;

    function __construct()
    {
        if (class_exists('LogParser_Full')) {
            $this->astLog = new LogParser_Full("/var/log/tlania","audit");
        } else {
            $this->errMsg = _tr('The audit log viewer needs the Asterisk log module (tlania-reports package), which is not installed');
        }
    }

    function isAvailable()
    {
        return !is_null($this->astLog);
    }

    function listarFechas()
    {
        if (is_null($this->astLog)) return array();
        $f = $this->astLog->listarFechas();
        return is_array($f) ? $f : array();
    }

    function ObtainNumAccessLogs($sFecha)
    {
        if (is_null($this->astLog)) return array(0);
        $total = $this->astLog->numeroBytesMensajesFecha($sFecha);
        return array((int)$total);
    }

    function ObtainAccessLogs($limit, $offset, $sFecha)
    {
        if (is_null($this->astLog)) return array();
        $iBytesLeidos = 0;
        $lineas = array();
        $this->astLog->posicionarMensaje($sFecha, $offset);
        $bContinuar = TRUE;
        while ($bContinuar) {
            $pos = $this->astLog->obtenerPosicionMensaje();
            $s = $this->astLog->siguienteMensaje();
            // Se desactiva la condición porque ya no todas las líneas empiezan con corchete
            if (!is_null($s) && !(count($lineas) == 0 && $s !== '' && $s[0] != '[')) {
                $regs = NULL;
                if (preg_match('/^\[([[:alnum:][:space:]\:]+)\][[:space:]]+([[:alpha:]]+)[[:space:]]+([^[:space:]]+):[[:space:]]+(.*)$/', $s, $regs)) {
                    $l = array(
                        'offset'=> $pos[1],
                        'fecha' => $regs[1],
                        'tipo' => $regs[2],
                        'origen' => $regs[3],
                        'linea' => $regs[4],
                    );
                } else {
                    $l = array(
                        'offset'=> $pos[1],
                        'fecha' =>  '',
                        'tipo'  =>  '',
                        'origen'=> '',
                        'linea' =>  $s,
                    );
                }
                $lineas[] = $l;
            }
            $pos = $this->astLog->obtenerPosicionMensaje();
            $iBytesLeidos = $pos[1] - $offset;
            $bContinuar = (!is_null($s) && $iBytesLeidos < $limit);
        }
        return $lineas;
    }
}
?>
