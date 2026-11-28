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
 * SPDX-FileCopyrightText: Copyright (c) 2020 Issabel Foundation
 * SPDX-FileCopyrightText: The Initial Developer of the Original Code is Issabel Foundatio
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only
 */
/* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Issabel version 4.0                                                  |
  | http://www.issabel.org                                               |
  +----------------------------------------------------------------------+
  | Copyright (c) 2020 Issabel Foundation                                |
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
  | The Initial Developer of the Original Code is Issabel Foundatio      |
  +----------------------------------------------------------------------+
  $Id: issabelGeoIP_KEY.class.php, Fri 09 Apr 2021 04:26:38 PM EDT, nicolas@issabel.com
*/
require_once "modules/sec_ports/libs/paloSantoSecurityHelper.class.php";

/**
 * Clave de licencia de MaxMind GeoLite2, guardada por el helper root
 * manage_geoip_key. La clave se valida aquí y se pasa como un único elemento
 * argv (sin shell); el helper la valida de nuevo.
 */
class tlaniaGeoIP_KEY{
    var $errMsg = '';

    function __construct()
    {
    }

    /** Claves de licencia de MaxMind: letras, dígitos y guion bajo (16 en las antiguas, 40 en las actuales). */
    static function isValidKey($key)
    {
        return is_string($key) && preg_match('/^[A-Za-z0-9_]{16,64}$/D', $key) === 1;
    }

    /** Guarda la clave mediante el helper. Las claves inválidas nunca llegan a él. */
    function saveKey($key)
    {
        $key = (string)$key;
        if (!self::isValidKey($key)) {
            $this->errMsg = _tr('Invalid license key');
            return FALSE;
        }
        $output = NULL;
        if (paloSantoSecurityHelper::run(array('manage_geoip_key', 'save', $key), $output) != 0) {
            $this->errMsg = _tr('The license key could not be saved');
            return FALSE;
        }
        return TRUE;
    }

    /** Clave almacenada actualmente, '' si no hay (o no es una clave válida). */
    function getKey()
    {
        $output = NULL;
        if (paloSantoSecurityHelper::run(array('manage_geoip_key', 'get'), $output) != 0) return '';
        $key = trim(implode('', $output));
        return self::isValidKey($key) ? $key : '';
    }
}
