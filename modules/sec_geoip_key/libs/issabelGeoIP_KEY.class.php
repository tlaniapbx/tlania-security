<?php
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
 * MaxMind GeoLite2 license key, stored by the root helper
 * manage_geoip_key. The key is validated here and passed as one argv
 * element (no shell); the helper validates it again.
 */
class issabelGeoIP_KEY{
    var $errMsg = '';

    function __construct()
    {
    }

    /** MaxMind license keys: letters, digits and underscore (legacy 16, current 40 chars). */
    static function isValidKey($key)
    {
        return is_string($key) && preg_match('/^[A-Za-z0-9_]{16,64}$/D', $key) === 1;
    }

    /** Saves the key through the helper. Invalid keys never reach it. */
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

    /** Currently stored key, '' when none (or not a valid key). */
    function getKey()
    {
        $output = NULL;
        if (paloSantoSecurityHelper::run(array('manage_geoip_key', 'get'), $output) != 0) return '';
        $key = trim(implode('', $output));
        return self::isValidKey($key) ? $key : '';
    }
}
