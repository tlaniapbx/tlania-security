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
 * SPDX-FileCopyrightText: Copyright (c) 2017 Issabel Foundation
 * SPDX-FileCopyrightText: Copyright (c) 2006 Palosanto Solutions S. A.
 * SPDX-FileCopyrightText: The Initial Developer of the Original Code is PaloSanto Solutions
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only
 */
  /* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Issabel version {ISSBEL_VERSION}                                               |
  | http://www.issabel.org                                               |
  +----------------------------------------------------------------------+
  | Copyright (c) 2017 Issabel Foundation                                |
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
  $Id: Issabelwhitelist.class.php, Thu 13 May 2021 06:27:28 PM EDT, nicolas@issabel.com
*/
require_once "modules/sec_ports/libs/paloSantoFirewallInput.class.php";
require_once "modules/sec_ports/libs/paloSantoSecurityHelper.class.php";

class Tlaniawhitelist{
    var $_DB;
    var $errMsg;

    function __construct(&$pDB)
    {
        // Se recibe como parámetro una referencia a una conexión paloDB
        if (is_object($pDB)) {
            $this->_DB =& $pDB;
            $this->errMsg = $this->_DB->errMsg;
        } else {
            $dsn = (string)$pDB;
            $this->_DB = new paloDB($dsn);

            if (!$this->_DB->connStatus) {
                $this->errMsg = $this->_DB->errMsg;
            }
        }
    }

    function getNumwhitelist()
    {
        $query   = "SELECT COUNT(*) FROM whitelist";

        $result=$this->_DB->getFirstRowQuery($query, false );

        if($result==FALSE){
            $this->errMsg = $this->_DB->errMsg;
            return 0;
        }
        return $result[0];
    }

    function getwhitelist($limit, $offset)
    {
        $query   = "SELECT * FROM whitelist LIMIT ? OFFSET ?";

        $result=$this->_DB->fetchTable($query, true, array((int)$limit, (int)$offset));

        if($result==FALSE){
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result;
    }

    function getwhitelistByIp($ip_address)
    {
        $query = "SELECT * FROM whitelist WHERE ip_address=?";

        $result=$this->_DB->getFirstRowQuery($query, true, array((string)$ip_address));

        if($result==FALSE){
            $this->errMsg = $this->_DB->errMsg;
            return null;
        }
        return $result;
    }

    /**
     * Elimina la dirección de la base de datos y del firewall en ejecución.
     * Un valor almacenado que no es una dirección válida (datos antiguos) solo se
     * elimina de la base de datos: nunca llega al helper.
     */
    function deletewhitelist($ip_address)
    {
        $ip_address = (string)$ip_address;
        $query = "DELETE FROM whitelist WHERE ip_address=?";

        $result = $this->_DB->genQuery($query,array($ip_address));

        if($result==FALSE){
            $this->errMsg = $this->_DB->errMsg;
            return null;
        }

        $normalized = paloSantoFirewallInput::normalizeCidr($ip_address);
        if (is_null($normalized)) return TRUE;

        $output = NULL;
        $ret = paloSantoSecurityHelper::run(array('fwconfig', '--remove_wl='.$normalized), $output);
        if ($ret != 0) {
            $this->errMsg = _tr('The address was removed from the list but the firewall could not be updated');
            return FALSE;
        }
        return TRUE;
    }

    /**
     * Guarda una dirección o red validada (IPv4/IPv6, prefijo opcional,
     * guardada como su dirección de red) y la agrega al firewall en ejecución.
     */
    function savewhitelist($ip_address,$note)
    {
        $normalized = paloSantoFirewallInput::normalizeCidr(trim((string)$ip_address));
        if (is_null($normalized)) {
            $this->errMsg = _tr('The IP address or network format is not valid');
            return null;
        }

        $query = "INSERT INTO whitelist (ip_address,note) VALUES ( ?, ? )";

        $result = $this->_DB->genQuery($query,array($normalized, (string)$note));

        if($result==FALSE){
            $this->errMsg = $this->_DB->errMsg;
            return null;
        }

        $output = NULL;
        $ret = paloSantoSecurityHelper::run(array('fwconfig', '--add_wl='.$normalized), $output);
        if ($ret != 0) {
            $this->errMsg = _tr('The address was saved but the firewall could not be updated');
            return FALSE;
        }
        return TRUE;
    }

    /** Devuelve '' cuando el valor es una dirección o red IPv4/IPv6, en otro caso el error. */
    function validateIpOrMask($variable) {
        if (paloSantoFirewallInput::isCidr(trim((string)$variable)) && strpos((string)$variable, "\n") === FALSE)
            return '';
        return _tr("Invalid Format");
    }

    /** Forma canónica usada para guardar y comparar direcciones, NULL si es inválida. */
    function normalize($variable) {
        return paloSantoFirewallInput::normalizeCidr(trim((string)$variable));
    }

    public function checkTable() {
        if(!$this->tableExists()) {
            $this->createTable();
        }
    }

    private function createTable() {
        $query = "CREATE TABLE whitelist(
            ip_address TEXT NOT NULL UNIQUE, 
            note TEXT
        )";
        return $this->_DB->genExec($query);
    }
    
    private function tableExists() {
        $query = "SELECT * FROM whitelist";
        $result = $this->_DB->genQuery($query);
        if ($result === false) {
            if (preg_match("/No such table/i", $this->_DB->errMsg))
                return false;
            else
                return true;
        }
        else
            return true;
    }


}
