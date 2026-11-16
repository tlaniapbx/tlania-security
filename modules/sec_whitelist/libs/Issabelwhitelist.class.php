<?php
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

class Issabelwhitelist{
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
     * Removes the address from the database and from the running firewall.
     * A stored value that is not a valid address (legacy data) is only
     * removed from the database: it never reaches the helper.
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
     * Stores a validated address or network (IPv4/IPv6, optional prefix,
     * saved as its network address) and adds it to the running firewall.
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

    /** Returns '' when the value is an IPv4/IPv6 address or network, otherwise the error. */
    function validateIpOrMask($variable) {
        if (paloSantoFirewallInput::isCidr(trim((string)$variable)) && strpos((string)$variable, "\n") === FALSE)
            return '';
        return _tr("Invalid Format");
    }

    /** Canonical form used to store and compare addresses, NULL when invalid. */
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
