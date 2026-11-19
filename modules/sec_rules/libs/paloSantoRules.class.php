<?php
  /* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Issabel version 4.0                                                  |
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
  $Id: paloSantoRules.class.php, Thu 20 May 2021 08:54:40 AM EDT, nicolas@issabel.com
*/

require_once "libs/paloSantoNetwork.class.php";
require_once "modules/sec_ports/libs/paloSantoFirewallInput.class.php";
require_once "modules/sec_ports/libs/paloSantoSecurityHelper.class.php";

class paloSantoRules {
    var $_DB;       // Reference to the active DB
    var $errMsg;    // Variable where the errors are stored

     /**
     * Constructor of the class, receives as a parameter the database, which is stored in the class variable $_DB
     *  .
     * @param string    $pDB     object of the class paloDB    
     */
    function __construct(&$pDB)
    {
        // Se recibe como parámetro una referencia a una conexión paloDB
        if (is_object($pDB)) {
            $this->_DB =& $pDB;
            $this->errMsg = $this->_DB->errMsg;
            $this->updateStructure();

        } else {
            $dsn = (string)$pDB;
            $this->_DB = new paloDB($dsn);

            if (!$this->_DB->connStatus) {
                $this->errMsg = $this->_DB->errMsg;
                // debo llenar alguna variable de error
            } else {
                $this->updateStructure();
                // debo llenar alguna variable de error
            }
        }
    }

    /*HERE YOUR FUNCTIONS*/

    function hasField($table,$field) {
        $hasfield=0;
        if (!preg_match('/^[a-z_]+$/D', $table)) return 0;
        $query = "PRAGMA table_info($table)";
        $result = $this->_DB->fetchTable($query, true);
        if (!is_array($result)) return 0;
        foreach($result as $column) {
            if(isset($column['name']) && $column['name']==$field) {
               $hasfield=1;
            }
         }
         return $hasfield;
     }

     function updateStructure() {
         if($this->hasField('filter','countries')==0) {
             $query = "ALTER TABLE filter ADD countries TEXT";
             $result = $this->_DB->genQuery($query,array());
         }
         if($this->hasField('filter','continents')==0) {
             $query = "ALTER TABLE filter ADD continents TEXT";
             $result = $this->_DB->genQuery($query,array());
         }
     }
     /**
     * Function that returns the number of rules (data) in the database
     *  .
     * @return integer  0 in case of an error or the number of rules in the database
     */
    function ObtainNumRules()
    {
        $query = "SELECT COUNT(*) FROM filter WHERE protocol<>'GEOIP'";
        
        $result = $this->_DB->getFirstRowQuery($query);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return 0;
        }
        return $result[0];
    }

    function ObtainNumRulesGEOIP()
    {
        $query = "SELECT COUNT(*) FROM filter WHERE protocol='GEOIP'";
        
        $result = $this->_DB->getFirstRowQuery($query);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return 0;
        }
        return $result[0];
    }


     /**
     * Function that returns all the rules in the database that are set as activated (1) order by the field rule_order
     *
     * @return array  empty if an error occurs or the data with the rules
     */
    function getActivatedRules()
    {
        $query   = "SELECT * FROM  filter WHERE activated = 1 ORDER BY rule_order";
        $result = $this->_DB->fetchTable($query, true);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result;
    }

    /**
     * Function that returns an especific rule
     *
     * @param string     $id          id of the port to be searched
     *
     * @return array     empty if an error occurs or the data of the especific rule
     */
    function getRule($id)
    {
        $arrParam = array($id);
        $query = "SELECT * FROM filter where id=?";
        $result = $this->_DB->fetchTable($query, true, $arrParam);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result[0];
    }

    /**
     * Function that returns all the rules in the database order by the field rule_order
     * excluding GeoIP rules
     *
     * @param integer    $limit         Value to limit the result of the query
     * @param integer    $offset        Value for the offset of the query
     *
     * @return array     empty if an error occurs or an array with all the rules
     */
    function ObtainRules($limit,$offset)
    {
        $query   = "SELECT * FROM  filter WHERE protocol<>'GEOIP' ORDER BY rule_order LIMIT ? OFFSET ?";
        $arrParam = array($limit,$offset);
        $result = $this->_DB->fetchTable($query, true, $arrParam);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result;
    }

    /**
     * Same as above, but listing only GEOIP rules
     */
    function ObtainRulesGEOIP($limit,$offset)
    {
        $this->fixGEOIPOrder();

        $query   = "SELECT * FROM  filter WHERE protocol='GEOIP' ORDER BY rule_order LIMIT ? OFFSET ?";
        $arrParam = array($limit,$offset);
        $result = $this->_DB->fetchTable($query, true, $arrParam);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result;
    }

    /**
     * Auxiliario function to migrate previous versions system with no distintciton on GEOIP rule order
     * to update to the new scheme, where GEOIP rules start at position 100001 so we can show distinct
     * GEOIP and normal RULES table, as the firewall evaluates GeoIP rules first 
     */
    function fixGEOIPOrder() {
        $query = "SELECT * FROM  filter WHERE protocol='GEOIP' AND rule_order > 0 AND rule_order<100000 ORDER BY rule_order";
        $result = $this->_DB->fetchTable($query, true);
        if(is_array($result)) {
            if(count($result)>0) {
                $i=100000;
                foreach($result as $key => $value) {
                    $i++;
                    $arrParam = array($i, $value['id']);
                    $query = "UPDATE filter SET rule_order=? WHERE id=?";
                    $result = $this->_DB->genQuery($query,$arrParam);
                }
                $i=0;
                $query = "SELECT * FROM  filter WHERE protocol<>'GEOIP' AND rule_order > 0 AND rule_order<100000 ORDER BY rule_order";
                $result = $this->_DB->fetchTable($query, true);
                foreach($result as $key => $value) {
                    $i++;
                    $arrParam = array($i, $value['id']);
                    $query = "UPDATE filter SET rule_order=? WHERE id=?";
                    $result = $this->_DB->genQuery($query,$arrParam);
                }
            }
        }
    }

    /**
     * Comma separated list of country/continent codes from a multi-select
     * value (array) or an already joined string.
     */
    private function _codeList($arrValues, $key)
    {
        $v = isset($arrValues[$key]) ? $arrValues[$key] : '';
        if (is_array($v)) return implode(',', $v);
        return (string)$v;
    }

    private static function _toCodeArray($v)
    {
        if (is_array($v)) return array_values(array_filter(array_map('strval', $v), 'strlen'));
        $v = (string)$v;
        return ($v === '') ? array() : explode(',', $v);
    }

    /**
     * Port reference (filter.sport/dport/icmp_type/number_ip) must be ANY or
     * the id of a row of the port table with the expected protocol.
     */
    private function _validPortRef($ref, array $protocols, $allowAny = TRUE)
    {
        $ref = (string)$ref;
        if (!paloSantoFirewallInput::isPortRef($ref)) return FALSE;
        if ($ref === 'ANY') return $allowAny;
        $row = $this->_DB->getFirstRowQuery('SELECT protocol FROM port WHERE id = ?', TRUE, array($ref));
        return is_array($row) && isset($row['protocol']) && in_array($row['protocol'], $protocols, TRUE);
    }

    /**
     * Validates (allowlists) every field of a rule as collected by the GUI
     * and normalizes the addresses to their network address. Keys:
     * traffic, interface_in, interface_out, ip_source, mask_source,
     * ip_destin, mask_destin, protocol, port_in, port_out, type_icmp, id_ip,
     * state, geoipcountries, geoipcontinents, target, orden.
     *
     * @return string   '' when valid, otherwise the error message
     */
    function validateRule(array &$v)
    {
        $V = 'paloSantoFirewallInput';
        $get = function ($k) use (&$v) { return isset($v[$k]) ? (string)$v[$k] : ''; };

        if (!$V::isTraffic($get('traffic'))) return _tr('Invalid traffic');
        if (!$V::isProtocol($get('protocol'))) return _tr('Invalid protocol');
        if (!$V::isTarget($get('target'))) return _tr('Invalid target');

        // Interfaces required by the traffic direction
        $traffic = $v['traffic'];
        foreach (array('interface_in' => ($traffic != 'OUTPUT'), 'interface_out' => ($traffic != 'INPUT')) as $k => $needed) {
            if ($needed) {
                if (!$V::isInterface($get($k))) return _tr('Invalid interface').": $k";
            } else {
                $v[$k] = NULL;
            }
        }

        // Addresses: empty means any; source and destination share a family
        $families = array();
        foreach (array('source', 'destin') as $side) {
            $ip = trim($get("ip_$side"));
            $mask = trim($get("mask_$side"));
            if ($ip === '' || $ip === '0.0.0.0') {
                $v["ip_$side"] = '0.0.0.0';
                $v["mask_$side"] = '0';
                continue;
            }
            $family = $V::ipFamily($ip);
            if ($family == 0) return _tr('Wrong value for ip');
            if ($ip === '::' && ($mask === '' || $mask === '0')) {
                $v["ip_$side"] = '::';
                $v["mask_$side"] = '0';
                $families[] = 6;
                continue;
            }
            if ($mask === '') $mask = ($family == 4) ? '32' : '128';
            if (!$V::isPrefix($mask, $family))
                return ($family == 4)
                    ? _tr('The bit masks must be values less than 33')
                    : _tr('The IPv6 prefix must be a value between 1 and 128');
            if ((int)$mask == 0) return _tr('Wrong Mask');
            $v["ip_$side"] = $V::networkAddress($ip, $mask);
            $v["mask_$side"] = (string)(int)$mask;
            $families[] = $family;
        }
        if (count(array_unique($families)) > 1)
            return _tr('Source and destination addresses must belong to the same IP family');

        // Protocol details
        $v['geoipcountries'] = self::_toCodeArray(isset($v['geoipcountries']) ? $v['geoipcountries'] : '');
        $v['geoipcontinents'] = self::_toCodeArray(isset($v['geoipcontinents']) ? $v['geoipcontinents'] : '');
        switch ($v['protocol']) {
        case 'TCP':
        case 'UDP':
            foreach (array('port_in', 'port_out') as $k) {
                if (!$this->_validPortRef($get($k), array($v['protocol'])))
                    return _tr('Invalid port').": $k";
            }
            $v['type_icmp'] = $v['id_ip'] = NULL;
            $v['state'] = '';
            break;
        case 'ICMP':
            if (!$this->_validPortRef($get('type_icmp'), array('ICMP'))) return _tr('Invalid ICMP type');
            $v['port_in'] = $v['port_out'] = $v['id_ip'] = NULL;
            $v['state'] = '';
            break;
        case 'IP':
            if (!$this->_validPortRef($get('id_ip'), array('IP'))) return _tr('Invalid IP protocol');
            $v['port_in'] = $v['port_out'] = $v['type_icmp'] = NULL;
            $v['state'] = '';
            break;
        case 'STATE':
            if (!$V::isState($get('state'))) return _tr('You have to select at least one state');
            $v['port_in'] = $v['port_out'] = $v['type_icmp'] = $v['id_ip'] = NULL;
            break;
        case 'GEOIP':
            if (count($v['geoipcountries']) == 0 && count($v['geoipcontinents']) == 0)
                return _tr('You have to list some countries or continents');
            foreach ($v['geoipcountries'] as $cc)
                if (!$V::isCountryCode($cc)) return _tr('Invalid country code');
            foreach ($v['geoipcontinents'] as $cc)
                if (!$V::isContinentCode($cc)) return _tr('Invalid continent code');
            $v['port_in'] = $v['port_out'] = $v['type_icmp'] = $v['id_ip'] = NULL;
            $v['state'] = '';
            break;
        default:    // ALL
            $v['port_in'] = $v['port_out'] = $v['type_icmp'] = $v['id_ip'] = '';
            $v['state'] = '';
            break;
        }
        if ($v['protocol'] != 'GEOIP') {
            $v['geoipcountries'] = array();
            $v['geoipcontinents'] = array();
        }

        $orden = $get('orden');
        if ($orden !== '' && !$V::isId($orden)) return _tr('Invalid order');
        return '';
    }

    /**
     * Function that saves a new rule into the database
     *
     * @param array     $arrValues        Array with all the data of the rule to be saved
     *
     * @return bool     false if an error occurs or true if the port is correctly saved
     */
    function saveRule( $arrValues )
    {

        $traffic   = (string)($arrValues['traffic'] ?? '');
        $eth_in    = (string)($arrValues['interface_in'] ?? '');
        $eth_out   = (string)($arrValues['interface_out'] ?? '');

        $ip_s      = (string)($arrValues['ip_source'] ?? '');
        $ip_mask_s = (string)($arrValues['mask_source'] ?? '');

        if($ip_s != "") {
            if($ip_mask_s != "") {
                $source = $ip_s."/".$ip_mask_s;
            } else {
                $source = $ip_s;
            }
        } else {
            $source = "";
        }

        $ip_d      = (string)($arrValues['ip_destin'] ?? '');
        $ip_mask_d = (string)($arrValues['mask_destin'] ?? '');

        if($ip_d != "") {
            if($ip_mask_d != "") {
                $destino = $ip_d."/".$ip_mask_d;
            } else {
                $destino = $ip_d;
            }
        } else {
            $destino = "";
        }

        $protocol  = (string)($arrValues['protocol'] ?? '');
        $port_in   = (string)($arrValues['port_in'] ?? '');
        $port_out  = (string)($arrValues['port_out'] ?? '');
        $type_icmp = (string)($arrValues['type_icmp'] ?? '');
        $id_ip     = (string)($arrValues['id_ip'] ?? '');
        $state     = isset($arrValues['state'])            ? $arrValues['state'] : '';
        $target    = (string)($arrValues['target'] ?? '');
        $geoipcountries  = $this->_codeList($arrValues, 'geoipcountries');
        $geoipcontinents = $this->_codeList($arrValues, 'geoipcontinents');

        if($protocol == 'GEOIP') {
            $max = $this->getMaxOrderGEOIP();
            //$max['lastRule'] = $max['lastRule'] + 100000;
        } else {
            $max = $this->getMaxOrder();
        }

        $order = 1 + (int)(isset($max['lastRule']) ? $max['lastRule'] : 0);

        /* A new rule goes before the final catch-all REJECT/DROP of its own
         * chain: appended after it (the upstream behaviour) it never matched
         * until the user reordered the rules. Later rules move down one. */
        if ($protocol != 'GEOIP') {
            $catchall = $this->_DB->getFirstRowQuery(
                "SELECT MIN(rule_order) AS o FROM filter WHERE protocol = 'ALL' AND traffic = ? ".
                "AND target IN ('REJECT','DROP') AND activated = 1 ".
                "AND (ip_source IS NULL OR ip_source IN ('', '0.0.0.0/0')) ".
                "AND (ip_destiny IS NULL OR ip_destiny IN ('', '0.0.0.0/0')) ".
                "AND (state IS NULL OR state = '') ".
                "AND (eth_in IS NULL OR eth_in IN ('', 'ANY')) AND (eth_out IS NULL OR eth_out IN ('', 'ANY'))",
                TRUE, array($traffic));
            if (is_array($catchall) && isset($catchall['o']) && $catchall['o'] !== NULL && (int)$catchall['o'] > 0) {
                $order = (int)$catchall['o'];
                if ($this->_DB->genQuery("UPDATE filter SET rule_order = rule_order + 1 WHERE protocol <> 'GEOIP' AND rule_order >= ?",
                        array($order)) == FALSE) {
                    $this->errMsg = $this->_DB->errMsg;
                    return false;
                }
            }
        }

        $query = "INSERT INTO filter(traffic, eth_in, eth_out, ip_source, ip_destiny, protocol, ".
                                    "sport, dport, icmp_type, number_ip, target, rule_order, activated, state, countries, continents) ".
                 "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?)";
        $arrParam = array($traffic,$eth_in,$eth_out,$source,$destino,$protocol,$port_in,$port_out,$type_icmp,$id_ip,$target,$order,$state,$geoipcountries,$geoipcontinents);
        $result = $this->_DB->genQuery($query,$arrParam);

        if( $result == FALSE )
        {
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }

        if( $result == FALSE )
        {
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }


        return $this->updateNotExecutedInSystem();
    }

    /**
     * Function that updates the data of an existing port
     *
     * @param array      $arrValues         Array with all the new data of the rule
     * @param string     $id                id of the rule to be updated
     *
     * @return bool      false if an error occurs or true if the rule is correctly updated
     */
    function updateRule($arrValues,$id)
    {
        $traffic   = (string)($arrValues['traffic'] ?? '');
        $eth_in    = (string)($arrValues['interface_in'] ?? '');
        $eth_out   = (string)($arrValues['interface_out'] ?? '');

        $ip_s      = (string)($arrValues['ip_source'] ?? '');
        $ip_mask_s = (string)($arrValues['mask_source'] ?? '');
        if($ip_s != "") {
            if($ip_mask_s != "") {
                $source = $ip_s."/".$ip_mask_s;
            } else {
                $source = $ip_s;
            }
        } else {
            $source = "";
        }
        $ip_d      = (string)($arrValues['ip_destin'] ?? '');
        $ip_mask_d = (string)($arrValues['mask_destin'] ?? '');
        if($ip_d != "") {
            if($ip_mask_d != "") {
                $destino = $ip_d."/".$ip_mask_d;
            } else {
                $destino = $ip_d;
            }
        } else {
            $destino = "";
        }
        $protocol  = (string)($arrValues['protocol'] ?? '');
        $port_in   = (string)($arrValues['port_in'] ?? '');
        $port_out  = (string)($arrValues['port_out'] ?? '');
        $type_icmp = (string)($arrValues['type_icmp'] ?? '');
        $id_ip     = (string)($arrValues['id_ip'] ?? '');
        $state     = (string)($arrValues['state'] ?? '');
        $target    = (string)($arrValues['target'] ?? '');
        $orden     = (int)($arrValues['orden'] ?? 0);

        $geoipcountries  = $this->_codeList($arrValues, 'geoipcountries');
        $geoipcontinents = $this->_codeList($arrValues, 'geoipcontinents');

        $query = "UPDATE filter SET traffic = ?, eth_in = ?, eth_out = ?, ip_source = ?, ip_destiny = ?, protocol = ?, sport = ?, dport = ?, icmp_type = ?, number_ip = ?, target = ?, rule_order = ?, state = ?, countries = ?, continents = ?  WHERE id = ?";
        $arrParam = array($traffic,$eth_in,$eth_out,$source,$destino,$protocol,$port_in,$port_out,$type_icmp,$id_ip,$target,$orden,$state,$geoipcountries,$geoipcontinents,$id);
        $result = $this->_DB->genQuery($query,$arrParam);

        if( $result == FALSE )
        {
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }

        return $this->updateNotExecutedInSystem();
    }

    /**
     * Function that returns the maximum number of order of all non GeoIP rules in the database
     *  .
     * @return array     empty in case of an error or an array that contains the maximum order of all rules
     */
    private function getMaxOrder()
    {
        $query = "SELECT MAX(rule_order) AS lastRule FROM filter WHERE protocol<>'GEOIP'";
        $result = $this->_DB->fetchTable($query, true);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result[0];
    }

    /**
     * Function that returns the maximum number of order of all GeoIP rules in the database
     *  .
     * @return array     empty in case of an error or an array that contains the maximum order of all rules
     */
    private function getMaxOrderGEOIP()
    {
        $query = "SELECT MAX(rule_order) AS lastRule FROM filter WHERE protocol='GEOIP'";
        $result = $this->_DB->fetchTable($query, true);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result[0];
    }


    /**
     * Function that deletes a rule of the database
     *
     * @param string     $id         id of the rule to be deleted
     *
     * @return bool      false if an error occurs or true if the rule is correctly deleted
     */ 
    function deleteRule($id)
    {
        $arrParam = array($id);
        $query = "DELETE FROM filter WHERE id=?";
        $result = $this->_DB->genQuery($query,$arrParam);
        if($result==FALSE){
            $this->errMsg = $this->_DB->errMsg;
            return null;
        }
        return $this->reorder();
    }

    /**
     * Function that reorder all the rules, if there is a jump between the order of one rule to the next one it eliminates that jump setting the * correct order 
     *
     * @return bool      false if an error occurs or true if the rules have been correctly reordered
     */
    private function reorder()
    {
        $total = $this->ObtainNumRules();
        $result = $this->ObtainRules($total,0);
        foreach($result as $key => $value){
            if($value['rule_order'] != $key + 1)
                if(!$this->updateOrder($value['id'],$key+1))
                    return false;
        }

        $total = $this->ObtainNumRulesGEOIP();
        $result = $this->ObtainRulesGEOIP($total,0);
        foreach($result as $key => $value){
            if($value['rule_order'] != $key + 1)
                if(!$this->updateOrder($value['id'],$key+1))
                    return false;
        }
 
        return $this->updateNotExecutedInSystem();
    }

    /**
     * Function that returns the name of all the network interfaces available in the system
     *
     * @return array      Array with the name of the interfaces
     */
    function obtener_nombres_interfases_red() 
    {
        $pNet = new paloNetwork();

        //Se buscan las descripciones en la base de datos
        $arr_datos=array();
        $arr_descrip=array();
        
        $sQuery="SELECT * FROM interfase";
        $result=$this->_DB->fetchTable($sQuery,true);
        if(is_array($result) && count($result)>0){
            foreach($result as $fila)
                $arr_descrip[$fila['dev']]=array("nombre"=>$fila['nombre'],"descripcion"=>$fila['descripcion']);
        }
        
        $arr_interfases=$pNet->obtener_interfases_red();    
        foreach($arr_interfases as $dev=>$datos){
            if(array_key_exists($dev,$arr_descrip))
                //$arr_datos[$dev]=$arr_descrip[$dev]['nombre']." - ".$datos['Name'];
                $arr_datos[$dev]=$arr_descrip[$dev]['nombre'];
            else
                $arr_datos[$dev]=$datos['Name'];
        }
                
        return $arr_datos;                                 
    }

    /**
     * Function that sets an especific rule as activated (1) 
     *
     * @param string     $id         id of the rule to be activated
     *
     * @return bool      false if an error occurs or true if the rule is correctly activated
     */ 
    function setActivated($id)
    {
        $arrParam = array($id);
        $query = "UPDATE filter SET activated = 1 WHERE id = ?";
               
        $result = $this->_DB->genQuery($query,$arrParam);

        if( $result == FALSE )
        {
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }
        return $this->updateNotExecutedInSystem();
    }

    /**
     * Function that sets an especific rule as desactivated (0) 
     *
     * @param string     $id         id of the rule to be desactivated
     *
     * @return bool      false if an error occurs or true if the rule is correctly desactivated
     */ 
    function setDesactivated($id)
    {
        $arrParam = array($id);
        $query = "UPDATE filter SET activated = 0 WHERE id = ?";
               
        $result = $this->_DB->genQuery($query,$arrParam);

        if( $result == FALSE )
        {
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }
        return $this->updateNotExecutedInSystem();
    }

    /**
     * Function to check if firewall rules are set
     *
     * @return bool     false if no firewall chains are loaded
     */
    function isActive()
    {
        $this->errMsg = '';
        $output = NULL;
        $ret = paloSantoSecurityHelper::run(array('fwconfig', '--isactive'), $output);
        if ($ret != 0) {
            return FALSE;
        }
        return TRUE;
    }

    /**
     *  Function that resorts all rules after dragging a rule on the table
     *
     * @return bool     false if no firewall chains are loaded
     */
    function resort($rules,$sum=0)
    {
        foreach($rules as $idx=>$data) {
            $tmpNew = (intval($data['newPosition'])+1+$sum)*-1;
            $old = intval($data['oldPosition'])+1+$sum;

            $arrParam = array($tmpNew,$old);
            $query = "UPDATE filter SET rule_order = ? WHERE rule_order = ?";
            $result = $this->_DB->genQuery($query,$arrParam);
        }

        $query = "UPDATE filter SET rule_order = rule_order  * -1 WHERE rule_order < 0";
        $result = $this->_DB->genQuery($query);

        return $this->updateNotExecutedInSystem();
    }

    /**
     * Function that sets a new order for an especific rule, called from method reorder
     *
     * @param string     $id         id of the rule
     * @param string     $order      New order to be set    
     *
     * @return bool      false if an error occurs or true if new order is set
     */ 
    function updateOrder($id,$order)
    {
        $arrParam = array($order,$id);
        $query = "UPDATE filter SET rule_order = ? WHERE id = ?";
        $result = $this->_DB->genQuery($query,$arrParam);
        if( $result == FALSE )
        {
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }
        return $this->updateNotExecutedInSystem();
    }

    /**
     * Function that deletes all the rules of the system
     *
     * @return bool    false if an error occurs or true if the rules are deleted of the system
     */ 
    function flushRules()
    {
        $this->errMsg = '';
        $output = NULL;
        $ret = paloSantoSecurityHelper::run(array('fwconfig', '--flush'), $output);
        if ($ret != 0) {
            $this->errMsg = implode('', $output);
            return FALSE;
        }
        return TRUE;
    }

    /**
     * Function that activates the rules in the system 
     *
     * @return bool      false if an error occurs or true if the rules are correctly activated in the system
     */
    function activateRules()
    {
        $this->errMsg = '';
        $output = NULL;
        $ret = paloSantoSecurityHelper::run(array('fwconfig', '--load'), $output);
        if ($ret != 0) {
            $this->errMsg = implode('', $output);
            return FALSE;
        }
        return TRUE;
    }

    /**
     * Function that updates the database to indicate that something has not been executed on systen 
     *
     * @return bool      false if an error occurs or true if the update is successful
     */ 
    private function updateNotExecutedInSystem()
    {
        $query = "UPDATE tmp_execute SET exec_in_sys = 0";
        $result = $this->_DB->genQuery($query);
        if( $result == FALSE )
        {
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }
        return true;
    }

    /**
     * Function that updates the database to indicate that all has been executed on systen 
     *
     * @return bool      false if an error occurs or true if the update is successful
     */ 
    function updateExecutedInSystem()
    {
        $query = "UPDATE tmp_execute SET exec_in_sys = 1";
        $result = $this->_DB->genQuery($query);
        if( $result == FALSE )
        {
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }
        return true;
    }

    /**
     * Function that indicates if everything has been executed on system or not 
     *
     * @return bool      false if something has not been executed on system or true if everything has
     */ 
    function isExecutedInSystem()
    {
        $query = "SELECT exec_in_sys from tmp_execute";
        $result = $this->_DB->fetchTable($query, true);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return;
        }
        $data = $result[0];
        if($data['exec_in_sys'] == 0)
            return false;
        return true;
    }

    function hasGeoip() {
        $output = NULL;
        $ret = paloSantoSecurityHelper::run(array('fwconfig', '--isactivegeoip'), $output);
        if ($ret != 0) {
            return FALSE;
        }
        return TRUE;
    }

    function isFirstTime()
    {
        $query = "SELECT first_time from tmp_execute";
        $result = $this->_DB->fetchTable($query, true);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return;
        }

        $data = $result[0];
        $ret = true;
        if($data['first_time'] == 0) {
            $ret = false;
        } else {
            $ret= true;
        }

        if(!$this->isActive()) {
            // if main ISSABEL chain is not present, warn user
            $ret = true;
        }
        return $ret;
    }

    function setFirstTime()
    {
        $query = "update tmp_execute set first_time = 1";
        $result = $this->_DB->genQuery($query, true);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }
        return $this->updateNotExecutedInSystem();
    }

    function noMoreFirstTime()
    {
        $query = "update tmp_execute set first_time = 0";
        $result = $this->_DB->genQuery($query, true);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }
        return true;
    }

    function getPreviousRule($actual_order)
    {
	$previous_order = $actual_order - 1;
	$query = "select * from filter where rule_order=?";
	$arrParam = array($previous_order);
	$result = $this->_DB->fetchTable($query, true, $arrParam);
	if($result == FALSE){
	    $this->errMsg = $this->_DB->errMsg;
            return null;
	}
	return $result[0];
    }

    function getNextRule($actual_order)
    {
	$next_order = $actual_order + 1;
	$query = "select * from filter where rule_order=?";
	$arrParam = array($next_order);
	$result = $this->_DB->fetchTable($query, true, $arrParam);
	if($result == FALSE){
	    $this->errMsg = $this->_DB->errMsg;
            return null;
	}
	return (isset($result[0]))?$result[0]:array();
    }

    function getProtocolName($idProtocol)
    {
	$query = "select name from port where id=?";
	$result=$this->_DB->getFirstRowQuery($query,true,array($idProtocol));
        if($result==FALSE){
            $this->errMsg = $this->_DB->errMsg;
            return "--";
        }
	return $result["name"];
    }
}
?>
