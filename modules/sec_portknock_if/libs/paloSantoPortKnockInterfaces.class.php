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
  | Issabel version 1.4-2                                                |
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
  $Id: paloSantoPortKnockInterfaces.class.php, Thu 20 May 2021 08:54:16 AM EDT, nicolas@issabel.com
*/

class paloSantoPortKnockInterfaces
{
    private $_DB;       // Referencia a la BD activa
    var $errMsg;    // Variable donde se almacenan los errores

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
                // debo llenar alguna variable de error
            } else {
                // debo llenar alguna variable de error
            }
        }
    }
    
    function listProtectedInterfaces()
    {
    	$result = $this->_DB->fetchTable(
            'SELECT DISTINCT portknock_eth.eth_in, portknock_eth.udp_port, '.
                'portknock_user_current_rule.ip_source '.
            'FROM portknock_eth '.
            'LEFT JOIN portknock_user_current_rule '.
                'ON portknock_eth.eth_in = portknock_user_current_rule.eth_in',
            TRUE);
        if (!is_array($result)) {
            $this->errMsg = $this->_DB->errMsg;
            return NULL;
        }
        $interfaces = array();
        foreach ($result as $row) {
        	if (!isset($interfaces[$row['eth_in']])) {
        		$interfaces[$row['eth_in']] = array(
                    'eth_in'    => $row['eth_in'],
                    'udp_port'  => $row['udp_port'],
                    'num_auth'  => is_null($row['ip_source']) ? 0 : 1,
                );
        	} else {
        		$interfaces[$row['eth_in']]['num_auth']++;
        	}
        }
        return $interfaces;
    }
    
    function removeProtectedInterface($eth_in)
    {
        if (!self::validInterface($eth_in)) {
            $this->errMsg = _tr('Invalid interface');
            return FALSE;
        }
    	$sqls = array(
            'DELETE FROM portknock_user_current_rule WHERE eth_in = ?',
            'DELETE FROM portknock_eth WHERE eth_in = ?',
        );
        foreach ($sqls as $sql) {
        	$r = $this->_DB->genQuery($sql, array($eth_in));
            if (!$r) {
                $this->errMsg = $this->_DB->errMsg;
            	return FALSE;
            }
        }
        
        // Reiniciar servicio de portknock para actualizar escuchas
        if (!self::restartService()) {
            $this->errMsg = _tr('Failed to restart portknock service');
        	return FALSE;
        }

        // Ejecutar iptables para revocar las reglas del usuario
        require_once "modules/sec_rules/libs/paloSantoRules.class.php";
        $pr = new paloSantoRules($this->_DB);
        if (!$pr->activateRules()) {
        	$this->errMsg = $pr->errMsg;
            return FALSE;
        }

        return TRUE;
    }
    
    // Nombre de interfaz Linux (misma regla que tlania-portknock-launcher)
    static function validInterface($eth_in)
    {
        return is_string($eth_in) && preg_match('/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$/D', $eth_in);
    }

    /* Reinicia tlania-portknock.service para que los listeners sigan a portknock_eth.
     * /usr/sbin/tlania-service (tlania-framework, permitido por sudoers) ejecuta
     * systemctl restart tlania-portknock.service; array argv, sin shell. */
    static function restartService()
    {
        $p = proc_open(array('sudo', '-n', '-u', 'root', '/usr/sbin/tlania-service',
            'tlania-portknock', 'restart'),
            array(0 => array('file', '/dev/null', 'r'), 1 => array('file', '/dev/null', 'w'),
                  2 => array('file', '/dev/null', 'w')), $pipes);
        return (is_resource($p) && proc_close($p) == 0);
    }

    function setProtectedInterfacePort($eth_in, $port)
    {
        if (!self::validInterface($eth_in) || !ctype_digit((string)$port) ||
            (int)$port < 1 || (int)$port > 65535) {
            $this->errMsg = _tr('Invalid interface');
            return FALSE;
        }
        $row = $this->_DB->getFirstRowQuery(
            'SELECT COUNT(*) FROM portknock_eth WHERE eth_in = ?',
            FALSE, array($eth_in));
        if (!is_array($row)) {
            $this->errMsg = $this->_DB->errMsg;
        	return FALSE;
        }
        $bNuevaInterfaz = ($row[0] <= 0); 
        $r = $this->_DB->genQuery(
            ($bNuevaInterfaz
                ? 'INSERT INTO portknock_eth (udp_port, eth_in) VALUES (?, ?)' 
                : 'UPDATE portknock_eth SET udp_port = ? WHERE eth_in = ?'),
            array((int)$port, $eth_in));
        if (!$r) {
            $this->errMsg = $this->_DB->errMsg;
        	return FALSE;
        }
    	
        // Reiniciar servicio de portknock para actualizar escuchas
        if (!self::restartService()) {
            $this->errMsg = _tr('Failed to restart portknock service');
            return FALSE;
        }

        // Ejecutar iptables para iniciar el bloqueo sobre la interfaz nueva
        if ($bNuevaInterfaz) {
            require_once "modules/sec_rules/libs/paloSantoRules.class.php";
            $pr = new paloSantoRules($this->_DB);
            if (!$pr->activateRules()) {
                $this->errMsg = $pr->errMsg;
                return FALSE;
            }
        }

        return TRUE;
    }

    function listAuthorizationsInterface($eth_in)
    {
    	$sql =
            'SELECT portknock_user_auth.id_user, portknock_user_current_rule.id, '.
                'portknock_user_current_rule.ip_source, portknock_user_current_rule.rule_start, '.
                'port.name '.
            'FROM portknock_user_current_rule, portknock_user_auth, port '.
            'WHERE portknock_user_current_rule.id_portknock_auth = portknock_user_auth.id '.
                'AND portknock_user_auth.id_port = port.id '.
                'AND portknock_user_current_rule.eth_in = ?';
        $recordset = $this->_DB->fetchTable($sql, TRUE, array($eth_in));
        if (!is_array($recordset)) {
            $this->errMsg = $this->_DB->errMsg;
            return FALSE;
        }
        
        $auths = array();
        foreach ($recordset as $row) {
        	if (!isset($auths[$row['id_user']]))
                $auths[$row['id_user']] = array();
            if (!isset($auths[$row['id_user']][$row['ip_source']]))
                $auths[$row['id_user']][$row['ip_source']] = array();
            $auths[$row['id_user']][$row['ip_source']][$row['id']] = 
                array('name' => $row['name'], 'rule_start' => $row['rule_start']);
        }
        return $auths;
    }
    
    function removeAuthorizationsUserInterface($id_user, $ip_source)
    {
    	$r = $this->_DB->genQuery(
            'DELETE FROM portknock_user_current_rule '.
            'WHERE ip_source = ? AND id_portknock_auth IN ('.
                'SELECT id FROM portknock_user_auth WHERE id_user = ?)',
            array($ip_source, $id_user));
        if (!$r) {
            $this->errMsg = $this->_DB->errMsg;
            return FALSE;
        }
        
        // Ejecutar iptables para revocar las reglas del usuario
        require_once "modules/sec_rules/libs/paloSantoRules.class.php";
        $pr = new paloSantoRules($this->_DB);
        if (!$pr->activateRules()) {
            $this->errMsg = $pr->errMsg;
            return FALSE;
        }

        return TRUE;
    }
}
?>
