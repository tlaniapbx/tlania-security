<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-19, last modification 2026-12-04.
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
  | Issabel version 4.0.2                                                |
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
  $Id: paloSantoPortKnockUsers.class.php, Thu 20 May 2021 09:01:33 AM EDT, nicolas@issabel.com
*/

class paloSantoPortKnockUsers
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
    
    function countAuthorizedUsers()
    {
    	$row = $this->_DB->getFirstRowQuery(
            'SELECT COUNT(*) FROM (SELECT DISTINCT id_user FROM portknock_user_auth)');
        return is_array($row) ? $row[0] : NULL;
    }
    
    function listAuthorizedUsers()
    {
        $result = $this->_DB->fetchTable(
            'SELECT portknock_user_auth.id, portknock_user_auth.id_user, '.
                'portknock_user_auth.id_port, port.name, port.protocol, '.
                'port.details '.
            'FROM portknock_user_auth, port '.
            'WHERE portknock_user_auth.id_port = port.id',
            TRUE);
        if (!is_array($result)) {
            $this->errMsg = $this->_DB->errMsg;
            return NULL;
        }

        $userAuth = array();
        foreach ($result as $row) {
        	$userAuth[$row['id_user']][] = array(
                'id'        =>  $row['id'],
                'id_port'   =>  $row['id_port'],
                'name'      =>  $row['name'],
                'protocol'  =>  $row['protocol'],
                'details'   =>  $row['details'],
            );
        }
        return $userAuth;
    }
    
    /**
     * Etiqueta de un usuario en la lista de usuarios: «login - nombre», o solo «login» cuando el
     * usuario no tiene nombre (sin guion colgante, p. ej. «admin»).
     */
    static function userLabel($login, $name)
    {
        $name = trim((string)$name);
        return ($name === '') ? (string)$login : $login.' - '.$name;
    }

    /**
     * Usuarios de $ids que todavía no pueden tocar porque no tienen clave de knock:
     * acl_user.md5_password no es un hash MD5 (32 dígitos hexadecimales, el mismo criterio
     * que tlania-portknock-validate). paloACL solo guarda md5(password) al iniciar sesión o al
     * cambiar la clave de un usuario ya autorizado; autorizar no conoce la clave.
     *
     * @param object $pAclDB  conexión paloDB a la base de datos acl
     * @param array  $ids     id de los usuarios autorizados
     *
     * @return array  array(id => nombre de login), o NULL en caso de error
     */
    static function listUsersWithoutKnockKey($pAclDB, array $ids)
    {
        $missing = array();
        foreach ($ids as $id_user) {
            $row = $pAclDB->getFirstRowQuery(
                'SELECT id, name, md5_password FROM acl_user WHERE id = ?',
                TRUE, array($id_user));
            if (!is_array($row)) return NULL;
            if (count($row) == 0) continue;
            if (!preg_match('/^[0-9a-fA-F]{32}$/D', (string)$row['md5_password'])) {
                $missing[$row['id']] = (string)$row['name'];
            }
        }
        return $missing;
    }

    function listAuthorizationsForUser($id_user)
    {
    	$result = $this->_DB->fetchTable(
            'SELECT portknock_user_auth.id, portknock_user_auth.id_user, '.
                'portknock_user_auth.id_port, port.name, port.protocol, '.
                'port.details '.
            'FROM portknock_user_auth, port '.
            'WHERE portknock_user_auth.id_port = port.id '.
                'AND portknock_user_auth.id_user = ?',
            TRUE, array($id_user));
        if (!is_array($result)) {
            $this->errMsg = $this->_DB->errMsg;
            return NULL;
        }
        return $result;
    }
    
    function insertAuthorization($id_user, $id_port)
    {
    	$r = $this->_DB->genQuery(
            'INSERT INTO portknock_user_auth (id_user, id_port) VALUES (?, ?)',
            array($id_user, $id_port));
        if (!$r) {
        	$this->errMsg = $this->_DB->errMsg;
            return NULL;
        }
        return $this->_DB->getLastInsertId();
    }
    
    function deleteAuthorization($id_auth)
    {
        $r = $this->_DB->genQuery(
            'DELETE FROM portknock_user_current_rule WHERE id_portknock_auth = ?',
            array($id_auth));
        if (!$r) {
            $this->errMsg = $this->_DB->errMsg;
            return $r;
        }
    	$r = $this->_DB->genQuery(
            'DELETE FROM portknock_user_auth WHERE id = ?', 
            array($id_auth));
        if (!$r) $this->errMsg = $this->_DB->errMsg;
        return $r;
    }

    function deleteUserAuthorizations($id_user)
    {
        $r = $this->_DB->genQuery(
            'DELETE FROM portknock_user_current_rule '.
            'WHERE id_portknock_auth IN '.
                '(SELECT id FROM portknock_user_auth WHERE id_user = ?)', 
            array($id_user));
        if (!$r) {
            $this->errMsg = $this->_DB->errMsg;
            return $r;
        }
        
        $r = $this->_DB->genQuery(
            'DELETE FROM portknock_user_auth WHERE id_user = ?', 
            array($id_user));
        if (!$r) $this->errMsg = $this->_DB->errMsg;
        return $r;
    }
}
?>
