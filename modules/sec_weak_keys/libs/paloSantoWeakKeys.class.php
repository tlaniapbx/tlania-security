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
  | Issabel version 4.0.0-31                                             |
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
  $Id: paloSantoWeakKeys.class.php, Thu 20 May 2021 09:00:36 AM EDT, nicolas@issabel.com
*/
class paloSantoWeakKeys {
    var $_DB;      // Referencia a la BD activa
    var $errMsg;   // Variable donde se almacenan los errores


    /**
     * Constructor de la clase, recibe como parámetro la base de datos, que se guarda en la variable de clase $_DB
     *  .
     * @param string    $pDB     objeto de la clase paloDB    
     */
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

    /*AQUÍ VAN SUS FUNCIONES*/

    /**
     * Dispositivos con secret: los dispositivos chan_sip y PJSIP lo guardan en la tabla
     * sip (tlaniaPBX core_devices_addsip(), palabra clave 'secret'), los dispositivos
     * IAX2 en la tabla iax. Devuelve la consulta UNION y sus parámetros.
     */
    private function _secretsQuery($filter_field, $filter_value)
    {
        $where = '';
        $param = array();
        if ((string)$filter_field != '' && (string)$filter_value != '') {
            $where = ' AND d.id LIKE ?';
            $param = array($filter_value.'%', $filter_value.'%');
        }
        $query =
            "SELECT d.id AS id, d.description AS description, d.tech AS tech, s.data AS data ".
            "FROM devices d INNER JOIN sip s ON s.id = d.id AND s.keyword = 'secret' ".
            "WHERE d.tech IN ('sip', 'pjsip')$where ".
            "UNION ALL ".
            "SELECT d.id AS id, d.description AS description, d.tech AS tech, x.data AS data ".
            "FROM devices d INNER JOIN iax x ON x.id = d.id AND x.keyword = 'secret' ".
            "WHERE d.tech = 'iax2'$where";
        return array($query, $param);
    }

    /**
     * Función que devuelve el número de dispositivos sip, pjsip o iax2 con secret
     *
     * @param string    $filter_field       cadena que indica el filtro aplicado
     * @param string    $filter_value       cadena que contiene el valor del filtro
     *
     * @return integer  0 en caso de error o el número de dispositivos
     */
    function getNumWeakKeys($filter_field,$filter_value)
    {
        list($query, $param) = $this->_secretsQuery($filter_field, $filter_value);
        $result = $this->_DB->getFirstRowQuery("SELECT COUNT(*) FROM ($query) w", FALSE, $param);
        if (!is_array($result) || count($result) == 0) {
            $this->errMsg = $this->_DB->errMsg;
            return 0;
        }
        return (int)$result[0];
    }

    /**
     * Función que devuelve los dispositivos sip, pjsip e iax2 con su secret
     *
     * @param integer    $limit             Valor para limitar el resultado de la consulta
     * @param integer    $offset            Valor del desplazamiento de la consulta
     * @param string     $filter_field      cadena que indica el filtro aplicado
     * @param string     $filter_value      cadena que contiene el valor del filtro
     *
     * @return array   filas (id, description, tech, data) ordenadas por extensión
     */
    function getWeakKeys($limit,$offset,$filter_field,$filter_value)
    {
        list($query, $param) = $this->_secretsQuery($filter_field, $filter_value);
        $param[] = (int)$limit;
        $param[] = (int)$offset;
        $result = $this->_DB->fetchTable(
            "SELECT * FROM ($query) w ORDER BY LENGTH(id), id LIMIT ? OFFSET ?", TRUE, $param);
        if (!is_array($result)) {
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result;
    }

    /**
     * Función que busca en la base de datos un dispositivo existente con su respectiva clave
     *
     * @param string     $id                id del dispositivo a buscar
     *
     * @return mixed     null si ocurre un error o un array (id, description, tech, data)
     */
    function getWeakKeyById($id)
    {
        $device = $this->_DB->getFirstRowQuery("SELECT id,tech FROM devices WHERE id=?", TRUE, array((string)$id));
        if (!is_array($device) || count($device) == 0) {
            $this->errMsg = $this->_DB->errMsg;
            return null;
        }
        $table = self::_secretTable($device['tech']);
        if (is_null($table)) return array();
        $result = $this->_DB->getFirstRowQuery(
            "SELECT d.id AS id, d.description AS description, d.tech AS tech, t.data AS data ".
            "FROM devices d INNER JOIN $table t ON t.id = d.id AND t.keyword = 'secret' WHERE d.id = ?",
            TRUE, array((string)$id));
        if (!is_array($result)) {
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result;
    }

    /** Tabla que contiene el secret de una tecnología de dispositivo, NULL si no se audita. */
    private static function _secretTable($tech)
    {
        if ($tech == 'sip' || $tech == 'pjsip') return 'sip';
        if ($tech == 'iax2') return 'iax';
        return NULL;
    }

    /**
     * Función que actualiza la clave de un dispositivo existente en la base de datos
     *
     * @param array     $arrValues        array que contiene la nueva clave y el id del dispositivo
     * @param string    $tech             tecnología del dispositivo (sip, pjsip o iax2)
     *
     * @return bool     false si ocurre un error o true si la clave se actualiza correctamente
     */
    function saveNewKey($arrValues, $tech)
    {
        $table = self::_secretTable($tech);
        if (is_null($table)) {
            $this->errMsg = _tr('Unsupported device technology');
            return FALSE;
        }
        $arrParam = array((string)$arrValues['new_key'], (string)$arrValues['id']);
        $result = $this->_DB->genQuery("UPDATE $table SET data = ? WHERE id = CAST(? AS CHAR) AND keyword = 'secret'", $arrParam);
        if ($result == FALSE) {
            $this->errMsg = $this->_DB->errMsg;
            return FALSE;
        }
        return TRUE;
    }
}

/**
 * Regla de clave débil: el secret debe diferir de la extensión y tener al
 * menos 5 caracteres. Devuelve "OK" o los motivos.
 */
if (!function_exists('getMensaje')) {
function getMensaje($extension,$key)
{
    $mensaje = "";
    if($extension == $key)
        $mensaje.=_tr("Same Key");
    if(strlen((string)$key) < 5) {
        if($mensaje == "")
            $mensaje.=_tr("Short Key");
        else
            $mensaje.=", "._tr("Short Key");
    }
    if($mensaje == "")
        $mensaje = "OK";
    return $mensaje;
}
}
?>
