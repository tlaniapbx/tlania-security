<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-15, last modification 2026-11-19.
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
  $Id: paloSantoPortService.class.php, Thu 20 May 2021 08:53:45 AM EDT, nicolas@issabel.com
*/
require_once "modules/sec_ports/libs/paloSantoFirewallInput.class.php";

class paloSantoPortService {
    var $_DB;       // Referencia a la BD activa
    var $errMsg;    // Variable donde se almacenan los errores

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
     * Valida una definición de puerto tal como se ingresa en la GUI. port2 es el
     * extremo final opcional de un rango TCP/UDP.
     *
     * @return string   '' cuando es válida, en otro caso el mensaje de error
     */
    function validatePort($name, $protocol, $port1, $port2, $type, $code, $protocol_number)
    {
        $V = 'paloSantoFirewallInput';
        $name = (string)$name;
        $protocol = (string)$protocol;
        if (!$V::isPortProtocol($protocol)) return _tr('Invalid protocol');
        if (trim($name) === '') return _tr('The name can not be empty');
        if (!$V::isPortName($name)) return _tr('Invalid name');
        switch ($protocol) {
        case 'TCP':
        case 'UDP':
            $port1 = (string)$port1;
            $port2 = (string)$port2;
            if ($port1 === '') return _tr('The name and the port can not be empty fields');
            $spec = ($port2 === '') ? $port1 : "$port1:$port2";
            if (!$V::isPort($port1) || ($port2 !== '' && !$V::isPort($port2)) || !$V::isPortSpec($spec))
                return _tr('Ports must be numbers between 1 and 65535 and a range must go from the lower to the higher port');
            break;
        case 'ICMP':
            if ((string)$type === '' || (string)$code === '')
                return _tr('The name, type and code can not be empty fields');
            if (!$V::isIcmpType((string)$type) || !$V::isByte($code))
                return _tr('Invalid ICMP type or code');
            break;
        case 'IP':
            if ((string)$protocol_number === '')
                return _tr('The name and the protocol number can not be empty fields');
            if (!$V::isByte($protocol_number)) return _tr('Invalid protocol number');
            break;
        }
        return '';
    }

    /**
     * Función que devuelve el número de puertos (datos) en la base de datos
     *  .
     * @param string    $field_type        cadena que indica el filtro aplicado (por nombre o por protocolo)
     * @param string    $field_pattern     cadena que contiene el patrón del filtro
     *
     * @return integer  0 en caso de error o el número de puertos en la base de datos
     */
    function ObtainNumPuertos($field_type, $field_pattern)
    {
        $query  = "SELECT COUNT(*) FROM port ";
        $arrParm = null;
        if( strlen($field_pattern) != 0 ){
            if( $field_type == 'name' ){
                $arrParm = array("%$field_pattern%");
                $query .= "WHERE name LIKE ? ";
            }
            else if( $field_type == 'protocol' ){
                $arrParm = array("%$field_pattern%");
                $query .= "WHERE protocol LIKE ? ";
            }
        }

        $result = $this->_DB->getFirstRowQuery($query,false,$arrParm);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return 0;
        }

        return $result[0];
    }

     /**
     * Función que devuelve un array con todos los puertos disponibles en la base de datos
     *
     * @param integer    $limit             Valor para limitar el resultado de la consulta
     * @param integer    $offset            Valor del desplazamiento de la consulta
     * @param string     $field_type        cadena que indica el filtro aplicado (por nombre o por protocolo)
     * @param string     $field_pattern     cadena que contiene el patrón del filtro
     *
     * @return array   vacío si ocurre un error o los datos de los puertos
     */
    function ObtainPuertos($limit, $offset, $field_type, $field_pattern)
    {
        $query   = "SELECT * FROM port ";
        if( strlen($field_pattern) != 0 ){
            if( $field_type == 'name' ){
                $arrParm = array("%$field_pattern%");
                $query .= "WHERE name LIKE ? ";
            }
            else if( $field_type == 'protocol' ){
                $arrParm = array("%$field_pattern%");
                $query .= "WHERE protocol LIKE ? ";
            }
        }
        $arrParm[] = $limit;
        $arrParm[] = $offset;
        $query .= "LIMIT ? OFFSET ? ";

        $result = $this->_DB->fetchTable($query, true, $arrParm);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result;
    }

    /**
     * Función que guarda un puerto nuevo en la base de datos
     *
     * @param string     $name              Nombre del protocolo a guardar
     * @param string     $protocol          Tipo de protocolo a guardar (TCP, UDP, ICMP, IP)
     * @param string     $port              Número del puerto (solo para TCP o UDP)
     * @param string     $type              Tipo de protocolo ICMP (solo para ICMP)
     * @param string     $code              Código del protocolo ICMP (solo para ICMP)
     * @param string     $protocol_number   Número del protocolo IP (solo para IP)
     * @param string     $comment           Un comentario sobre el puerto a guardar
     *
     * @return bool      false si ocurre un error o true si el puerto se guarda correctamente
     */
    function savePuertos($name, $protocol, $port, $type, $code, $protocol_number, $comment)
    {
        if($protocol == "TCP" || $protocol == "UDP"){
            $arrParm = array($name,$protocol,$port,$comment);
        }
        elseif($protocol == "ICMP"){
            $value = $type.":".$code;
            $arrParm = array($name,$protocol,$value,$comment);
        }
        else
            $arrParm = array($name,$protocol,$protocol_number,$comment);
        $query = "INSERT INTO port(name,protocol,details,comment) ".
                 "VALUES(?,?,?,?)";
        $result = $this->_DB->genQuery($query,$arrParm);

        if( $result == false ){
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }

        return true;
    }

    /**
     * Función que actualiza los datos de un puerto existente
     *
     * @param string     $id                id del puerto a actualizar
     * @param string     $name              Nuevo nombre a asignar al puerto
     * @param string     $protocol          Nuevo protocolo a asignar al puerto
     * @param string     $port              Nuevo número de puerto a asignar (solo para TCP o UDP)
     * @param string     $type              Nuevo tipo de puerto a asignar (solo para ICMP)
     * @param string     $code              Nuevo código de puerto a asignar (solo para ICMP)
     * @param string     $protocol_number   Nuevo número de protocolo IP a asignar (solo para IP)
     * @param string     $comment           Nuevo comentario a asignar
     *
     * @return bool      false si ocurre un error o true si el puerto se actualiza correctamente
     */
    function updatePuertos($id, $name, $protocol, $port, $type, $code, $protocol_number, $comment, &$desactivated)
    {
        $query = "UPDATE port SET name=?, protocol=?, details=?, comment=? ".
                 "WHERE id = ?";

        if($protocol == "TCP" || $protocol == "UDP"){
            $arrParm = array($name,$protocol,$port,$comment,$id);
        }
        elseif($protocol == "ICMP"){
            $value = $type.":".$code;
            $arrParm = array($name,$protocol,$value,$comment,$id);
        }
        else
            $arrParm = array($name,$protocol,$protocol_number,$comment,$id);
        

        $result = $this->_DB->genQuery($query,$arrParm);

        if( $result == false ){
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }
	$query = "SELECT * FROM filter WHERE sport=? OR dport=? OR icmp_type=? OR number_ip=?";
	$result = $this->_DB->fetchTable($query, true, array($id,$id,$id,$id));
	if( $result === false ){
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }
	if(is_array($result) && count($result)>0){
	    $query = "UPDATE tmp_execute SET exec_in_sys = 0";
	    $genQuery = $this->_DB->genQuery($query);
	    if( $genQuery == false ){
		$this->errMsg = $this->_DB->errMsg;
		return false;
	    }
	    foreach($result as $key => $rule){
		$arrParam = array();
		$arrParam[] = $protocol;
		$query = "UPDATE filter SET protocol=?";
		if(($protocol == "TCP" || $protocol == "UDP") && ($rule["protocol"] == "ICMP" || $rule["protocol"] == "IP")){
		    $query .= ", activated=0";
		    $desactivated = true;
		}

		if($protocol == "TCP" || $protocol == "UDP"){
		    if($rule["protocol"] == "TCP" || $rule["protocol"] == "UDP")
			$query .= ", icmp_type='', number_ip=''";
		    else{
			$query .= ", sport=?, dport=?, icmp_type='', number_ip=''";
			$arrParam[] = $id;
			$arrParam[] = $id;
		    }
		}
		elseif($protocol == "ICMP"){
		    $query .= ", sport='', dport='', icmp_type=?, number_ip=''";
		    $arrParam[] = $id;
		}
		else{
		    $query .= ", sport='', dport='', icmp_type='', number_ip=?";
		    $arrParam[] = $id;
		}
		$query .= " WHERE id=?";
		$arrParam[] = $rule["id"];
		$result = $this->_DB->genQuery($query,$arrParam);
		if( $result == false ){
		    $this->errMsg = $this->_DB->errMsg;
		    return false;
		}
	    }
	}
        return true;
    }

    /**
     * Función que indica si un puerto ya está guardado en la base de datos
     *
     * @param string     $protocol          Protocolo a comparar
     * @param string     $port              Puerto a comparar (solo para TCP o UDP)
     * @param string     $type              Tipo de puerto a comparar (solo para ICMP)
     * @param string     $code              Código de puerto a comparar (solo para ICMP)
     * @param string     $protocol_number   Número de protocolo ip a comparar (solo para IP)
     * @param string     $id_except         id a comparar
     * 
     * @return bool      false si el puerto no existe o true si ya está en la base de datos
     */
    function hasPuerto($protocol, $port, $type, $code, $protocol_number, &$name, $id_except = 0)
    {
        if($protocol == "TCP" || $protocol == "UDP")
            $value = $port;
        elseif($protocol == "ICMP")
            $value = $type.":".$code;
        else
            $value = $protocol_number;
        $arrParm = array($protocol,$value);
        $query = "SELECT * ".
                 "FROM port ".
                 "WHERE protocol=? AND details=? ";

        if( $id_except != 0 ){
            $arrParm[] = $id_except;
            $query .= " AND id <> ? ";
        }
        $result = $this->_DB->getFirstRowQuery($query, true, $arrParm);

        if( $result == false )
            return false;
	$name = $result["name"];
        return true;
    }

    /**
     * Indica si ya existe otro puerto con el mismo nombre, sin distinguir mayúsculas.
     *
     * @param string     $name              Nombre a buscar
     * @param string     $id_except         id del puerto que se edita (no cuenta como repetido)
     *
     * @return bool      true si el nombre ya está en uso por otro puerto
     */
    function hasPortName($name, $id_except = 0)
    {
        $arrParm = array(trim((string)$name));
        $query = "SELECT id FROM port WHERE lower(trim(name)) = lower(?)";
        if ($id_except != 0) {
            $arrParm[] = $id_except;
            $query .= " AND id <> ?";
        }
        $result = $this->_DB->getFirstRowQuery($query, true, $arrParm);
        return is_array($result) && count($result) > 0;
    }

    /**
     * Función que busca en la base de datos un puerto existente
     *
     * @param string     $id                id del puerto a buscar
     *
     * @return mixed     false si ocurre un error o un array con todos los datos del puerto
     */
    function loadPuerto($id)
    {
        $query = "SELECT * FROM port WHERE id = ?";
        $arrParm = array($id);
        $result = $this->_DB->fetchTable($query, true, $arrParm);

        if( $result == false ){
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }

        return $result[0];
    }

    /**
     * Función que elimina un puerto de la base de datos
     *
     * @param string     $id                id del puerto a eliminar
     *
     * @return bool      false si ocurre un error o true si el puerto se elimina correctamente
     */
    function deletePuerto($id)
    {
        $query = "DELETE FROM port WHERE id = ?";
        $arrParm = array($id);
        $result = $this->_DB->genQuery($query,$arrParm);

        if( $result == false ){
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }

        return true;
    }

    /**
     * Función que busca todos los números de puerto TCP o UDP en la base de datos
     *
     * @return array      un array vacío si ocurre un error o un array con los datos de los números de puerto TCP o UDP si todo va bien
     */
    function getTCPortNumbers()
    {
        $query = "SELECT id,name FROM port WHERE protocol = 'TCP'";
        $result = $this->_DB->fetchTable($query, true);
        if( $result == false ){
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result;
    }

    function getUDPortNumbers()
    {
        $query = "SELECT id,name FROM port WHERE protocol = 'UDP'";
        $result = $this->_DB->fetchTable($query, true);
        if( $result == false ){
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result;
    }

    /**
     * Función que busca todos los tipos del protocolo ICMP disponibles en la base de datos
     *
     * @return array      un array vacío si ocurre un error o un array con los datos del tipo del protocolo ICMP si todo va bien
     */
    function getICMPType()
    {
        $query = "SELECT id,name FROM port WHERE protocol = 'ICMP'";
        $result = $this->_DB->fetchTable($query, true);
        if( $result == false ){
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result;
    }

    /**
     * Función que busca todos los protocol_numbers de IP disponibles en la base de datos
     *
     * @return array      un array vacío si ocurre un error o un array con los datos del protocol_number de IP si todo va bien
     */
    function getIPProtNumber()
    {
        $query = "SELECT id,name FROM port WHERE protocol = 'IP'";
        $result = $this->_DB->fetchTable($query, true);
        if( $result == false ){
            $this->errMsg = $this->_DB->errMsg;
            return array();
        } 
        return $result;
    }

    function isPortInService($id, &$port)
    {
        $query = "SELECT COUNT(*) FROM filter WHERE sport=? OR dport=? OR icmp_type=? OR number_ip=?";
        $result = $this->_DB->getFirstRowQuery($query,false,array($id,$id,$id,$id));

        if ($result===FALSE) {
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }
        if ($result[0] > 0) {
            // Verificar si el puerto se usa en regla de portknocking
            $result = $this->_DB->getFirstRowQuery(
                'SELECT COUNT(*) FROM portknock_user_auth WHERE id_port = ?', 
                FALSE, array($id));
            if ($result===FALSE) {
                $this->errMsg = $this->_DB->errMsg;
                return false;
            }
            return ($result[0] > 0);
        } else
            return false;
    }
}
?>
