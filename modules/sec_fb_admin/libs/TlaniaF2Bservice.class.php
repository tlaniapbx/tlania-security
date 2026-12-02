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
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only
 */
  /* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Issabel version 4.0.0                                                |
  +----------------------------------------------------------------------+
  | Copyright (c) 2017 Issabel Foundation                                |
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
*/
class TlaniaF2BService {
    var $_DB;       // Referencia a la BD activa
    var $errMsg;    // Variable donde se almacenan los errores

    // Grupos de jails de la tabla jails; fb_client los asigna a jails de fail2ban
    static $jailGroups = array('asterisk', 'sshd', 'postfix', 'apache', 'cyrus');

    // Whitelist por defecto de cada jail, como en /etc/fail2ban/jail.d/tlania.conf
    const DEFAULT_IGNOREIP = '127.0.0.1 ::1';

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

    function creaTablaSiNoExiste() {
        $query = "SELECT name FROM sqlite_master WHERE type='table' AND name='jails'";
        $result = $this->_DB->fetchTable($query, true, array());
        if(count($result)==0) {
            // Debo crear la tabla
            $query = "CREATE TABLE jails (id integer primary key, name varchar(30) not null, maxretry integer, bantime integer, ignoreip text, enabled integer)";
            $result = $this->_DB->genQuery($query,array());

            if( $result == false ){
                $this->errMsg = $this->_DB->errMsg;
                return false;
            }
            foreach (self::$jailGroups as $jail) {
                $query = "INSERT INTO jails (name,maxretry,bantime,ignoreip,enabled) VALUES (?,5,12,'".self::DEFAULT_IGNOREIP."',1)";
                $result = $this->_DB->genQuery($query, array($jail));
            }
        }
    }

    /**
     * Función que devuelve el número de jails (datos) en la base de datos
     *  .
     * @return integer  0 en caso de error o el número de jails en la base de datos
     */
    function obtainNumJails()
    {
        $query  = "SELECT COUNT(*) FROM jails";

        $result = $this->_DB->getFirstRowQuery($query,false,array());
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return 0;
        }

        return $result[0];
    }


     /**
     * Función que devuelve un array con todos los jails disponibles en la base de datos
     *
     * @param integer    $limit             Valor para limitar el resultado de la consulta
     * @param integer    $offset            Valor del desplazamiento de la consulta
     *
     * @return array vacío si ocurre un error o los datos de los jails
     */
    function obtainJails($limit=null, $offset=null)
    {
        $query   = "SELECT * FROM jails";

        $arrParm = array();
        if(isset($limit)) {
            $arrParm[] = $limit;
            $arrParm[] = $offset;
            $query .= " LIMIT ? OFFSET ? ";
        }

        $result = $this->_DB->fetchTable($query, true, $arrParm);
        if($result == FALSE)
        {
            $this->errMsg = $this->_DB->errMsg;
            return array();
        }
        return $result;
    }

    /**
     * Función que actualiza los datos de un jail existente
     *
     * @param string     $id                id del jail a actualizar
     * @param string     $maxretry          máximo de reintentos del jail
     * @param string     $bantime           tiempo de bloqueo del jail
     * @param string     $ignoreip         lista de direcciones IP ignoradas
     * @param string     $enabled           habilitado o no
     *
     * @return bool      false si ocurre un error o true si el jail se actualiza correctamente
     */
    function updateJail($id, $maxretry, $bantime, $ignoreip, $enabled)
    {
        $query = "UPDATE jails SET maxretry=?, bantime=?, ignoreip=?, enabled=? ".
                 "WHERE id = ?";

        $arrParm = array($maxretry, $bantime, $ignoreip, $enabled, $id);   

        $result = $this->_DB->genQuery($query,$arrParm);

        if( $result == false ){
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }
    
        return true;
    }

    /**
     * Función que busca en la base de datos un jail existente
     *
     * @param string     $id                id del jail a buscar
     *
     * @return mixed     false si ocurre un error o un array con todos los datos del jail
     */
    function loadJail($id)
    {
        $query = "SELECT * FROM jails WHERE id = ?";
        $arrParm = array($id);
        $result = $this->_DB->fetchTable($query, true, $arrParm);

        if( $result == false ){
            $this->errMsg = $this->_DB->errMsg;
            return false;
        }

        return $result[0];
    }

    // TRUE cuando el servicio fail2ban está en ejecución
    function isActive() {
        return (self::runHelper(array('isactive')) == 0);
    }

    /* Validación compartida con fb_client (que valida otra vez como root):
     * direcciones IPv4/IPv6 o CIDRs separados por espacios o comas. Devuelve la
     * lista separada por espacios, o NULL si alguna entrada es inválida. */
    static function normalizeIgnoreIp($s)
    {
        $s = trim((string)$s);
        if ($s === '') return '';
        $list = array();
        foreach (preg_split('/[\s,]+/', $s) as $entry) {
            $regs = NULL;
            if (!preg_match('/^([0-9A-Fa-f:.]+)(?:\/(\d{1,3}))?$/D', $entry, $regs)) return NULL;
            if (filter_var($regs[1], FILTER_VALIDATE_IP) === FALSE) return NULL;
            $max = (strpos($regs[1], ':') !== FALSE) ? 128 : 32;
            if (isset($regs[2]) && ((string)(int)$regs[2] !== $regs[2] || (int)$regs[2] > $max)) return NULL;
            if (!in_array($entry, $list, TRUE)) $list[] = $entry;
        }
        return (count($list) <= 100) ? implode(' ', $list) : NULL;
    }

    /* Escribe los jails de la base de datos en /etc/fail2ban/jail.d/tlania.conf
     * mediante fb_client (root), que recarga fail2ban cuando está en ejecución.
     * Los tiempos de bloqueo se guardan en horas. Con $id solo se escribe ese jail. */
    function F2BUpdateJails(&$pDB, $id = NULL) {
        $bExito = TRUE;
        foreach ($this->obtainJails() as $datos) {
            if (!is_null($id) && (string)$datos['id'] !== (string)$id) continue;
            if (!in_array($datos['name'], self::$jailGroups, TRUE)) continue;
            $ignoreip = self::normalizeIgnoreIp($datos['ignoreip']);
            if (is_null($ignoreip)) $ignoreip = self::DEFAULT_IGNOREIP;
            $args = array('setjail', $datos['name'],
                '--enabled='.(($datos['enabled'] == '1') ? '1' : '0'),
                '--maxretry='.(int)$datos['maxretry'],
                '--bantime='.((int)$datos['bantime'] * 3600),
                '--ignoreip='.$ignoreip);
            if (self::runHelper($args) != 0) {
                $this->errMsg = _tr('Failed to update fail2ban jail').' '.$datos['name'];
                $bExito = FALSE;
            }
        }
        return $bExito;
    }

    // Ejecuta fb_client mediante tlania-helper (array argv, sin shell)
    static function runHelper(array $args)
    {
        $cmd = array_merge(array('/usr/bin/tlania-helper', 'fb_client'), $args);
        $p = proc_open($cmd, array(0 => array('file', '/dev/null', 'r'),
            1 => array('file', '/dev/null', 'w'), 2 => array('file', '/dev/null', 'w')), $pipes);
        if (!is_resource($p)) return 127;
        return proc_close($p);
    }
}
?>
