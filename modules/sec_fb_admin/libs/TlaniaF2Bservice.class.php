<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-15, last modification 2026-12-11.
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
    // Grupos con al menos un jail en jail.d/tlania.conf, según el último syncFromJailFile();
    // NULL mientras no se haya podido leer el archivo (entonces se listan todas las filas)
    var $configuredGroups = NULL;

    // Grupos de jails de la tabla jails; fb_client los asigna a jails de fail2ban
    // (cyrus ya no: Tlania no instala ese servicio y jail.d/tlania.conf no tiene jails suyos)
    static $jailGroups = array('asterisk', 'sshd', 'postfix', 'apache');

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
        if (!is_null($this->configuredGroups)) return count($this->obtainJails());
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
        // La tabla de una instalación anterior puede traer grupos sin ningún jail en fail2ban
        // (cyrus). Tras leer el archivo se listan solo los grupos que fail2ban tiene.
        if (!is_null($this->configuredGroups)) {
            $groups = $this->configuredGroups;
            $rows = array_values(array_filter($this->fetchJails(), function ($r) use ($groups) {
                return in_array((string)$r['name'], $groups, TRUE);
            }));
            return isset($limit) ? array_slice($rows, (int)$offset, (int)$limit) : $rows;
        }
        return $this->fetchJails($limit, $offset);
    }

    // Filas de la tabla jails, sin filtrar
    private function fetchJails($limit=null, $offset=null)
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

    /* La tabla jails es una copia de jail.d/tlania.conf para la interfaz web. El archivo manda:
     * lo cambian también localnets (redes locales al levantar la red) y el técnico, así que antes
     * de mostrar los jails se copian aquí sus valores actuales (fb_client getjails). Sin esto,
     * Guardar escribía la copia vieja y borraba, por ejemplo, las redes locales de la lista
     * blanca. Un valor que la interfaz no puede representar (bantime que no es un número
     * entero de horas, lista con entradas inválidas) se deja como está. */
    function syncFromJailFile()
    {
        $out = '';
        if (self::runHelper(array('getjails'), $out) != 0) return FALSE;
        $file = array();
        foreach (explode("\n", $out) as $line) {
            $f = explode("\t", $line);
            if (count($f) == 3) $file[$f[0]][$f[1]] = $f[2];
        }
        $this->configuredGroups = array_keys($file);
        foreach ($this->obtainJails() as $row) {
            if (!isset($file[$row['name']])) continue;
            $v = $file[$row['name']];
            $new = array(
                'enabled'  => (string)$row['enabled'],
                'maxretry' => (string)$row['maxretry'],
                'bantime'  => (string)$row['bantime'],
                'ignoreip' => (string)$row['ignoreip'],
            );
            if (isset($v['enabled']))
                $new['enabled'] = in_array(strtolower($v['enabled']), array('1', 'true', 'yes', 'on'), TRUE) ? '1' : '0';
            if (isset($v['maxretry']) && preg_match('/^\d{1,4}$/D', $v['maxretry']))
                $new['maxretry'] = (string)(int)$v['maxretry'];
            if (isset($v['bantime']) && preg_match('/^\d{1,9}$/D', $v['bantime'])
                && (int)$v['bantime'] > 0 && (int)$v['bantime'] % 3600 == 0)
                $new['bantime'] = (string)((int)$v['bantime'] / 3600);
            if (isset($v['ignoreip'])) {
                $ignoreip = self::normalizeIgnoreIp($v['ignoreip']);
                if (!is_null($ignoreip)) $new['ignoreip'] = $ignoreip;
            }
            if ($new['enabled'] === (string)$row['enabled'] && $new['maxretry'] === (string)$row['maxretry']
                && $new['bantime'] === (string)$row['bantime'] && $new['ignoreip'] === (string)$row['ignoreip']) continue;
            $r = $this->_DB->genQuery('UPDATE jails SET enabled=?, maxretry=?, bantime=?, ignoreip=? WHERE id = ?',
                array($new['enabled'], $new['maxretry'], $new['bantime'], $new['ignoreip'], (string)$row['id']));
            if ($r == FALSE) {
                $this->errMsg = $this->_DB->errMsg;
                return FALSE;
            }
        }
        return TRUE;
    }

    /* Direcciones bloqueadas de todos los jails conocidos (fb_client banned):
     * lista de array('jail' => ..., 'ip' => ...) en el orden de fail2ban */
    static function banned()
    {
        $out = '';
        $list = array();
        if (self::runHelper(array('banned'), $out) != 0) return $list;
        foreach (explode("\n", $out) as $line) {
            $regs = NULL;
            if (!preg_match('/^([A-Za-z0-9_.-]+) (\S+)$/D', $line, $regs)) continue;
            if (filter_var($regs[2], FILTER_VALIDATE_IP) === FALSE) continue;
            $list[] = array('jail' => $regs[1], 'ip' => $regs[2]);
        }
        return $list;
    }

    /* Casilla de una fila de IPs Bloqueadas: el nombre es el número de fila (como antes) y el
     * valor, "JAIL IP", identifica el bloqueo aunque la lista cambie antes de enviar. */
    static function banCheckbox($id, $jail, $ip)
    {
        $id = (int)$id;
        return "<input type='checkbox' name='$id' id='$id' value='".htmlspecialchars("$jail $ip", ENT_QUOTES, 'UTF-8')."'>";
    }

    /* Pares jail+IP marcados en $post (casillas "JAIL IP") que siguen en la lista $banned;
     * se ignoran los demás campos, las casillas sin par y los bloqueos que ya no existen. */
    static function selectedBans(array $post, array $banned)
    {
        $sel = array();
        foreach ($post as $key => $value) {
            if (!ctype_digit((string)$key) || !is_string($value)) continue;
            foreach ($banned as $b) {
                if ($value === $b['jail'].' '.$b['ip'] && !in_array($b, $sel, TRUE)) $sel[] = $b;
            }
        }
        return $sel;
    }

    // Desbloquea $ip en $jail (fb_client valida ambos otra vez); devuelve el estado de salida
    static function unban($jail, $ip)
    {
        return self::runHelper(array('unban', (string)$jail, (string)$ip));
    }

    /* Ejecuta fb_client mediante tlania-helper (array argv, sin shell). Con $output
     * se devuelve su stdout; si no, se descarta. */
    static function runHelper(array $args, &$output = NULL)
    {
        $cmd = array_merge(array('/usr/bin/tlania-helper', 'fb_client'), $args);
        $p = proc_open($cmd, array(0 => array('file', '/dev/null', 'r'),
            1 => array('pipe', 'w'), 2 => array('file', '/dev/null', 'w')), $pipes);
        if (!is_resource($p)) return 127;
        $output = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        return proc_close($p);
    }
}
?>
