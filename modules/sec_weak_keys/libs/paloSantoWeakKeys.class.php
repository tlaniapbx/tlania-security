<?php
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
    var $_DB;      // Reference to the active DB
    var $errMsg;   // Variable where the errors are stored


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

    /*HERE YOUR FUNCTIONS*/

    /**
     * Devices with a secret: chan_sip and PJSIP devices keep it in the sip
     * table (issabelPBX core_devices_addsip(), keyword 'secret'), IAX2
     * devices in the iax table. Returns the UNION query and its parameters.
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
     * Function that returns the number of sip, pjsip or iax2 devices with a secret
     *
     * @param string    $filter_field       string that indicates the filter applying
     * @param string    $filter_value       string that has the value of the filter
     *
     * @return integer  0 in case of an error or the number of devices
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
     * Function that returns the sip, pjsip and iax2 devices with their secret
     *
     * @param integer    $limit             Value to limit the result of the query
     * @param integer    $offset            Value for the offset of the query
     * @param string     $filter_field      string that indicates the filter applying
     * @param string     $filter_value      string that has the value of the filter
     *
     * @return array   rows (id, description, tech, data) ordered by extension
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
     * Function that searches in the database an existing device with its respective key
     *
     * @param string     $id                id of the device to be searched
     *
     * @return mixed     null if an error occurs or an array (id, description, tech, data)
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

    /** Table holding the secret of a device technology, NULL when not audited. */
    private static function _secretTable($tech)
    {
        if ($tech == 'sip' || $tech == 'pjsip') return 'sip';
        if ($tech == 'iax2') return 'iax';
        return NULL;
    }

    /**
     * Function that updates the key of an existing device in the database
     *
     * @param array     $arrValues        array that contains the new key and the id of the device
     * @param string    $tech             technology of the device (sip, pjsip or iax2)
     *
     * @return bool     false if an error occurs or true if the key is correctly updated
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
 * Weak-key rule: the secret must differ from the extension and have at
 * least 5 characters. Returns "OK" or the reasons.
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
