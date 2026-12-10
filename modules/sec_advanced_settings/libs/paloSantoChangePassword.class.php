<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-15, last modification 2026-11-22.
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
  | Issabel version 4.0.4-5                                              |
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
  $Id: paloSantoChangePassword.class.php, Thu 20 May 2021 09:01:03 AM EDT, nicolas@issabel.com
  */  
  
class paloSantoAdvancedSecuritySettings{
    // Longitud mínima de la contraseña de admin y de asteriskuser (C-01)
    const MIN_PASSWORD_LENGTH = 12;

    var $_DB;
    var $errMsg;
    var $arrConf;

    function __construct($arrConf, &$pDB=null)
    {
	$this->arrConf = $arrConf;
        // Se recibe como parámetro una referencia a una conexión paloDB
	if(isset($pDB)){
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
    }
    
    function changeTlaniaPBXPassword($ipbx_password, $arrConf)
    {
      // Sin transacción: ALTER USER confirma implícitamente en MariaDB (un
      // commit()/rollBack() de PDO posterior lanza una excepción). Cuando un paso falla, los
      // anteriores se deshacen con los valores leídos antes de empezar, de modo que
      // MariaDB y los archivos de configuración nunca queden en desacuerdo.
      // Una contraseña corta se rechaza antes de cambiar nada (la GUI ya la valida)
      if (strlen((string)$ipbx_password) < self::MIN_PASSWORD_LENGTH) {
          $this->errMsg = _tr("The password must have at least 12 characters.");
          return false;
      }
      $row = $this->_DB->getFirstRowQuery("SELECT password_sha1 FROM ampusers WHERE username = 'admin'", TRUE);
      $oldHash = (is_array($row) && isset($row['password_sha1'])) ? (string)$row['password_sha1'] : NULL;
      $oldDbPassword = $this->currentDatabasePassword();

      //Paso #1: Actualizar la clave del usuario Admin.
      if (!$this->updateTlaniaPBXPasswordAdmin($ipbx_password)) return false;
      //Paso #2: Asignar el password ingresado al usuario asteriskuser.
      if (!$this->createAsteriskUser($ipbx_password)) {
          $this->restoreAdminHash($oldHash);
          return false;
      }
      //Paso #3: Actualizar los archivos de configuración.
      $result = $this->updateConfFiles($ipbx_password,$arrConf);
      if (!$result['result']) {
          $sErr = $this->errMsg;
          if (!is_null($oldDbPassword)) $this->createAsteriskUser($oldDbPassword);
          $this->restoreAdminHash($oldHash);
          $this->errMsg = $sErr;
      }
      return $result;
    }

    /* Contraseña de asteriskuser en la configuración de tlaniaPBX, o NULL. */
    private function currentDatabasePassword()
    {
        $sFile = isset($this->arrConf['ipbx_conf']) ? $this->arrConf['ipbx_conf'] : '/etc/tlaniapbx.conf';
        $s = is_readable($sFile) ? (string)file_get_contents($sFile) : '';
        $regs = NULL;
        if (preg_match("/^\\\$amp_conf\\['AMPDBPASS'\\]\\s*=\\s*'((?:[^'\\\\]|\\\\.)*)'\\s*;/m", $s, $regs))
            return stripcslashes($regs[1]);
        return NULL;
    }

    private function restoreAdminHash($oldHash)
    {
        if (is_null($oldHash)) return;
        $this->_DB->genQuery("UPDATE ampusers SET password_sha1 = ? WHERE username = 'admin'", array($oldHash));
    }

    private function updateTlaniaPBXPasswordAdmin($ipbx_password)
    {
      $arrParam[] = $ipbx_password;
      $query = "UPDATE ampusers SET password_sha1=sha1(?) WHERE username = 'admin' ";

      $result=$this->_DB->genQuery($query,$arrParam);
      if($result == FALSE){
	  $this->errMsg = $this->_DB->errMsg;
      }
      return $result;
    }
    
   private function createAsteriskUser($ipbx_password)
   {
        // La contraseña viaja como parámetro enlazado, nunca dentro del SQL.
        $query = "ALTER USER 'asteriskuser'@'localhost' IDENTIFIED BY ?";

        $result=$this->_DB->genQuery($query, array($ipbx_password));
        if($result == FALSE){
            $this->errMsg = $this->_DB->errMsg;
        }
        return $result;
   }
    
   private function updateConfFiles($ipbx_password,$arrConf){
        // La contraseña llega al helper por stdin, no por su línea de comandos
        // (visible para todos los usuarios locales en la lista de procesos).
        list($retval, $output) = static::runHelper(
            array('/usr/bin/tlania-helper', 'setadminpwd', '--stdin'), $ipbx_password."\n");
        $arrResult = array(
            'result'            => ($retval == 0),
            'arrUpdateFiles'    =>  array(),
        );        
        foreach ($output as $sLinea) {
            $regs = NULL;
            if (preg_match('/^CHANGED (.+)/', trim($sLinea), $regs))
        	   $arrResult['arrUpdateFiles'][] = $regs[1]; 
        }
        return $arrResult;
   }

   function updateStatusTlaniaPBXFrontend($status_ipbx_frontend)
   {
      //Actualizar la clave ActivatedTlaniaPBX.
      $pDBSettings = new paloDB($this->arrConf['tlania_dsn']["settings"]);
      return (set_key_settings($pDBSettings,"activatedTlaniaPBX",$status_ipbx_frontend));
   }

   function isActivatedTlaniaPBXFrontend()
   {
      $pDBSettings = new paloDB($this->arrConf['tlania_dsn']["settings"]);
      return (get_key_settings($pDBSettings,"activatedTlaniaPBX"));
   }

    /**
     * Anonymous SIP es un ajuste de chan_sip (allowguest): no aplica en
     * Asterisk 21+ (solo PJSIP), donde chan_sip.so no está instalado.
     */
    static function isAnonymousSIPApplicable()
    {
        // primero el directorio de módulos de la capa de plataforma, luego los candidatos de EL
        $dirs = array();
        if (!class_exists('TlaniaPlatform', FALSE) && is_file('/usr/share/tlania/libs/TlaniaPlatform.class.php'))
            require_once '/usr/share/tlania/libs/TlaniaPlatform.class.php';
        if (class_exists('TlaniaPlatform', FALSE)) {
            try {
                $dirs[] = TlaniaPlatform::get('dir.asterisk_modules');
            } catch (RuntimeException $e) {
                // sin capa utilizable: solo los candidatos heredados de abajo
            }
        }
        $dirs[] = '/usr/lib64/asterisk/modules';
        $dirs[] = '/usr/lib/asterisk/modules';
        foreach ($dirs as $d) {
            if (is_file("$d/chan_sip.so")) return TRUE;
        }
        return FALSE;
    }

    function isActivatedAnonymousSIP()
    {
        if (!self::isAnonymousSIPApplicable()) return FALSE;
        $bValorPrevio = TRUE;   // allowguest es yes hasta encontrar seteo
        $sFile = '/etc/asterisk/sip_general_additional.conf';
        $lineas = is_readable($sFile) ? file($sFile) : array();
        foreach ($lineas as $sLinea) {
            $regs = NULL;
            if (preg_match('/^allowguest\s*=\s*(\S+)$/', trim($sLinea), $regs)) {
                $bValorPrevio = in_array(strtolower($regs[1]), array('yes', '1', 'true'));
            }
        }
        return $bValorPrevio;
    }
    
    function updateStatusAnonymousSIP($bNuevoEstado)
    {
        if (!self::isAnonymousSIPApplicable()) return FALSE;
        list($retval) = self::runHelper(array('/usr/bin/tlania-helper', 'anonymoussip',
            ($bNuevoEstado ? '--enable' : '--disable')));
        return ($retval == 0);
    }

    /**
     * Ejecuta un programa con un array argv (sin shell); $stdin se escribe en su
     * entrada estándar. Devuelve array(código de salida, líneas de salida incl. stderr).
     */
    static function runHelper(array $argv, $stdin = '')
    {
        $pipes = NULL;
        $proc = @proc_open($argv, array(   // programa inexistente: FALSE, salida 127
            0 => array('pipe', 'r'),
            1 => array('pipe', 'w'),
            2 => array('pipe', 'w'),
        ), $pipes);
        if (!is_resource($proc)) return array(127, array());
        fwrite($pipes[0], $stdin);
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]).stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $rc = proc_close($proc);
        $out = rtrim((string)$out);
        return array($rc, ($out === '') ? array() : explode("\n", $out));
    }
}
?>
