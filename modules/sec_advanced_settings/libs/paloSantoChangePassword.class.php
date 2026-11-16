<?php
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
    
    function changeIssabelPBXPassword($ipbx_password, $arrConf)
    {
      //--------------------------- Begin Transaction --------------------------------
      //Paso #1: Actualizar la clave del usuario Admin.
      $this->_DB->beginTransaction();
      $resultUpdatePass = $this->updateIssabelPBXPasswordAdmin($ipbx_password);
      if(!$resultUpdatePass){
	  $this->_DB->rollBack();
          return false;
      }
      //Paso #2: Crear el usuario asteriskuser y asignarle el password ingresado.
      $resultCreateUser = $this->createAsteriskUser($ipbx_password);
      if(!$resultCreateUser){
	  $this->_DB->rollBack();
          return false;
      }
      //Paso #3: Actualizar los archivos de configuración.
      $resultUpdateConfFiles = $this->updateConfFiles($ipbx_password,$arrConf);
      if(!$resultUpdateConfFiles['result']){
	 $this->_DB->rollBack();
         return $resultUpdateConfFiles;
      }
      $this->_DB->commit();
      //--------------------------- End Transaction --------------------------------
      return $resultUpdateConfFiles;
    }

    private function updateIssabelPBXPasswordAdmin($ipbx_password)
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
        // The password travels as a bound parameter, never inside the SQL.
        $query = "ALTER USER 'asteriskuser'@'localhost' IDENTIFIED BY ?";

        $result=$this->_DB->genQuery($query, array($ipbx_password));
        if($result == FALSE){
            $this->errMsg = $this->_DB->errMsg;
        }
        return $result;
   }
    
   private function updateConfFiles($ipbx_password,$arrConf){
        // The password goes to the helper on stdin, not on its command line
        // (visible to every local user in the process list).
        list($retval, $output) = self::runHelper(
            array('/usr/bin/issabel-helper', 'setadminpwd', '--stdin'), $ipbx_password."\n");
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

   function updateStatusIssabelPBXFrontend($status_ipbx_frontend)
   {
      //Actualizar la clave ActivatedIssabelPBX.
      $pDBSettings = new paloDB($this->arrConf['issabel_dsn']["settings"]);
      return (set_key_settings($pDBSettings,"activatedIssabelPBX",$status_ipbx_frontend));
   }

   function isActivatedIssabelPBXFrontend()
   {
      $pDBSettings = new paloDB($this->arrConf['issabel_dsn']["settings"]);
      return (get_key_settings($pDBSettings,"activatedIssabelPBX"));
   }

    /**
     * Anonymous SIP is a chan_sip setting (allowguest): it does not apply on
     * Asterisk 21+ (PJSIP only), where chan_sip.so is not installed.
     */
    static function isAnonymousSIPApplicable()
    {
        foreach (array('/usr/lib64/asterisk/modules/chan_sip.so', '/usr/lib/asterisk/modules/chan_sip.so') as $f) {
            if (is_file($f)) return TRUE;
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
        list($retval) = self::runHelper(array('/usr/bin/issabel-helper', 'anonymoussip',
            ($bNuevoEstado ? '--enable' : '--disable')));
        return ($retval == 0);
    }

    /**
     * Run a program with an argv array (no shell); $stdin is written to its
     * standard input. Returns array(exit code, output lines incl. stderr).
     */
    static function runHelper(array $argv, $stdin = '')
    {
        $pipes = NULL;
        $proc = proc_open($argv, array(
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
