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
 * SPDX-FileCopyrightText: Copyright (c) 2006 Palosanto Solutions S. A.
 * SPDX-FileCopyrightText: The Initial Developer of the Original Code is PaloSanto Solutions
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only
 */
  /* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Issabel version 4.0.4-5                                               |
  | http://www.issabel.org                                               |
  +----------------------------------------------------------------------+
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
  $Id: index.php,v 1.1 2011-05-13 11:05:31 Estefanía Morán Meza emoran@palosanto.com Exp $ */
//incluir el framework de tlania
include_once "libs/paloSantoGrid.class.php";
include_once "libs/paloSantoForm.class.php";
include_once "libs/paloSantoJSON.class.php";
require_once("libs/misc.lib.php");

function _moduleContent(&$smarty, $module_name)
{
    //incluir archivos del módulo
    include_once "modules/$module_name/configs/default.conf.php";
    include_once "modules/sec_ports/libs/paloSantoSecurityCsrf.lib.php";
    include_once "modules/$module_name/libs/paloSantoChangePassword.class.php";

    load_language_module($module_name);

    //variables globales
    global $arrConf;
    global $arrConfModule;
    $arrConf = array_merge($arrConf,$arrConfModule);

    //ruta de las plantillas personalizadas
    $base_dir=dirname($_SERVER['SCRIPT_FILENAME']);
    $templates_dir=(isset($arrConf['templates_dir']))?$arrConf['templates_dir']:'themes';
    $local_templates_dir="$base_dir/modules/$module_name/".$templates_dir.'/'.$arrConf['theme'];

    //recurso de conexión
    $pDB = new paloDB($arrConf['dsn_conn_database']);

    //acciones
    $action = getAction();
    $content = "";

    // Todo cambio de configuración debe ser un POST con el token de sesión
    $csrfError = secCsrfGuard($action != 'view_form');
    if (!is_null($csrfError)) {
        if ($action == 'update_advanced_security_settings') {
            $smarty->assign("mb_title", _tr("Error"));
            $smarty->assign("mb_message", $csrfError);
            secCsrfDropRequest();
            $action = getAction();
        } else {
            $jsonObject = new PaloSantoJSON();
            $jsonObject->set_message(array(
                'result'        => FALSE,
                'button_title'  => _tr("Dismiss"),
                'message_title' => _tr("Error").":<br/>",
                'message'       => htmlspecialchars($csrfError, ENT_QUOTES, 'UTF-8'),
            ));
            Header('Content-Type: application/json');
            return $jsonObject->createJSON();
        }
    }

    switch($action){
        case "update_advanced_security_settings":
            $content = updateAdvancedSecuritySettings($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
            break;
        case "update_status_ipbx_frontend":
            $content = updateStatusTlaniaPBXFrontend($arrConf);
            break;
        case "update_status_anonymous_sip":
            $content = updateStatusAnonymousSIP($arrConf);
            break;
        default: // view_form_advanced_security_settings
            $content = viewFormAdvancedSecuritySettings($smarty, $module_name, $local_templates_dir, $arrConf);
            break;
    }
    // Las acciones update_status_* responden JSON; el resto es la página de configuración
    return (strpos($action, 'update_status_') === 0) ? $content : secCsrfDecorate($content);
}

function viewFormAdvancedSecuritySettings($smarty, $module_name, $local_templates_dir, $arrConf)
{
    $pAdvancedSecuritySettings       = new paloSantoAdvancedSecuritySettings($arrConf);
    $value_ipbx_frontend             = $pAdvancedSecuritySettings->isActivatedTlaniaPBXFrontend();
    $value_anonymous_sip             = $pAdvancedSecuritySettings->isActivatedAnonymousSIP();
    $arrFormAdvancedSecuritySettings = createFieldForm();
    $oForm = new paloForm($smarty,$arrFormAdvancedSecuritySettings);

    $smarty->assign("SAVE", _tr("Save"));
    $smarty->assign("subtittle1", _tr("Enable access"));
    $smarty->assign("subtittle2", _tr("Change Password"));
    $smarty->assign("value_ipbx_frontend", $value_ipbx_frontend);
    $smarty->assign("value_anonymous_sip", $value_anonymous_sip);
    // chan_sip allowguest: no aplica en sistemas solo PJSIP (Asterisk 21+)
    $smarty->assign("anonymous_sip_applicable", paloSantoAdvancedSecuritySettings::isAnonymousSIPApplicable());
    $smarty->assign("anonymous_sip_na", _tr("Not applicable (PJSIP only, chan_sip is not installed)"));
    $smarty->assign("icon", "modules/".$module_name."/images/security_advanced_settings.png");

    // etiquetas del interruptor de encendido y apagado (las lee themes/default/js/javascript.js)
    $smarty->assign("LBL_SWITCH_ON", htmlspecialchars(_tr("Switch on"), ENT_QUOTES, 'UTF-8'));
    $smarty->assign("LBL_SWITCH_OFF", htmlspecialchars(_tr("Switch off"), ENT_QUOTES, 'UTF-8'));

    $htmlForm = $oForm->fetchForm("$local_templates_dir/form.tpl",_tr("Advanced Security Settings"), $_POST);
    $content = "<form  method='POST' style='margin-bottom:0;' action='?menu=$module_name'>".$htmlForm."</form>";
    return $content;
}

function updateStatusTlaniaPBXFrontend($arrConf)
{
    $pAdvanceSecuritySettings = new paloSantoAdvancedSecuritySettings($arrConf);
    $jsonObject               = new PaloSantoJSON();
    $statusTlaniaPBXFrontend    = getParameter("new_status_ipbx_frontend");
    $result = $pAdvanceSecuritySettings->updateStatusTlaniaPBXFrontend($statusTlaniaPBXFrontend);
    $arrData['result']       = $result;
    $arrData['button_title'] = _tr("Dismiss");
    if($statusTlaniaPBXFrontend == "1")
	$word = "enabled";
    else
	$word = "disabled";
    if($result){
	$arrData['message_title'] = _tr("Information").":<br/>";
	$arrData['message']       = _tr("Access direct to TlaniaPBX has been $word.");
    }
    else{
	$arrData['message_title'] = _tr("Error").":<br/>";
	$arrData['message']       = _tr("Access direct to TlaniaPBX has not been $word.");
    }
    $jsonObject->set_message($arrData);
    Header('Content-Type: application/json');
    return $jsonObject->createJSON();
}

function updateStatusAnonymousSIP($arrConf)
{
    $pAdvanceSecuritySettings = new paloSantoAdvancedSecuritySettings($arrConf);
    $jsonObject               = new PaloSantoJSON();
    $statusAnonymousSIP    = getParameter("new_status_anonymous_sip");
    $result = $pAdvanceSecuritySettings->updateStatusAnonymousSIP($statusAnonymousSIP);
    $arrData['result']       = $result;
    $arrData['button_title'] = _tr("Dismiss");
    if($statusAnonymousSIP == "1")
        $word = "enabled";
    else
        $word = "disabled";
    if (!paloSantoAdvancedSecuritySettings::isAnonymousSIPApplicable()) {
        $arrData['message_title'] = _tr("Error").":<br/>";
        $arrData['message']       = _tr("Not applicable (PJSIP only, chan_sip is not installed)");
    } elseif($result){
        $arrData['message_title'] = _tr("Information").":<br/>";
        $arrData['message']       = _tr("Anonymous SIP calls are now $word.");
    } else {
        $arrData['message_title'] = _tr("Error").":<br/>";
        $arrData['message']       = _tr("Anonymous SIP calls cannot be $word.");
    }
    $jsonObject->set_message($arrData);
    Header('Content-Type: application/json');
    return $jsonObject->createJSON();
}

function updateAdvancedSecuritySettings($smarty, $module_name, $local_templates_dir, &$pDB, $arrConf)
{
    $arrFormAdvancedSecuritySettings = createFieldForm();
    $oForm                           = new paloForm($smarty,$arrFormAdvancedSecuritySettings);

    //OBTENER CAMPOS
    $ipbx_password 	  = '';
    $ipbx_confirm_passwrod = '';
    if(isset($_POST["ipbx_password"]))        $ipbx_password         = getParameter("ipbx_password");
    if(isset($_POST["ipbx_confirm_passwrod"])) $ipbx_confirm_passwrod  = getParameter("ipbx_confirm_passwrod");

    //VALIDACIONES DE LA CONTRASEÑA
    $msgValidationEmptyFields = "";
    $msgValidationPassword = "";
    $msgValidationConfirPassword = "";

    //VALIDACIÓN DE CAMPOS VACÍOS
    if($ipbx_password == '')
      $msgValidationEmptyFields .= _tr("Database and Web Administration TlaniaPBX Password")."<br/>";
    if($ipbx_confirm_passwrod == '')
      $msgValidationEmptyFields .= _tr("Password Confirmation")."<br/>";

    //VALIDACIÓN DE LA CONTRASEÑA
    if(!validatePassword($ipbx_password))
      $msgValidationPassword = _tr("Password may only contain alphanumeric characters, spaces, or the following: .&-@=_!<>.");
    // longitud mínima: la misma que paloSantoAdvancedSecuritySettings::MIN_PASSWORD_LENGTH (C-01)
    elseif(strlen($ipbx_password) < 12)
      $msgValidationPassword = _tr("The password must have at least 12 characters.");

    //VALIDACIÓN DE LA CONFIRMACIÓN DE LA CONTRASEÑA
    if(!validateConfirmationPassword($ipbx_password, $ipbx_confirm_passwrod))
      $msgValidationConfirPassword = _tr("Password and confirmation do not match!");

    //MENSAJE DE ERROR
    if($msgValidationEmptyFields != '' || $msgValidationPassword != '' || $msgValidationConfirPassword != ''){
	$smarty->assign("mb_title", _tr("Validation Error"));
	if($msgValidationEmptyFields != ''){
	  $strErrorMsg = "<b>"._tr("The following fields are required").":</b><br/>";
	  $strErrorMsg .= $msgValidationEmptyFields;
	}
	else{
	  if($msgValidationPassword != ''){
	    $strErrorMsg = "<b>"._tr("The following field contain errors").":</b><br/>";
	    $strErrorMsg .= $msgValidationPassword;
	  }else{
	    $strErrorMsg = "<b>"._tr("The following field contain errors").":</b><br/>";
	    $strErrorMsg .= $msgValidationConfirPassword;
	  }
	}
        $smarty->assign("mb_message", $strErrorMsg);
    }
    else{
        //GUARDAR CONFIGURACIONES
	$pAdvancedSecuritySettings = new paloSantoAdvancedSecuritySettings($arrConf,$pDB);
        //Guardar la configuración ChangePassword
	$resultChangePass = $pAdvancedSecuritySettings->changeTlaniaPBXPassword($ipbx_password, $arrConf);
	if(is_array($resultChangePass) && isset($resultChangePass['result']) && $resultChangePass['result']){
	    $smarty->assign("mb_title", _tr("Information").":");
	    $messageChangePassword = "<br/>"._tr("Password has been updated.");
	    $_POST["ipbx_password"] = "";
	    $_POST["ipbx_confirm_passwrod"] = "";
	}else{
	    $smarty->assign("mb_title", _tr("Error").":");
	    $messageChangePassword = "<br/>"._tr("Password has not been updated.");
	    if(is_array($resultChangePass) && isset($resultChangePass['arrUpdateFiles']) && count($resultChangePass['arrUpdateFiles']) > 0){
		$messageChangePassword.= _tr(" But the following files have been modified: ");
		foreach($resultChangePass['arrUpdateFiles'] as $updateFile ){
		    $messageChangePassword.= $updateFile." ,";
		}
	    }
	}
	$smarty->assign("mb_message", $messageChangePassword);
    }
    $content = viewFormAdvancedSecuritySettings($smarty, $module_name, $local_templates_dir, $arrConf);
    return $content;
}

function validatePassword($ipbx_password){
    $patron = '/^[a-zA-Z0-9-@=_!<> .|&]+$/D';
    $ipbx_password = (string)$ipbx_password;
    $result = preg_match($patron, $ipbx_password);
    if(trim($ipbx_password) != '' && $result)
	return true;
    return false;
}

function validateConfirmationPassword($ipbx_password, $ipbx_confirm_passwrod){
    if($ipbx_password == $ipbx_confirm_passwrod)
      return true;
    return false;
}

function createFieldForm()
{
    $arrFields = array(
	     "status_ipbx_frontend"    => array ("LABEL"                  => _tr('Enable direct access (Non-embedded) to TlaniaPBX'),
						"REQUIRED"               => "no",
						"INPUT_TYPE"             => "CHECKBOX",
						"INPUT_EXTRA_PARAM"      => "",
						"VALIDATION_TYPE"        => "text",
						"VALIDATION_EXTRA_PARAM" => "",
					       ),
         "status_anonymous_sip"    => array ("LABEL"                  => _tr('Enable anonymous SIP calls'),
                        "REQUIRED"               => "no",
                        "INPUT_TYPE"             => "CHECKBOX",
                        "INPUT_EXTRA_PARAM"      => "",
                        "VALIDATION_TYPE"        => "text",
                        "VALIDATION_EXTRA_PARAM" => "",
                           ),
            "ipbx_password"	      => array ("LABEL"                  => _tr("Database and Web Administration TlaniaPBX Password"),
						"REQUIRED"               => "no",
						"INPUT_TYPE"             => "PASSWORD",
						"INPUT_EXTRA_PARAM"      => "",
						"VALIDATION_TYPE"        => "",
						"VALIDATION_EXTRA_PARAM" => ""
                                               ),
            "ipbx_confirm_passwrod"    => array ("LABEL"                  => _tr("Password Confirmation"),
						"REQUIRED"               => "no",
						"INPUT_TYPE"             => "PASSWORD",
						"INPUT_EXTRA_PARAM"      => "",
						"VALIDATION_TYPE"        => "",
						"VALIDATION_EXTRA_PARAM" => ""
						)
            );
    return $arrFields;
}

function getAction()
{
    if(getParameter("update_advanced_security_settings")) //Obtener parámetro por POST (envío del formulario)
        return "update_advanced_security_settings";
    if(getParameter("action")=="update_status_ipbx_frontend")
        return "update_status_ipbx_frontend";
    if(getParameter("action")=="update_status_anonymous_sip")
        return "update_status_anonymous_sip";
    else
        return "view_form";
}
?>
