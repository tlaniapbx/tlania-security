<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-15, last modification 2026-12-06.
 *
 * SPDX-FileCopyrightText: Copyright (c) 2017 Issabel Foundation
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only
 */
/* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Issabel Version 4.0.0                                                |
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
include_once "libs/paloSantoGrid.class.php";
include_once "libs/paloSantoForm.class.php";
include_once "libs/paloSantoDB.class.php";

function _moduleContent(&$smarty, $module_name)
{
    //incluir archivos del módulo
    include_once "modules/$module_name/configs/default.conf.php";
    include_once "modules/$module_name/libs/TlaniaF2Bservice.class.php";
    include_once "modules/sec_ports/libs/paloSantoSecurityCsrf.lib.php";
    load_language_module($module_name);

    //variables globales
    global $arrConf;
    global $arrConfModule;
    $arrConf = array_merge($arrConf,$arrConfModule);

    //ruta de las plantillas personalizadas
    $base_dir=dirname($_SERVER['SCRIPT_FILENAME']);
    $templates_dir=(isset($arrConf['templates_dir']))?$arrConf['templates_dir']:'themes';
    $local_templates_dir="$base_dir/modules/$module_name/".$templates_dir.'/'.$arrConf['theme'];

    //conexión
    $pDB = new paloDB($arrConf['dsn_conn_database']);

    //acciones
    $accion = getAction();
    $content = "";

    // La edición de jails y el inicio/parada de fail2ban deben ser un POST con el token de sesión
    $csrfError = secCsrfGuard(in_array($accion, array('save', 'start', 'stop'), TRUE));
    if (!is_null($csrfError)) {
        $smarty->assign("mb_title", _tr("Error"));
        $smarty->assign("mb_message", $csrfError);
        secCsrfDropRequest();
        $accion = 'report';
    }

    switch($accion){
        case 'save':
            $content = saveJail($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
            $pDB =NULL;
            break;
        case 'new': case 'view': case 'edit':
            $content = NewViewZone($smarty, $module_name, $local_templates_dir, $pDB, $arrConf, $accion);
            break;
        case 'cancel':
            $content = reportJails($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
            break;
        case 'start':
        case 'stop':
            // Se informa el resultado real de fb_client (systemctl enable|disable --now)
            if (TlaniaF2BService::runHelper(array($accion)) == 0) {
                $smarty->assign("mb_title", _tr("Message"));
                $smarty->assign("mb_message", _tr(($accion == 'start') ? "Fail2ban has been activated" : "Fail2ban has been deactivated"));
            } else {
                $smarty->assign("mb_title", _tr("Error"));
                $smarty->assign("mb_message", _tr(($accion == 'start') ? "Could not start fail2ban" : "Could not stop fail2ban"));
            }
            $content = reportJails($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
            break;
        default:
            $content = reportJails($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
            break;
    }
    return secCsrfDecorate($content);
}

function reportJails($smarty, $module_name, $local_templates_dir, &$pDB, $arrConf)
{
    $iJails = new TlaniaF2BService($pDB);

    $iJails->creaTablaSiNoExiste();
    // La tabla muestra los valores actuales de jail.d/tlania.conf (redes locales incluidas)
    $iJails->syncFromJailFile();

    $field_type = null;
    $field_pattern = null;
    $oGrid  = new paloSantoGrid($smarty);

    $totalJails = $iJails->obtainNumJails();

    $limit  = 20;
    $total  = $totalJails;
    $oGrid->setLimit($limit);
    $oGrid->setTotal($total);
    $oGrid->setTitle(_tr("Jails"));
    $oGrid->setIcon("modules/$module_name/images/security_define_ports.png");
    $oGrid->pagingShow(true);
    $offset = $oGrid->calculateOffset();
    $url = array(
        "menu"         =>  $module_name,
        "filter_type"  =>  $field_type,
        "filter_txt"   =>  $field_pattern
    );
    $oGrid->setURL($url);

    $arrData = null;
    $arrResult = $iJails->obtainJails($limit, $offset);
    $button_eliminar = "";
    $arrColumns = array(_tr("Name"),_tr("Count Failed Attempts"),_tr("Ban Time (hours)"),_tr("Whitelist"),_tr("Enabled"),'');
    $oGrid->setColumns($arrColumns);
    if( is_array($arrResult) && $total>0 ){
        foreach($arrResult as $key => $value){
            //$arrTmp[0] = "<input type='checkbox' name='".$value['id']."' id='".$value['id']."'>";
            $arrTmp[0] = htmlspecialchars($value['name'], ENT_QUOTES, 'UTF-8');
            $arrTmp[1] = htmlspecialchars($value['maxretry'], ENT_QUOTES, 'UTF-8');
            $arrTmp[2] = htmlspecialchars($value['bantime'], ENT_QUOTES, 'UTF-8');
            $arrTmp[3] = htmlspecialchars($value['ignoreip'], ENT_QUOTES, 'UTF-8');
            $arrTmp[4] = ($value['enabled'] == '1') ? _tr('Yes') : _tr('No');
            $arrTmp[5] = "&nbsp;<a href='?menu=$module_name&action=view&id=".(int)$value['id']."'>"._tr('View')."</a>";
            $arrData[] = $arrTmp;
        }
    }

    if ($iJails->isActive()) {
        $oGrid->customAction("stop",_tr("Disable fail2ban"));
    } else {
        $oGrid->customAction("start",_tr("Enable fail2ban"));
    }

    $oGrid->setData($arrData);

    $contenidoModulo = $oGrid->fetchGrid();

    if (strpos($contenidoModulo, '<form') === FALSE) {
        $contenidoModulo = "<form method='POST' style='margin-bottom:0;' action='?menu=$module_name'>$contenidoModulo</form>";
    }

 



    return $contenidoModulo;
}

function NewViewZone($smarty, $module_name, $local_templates_dir, &$pDB, $arrConf, $action)
{
    $arrFormNew = createFieldFormNew();
    $oForm      = new paloForm($smarty, $arrFormNew);
    $titulo     = "";

    $smarty->assign("CANCEL", _tr("Cancel"));
    $smarty->assign("REQUIRED_FIELD", _tr("Required field"));
    $smarty->assign("icon", "images/list.png");
    $smarty->assign("EDIT", _tr("Edit"));
    $smarty->assign("SAVE", _tr('Save'));

    if( $action == 'edit' ) {

        $id = (string)getParameter('idtemp');
        $smarty->assign("IDTEMP", htmlspecialchars($id, ENT_QUOTES, 'UTF-8'));

        $titulo = _tr('Edit Jail');
        $iJails  = new TlaniaF2BService($pDB);
        // Modo edición de paloForm: el nombre del jail (EDITABLE no) se muestra sin campo
        $oForm->setEditMode();
        // Tras un Guardar rechazado el formulario conserva lo que escribió el administrador
        if (!is_null(getParameter('save'))) {
            // El nombre (campo deshabilitado) no se envía: se toma de la tabla
            $result = ctype_digit($id) ? $iJails->loadJail($id) : FALSE;
            $_POST['name'] = is_array($result) ? $result['name'] : '';
            $smarty->assign("MODE", $action);
            $htmlForm = $oForm->fetchForm("$local_templates_dir/form.tpl", $titulo, $_POST);
            return "<form method='POST' style='margin-bottom:0;' action='?menu=$module_name'>".$htmlForm."</form>";
        }
        $iJails->syncFromJailFile();
        $result = ctype_digit($id) ? $iJails->loadJail($id) : FALSE;
        if (!is_array($result))
            return reportJails($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);

        $_POST['name']      = $result['name'];
        $_POST['maxretry']  = $result['maxretry'];
        $_POST['bantime']   = $result['bantime'];
        $_POST['ignoreip'] = $result['ignoreip'];
        $_POST['enabled']   = $result['enabled'];
 
        if($result['enabled'] == '1') {
            $_POST['enabled'] = 'on';
        } else {
            $_POST['enabled'] = 'off';    
        }

    } else if( $action == 'view' ) {

        $id = (string)getParameter('id');
        $smarty->assign("IDTEMP", htmlspecialchars($id, ENT_QUOTES, 'UTF-8'));

        $titulo = _tr('View Jail');
        $iJails = new TlaniaF2BService($pDB);
        $iJails->syncFromJailFile();
        $result = ctype_digit($id) ? $iJails->loadJail($id) : FALSE;
        if (!is_array($result))
            return reportJails($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);

        $_POST['name']      = $result['name'];
        $_POST['maxretry']  = $result['maxretry'];
        $_POST['bantime']   = $result['bantime'];
        $_POST['ignoreip'] = $result['ignoreip'];
        $_POST['enabled']   = $result['enabled'];
        
        if($result['enabled'] == '1') {
            $_POST['enabled'] = 'on';
        } else {
            $_POST['enabled'] = 'off';    
        }
            
        $oForm->setViewMode();
    }
  
    $smarty->assign("MODE", $action);
    $htmlForm = $oForm->fetchForm("$local_templates_dir/form.tpl", $titulo, $_POST);
    $contenidoModulo = "<form method='POST' style='margin-bottom:0;' action='?menu=$module_name'>".$htmlForm."</form>";

    return $contenidoModulo;
}

function createFieldFormNew() {

    $arrFields = array(
        "name" => array(
            "LABEL"                  => _tr("Name"),
            "REQUIRED"               => "yes",
            "INPUT_TYPE"             => "TEXT",
            "INPUT_EXTRA_PARAM"      => array("style" => "width:162px"),
            "EDITABLE"               => "no",
            "VALIDATION_TYPE"        => "text",
            "VALIDATION_EXTRA_PARAM" => "" 
        ),
        "maxretry" => array(
            "LABEL"                  => _tr("Count Failed Attempts"),
            "REQUIRED"               => "yes",
            "INPUT_TYPE"             => "TEXT",
            "INPUT_EXTRA_PARAM"      => array("style" => "width:162px"),
            "EDITABLE"               => "yes",
            "VALIDATION_TYPE"        => "text",
            "VALIDATION_EXTRA_PARAM" => "" 
        ),
        "bantime" => array(
            "LABEL"                  => _tr("Ban Time (hours)"),
            "REQUIRED"               => "yes",
            "INPUT_TYPE"             => "TEXT",
            "INPUT_EXTRA_PARAM"      => array("style" => "width:162px"),
            "EDITABLE"               => "yes",
            "VALIDATION_TYPE"        => "text",
            "VALIDATION_EXTRA_PARAM" => "" 
        ),
        "ignoreip" => array(   
            "LABEL"                  => _tr("Whitelist"),
            "REQUIRED"               => "no",
            "INPUT_TYPE"             => "TEXTAREA",
            "INPUT_EXTRA_PARAM"      => array("style" => "width:162px", "id"=>"ignoreipfield"),
            "VALIDATION_TYPE"        => "",
            "VALIDATION_EXTRA_PARAM" => "" 
        ),
        "enabled"    => array(        
            "LABEL"                  => _tr("Enabled"),
            "REQUIRED"               => "yes",
            "INPUT_TYPE"             => "CHECKBOX",
            "INPUT_EXTRA_PARAM"      => "",
            "VALIDATION_TYPE"        => "text",
            "VALIDATION_EXTRA_PARAM" => ""
        )
    );
    return $arrFields;
}

function saveJail($smarty, $module_name, $local_templates_dir, &$pDB, $arrConf)
{
    $arrFormNew = createFieldFormNew();
    $oForm      = new paloForm($smarty, $arrFormNew);
    $mode       = getParameter("mode");
    $maxretry   = getParameter("maxretry");
    $bantime    = getParameter("bantime");
    $ignoreip   = getParameter("ignoreip");
    $enabled    = getParameter("enabled");

    $id_except  = getParameter('idtemp');
    $isError    = false;

    // Whitelist: direcciones IPv4/IPv6 o CIDRs, guardadas separadas por un espacio
    $ignoreip = TlaniaF2BService::normalizeIgnoreIp($ignoreip);

    $iJails = new TlaniaF2BService($pDB);

    $strErrorMsg = "<b>"._tr('The following fields contain errors').":</b><br/>";
    if (!ctype_digit((string)$id_except)) {
        $strErrorMsg .= _tr('Invalid jail');
        $isError = true;
    } elseif (!preg_match('/^\d{1,4}$/D', (string)$maxretry) || $maxretry < 1 || $maxretry > 1000) {
        $strErrorMsg .= _tr("Count Failed Attempts").": [1-1000]";
        $isError = true;
    } elseif (!preg_match('/^\d{1,4}$/D', (string)$bantime) || $bantime < 1 || $bantime > 8760) {
        $strErrorMsg .= _tr("Ban Time (hours)").": [1-8760]";
        $isError = true;
    } elseif (is_null($ignoreip)) {
        $strErrorMsg .= _tr("Whitelist").": "._tr("IP addresses or networks (CIDR) separated by spaces or commas");
        $isError = true;
    }
    
    if($enabled == 'on' || $enabled == 'On' || $enabled == 'ON') {
        $enabled = '1';
    } else {
        $enabled = '0';
    }

    if(!$isError && !$oForm->validateForm($_POST)) {
        // Falla la validación básica del formulario
        $strErrorMsg = "<b>"._tr('The following fields contain errors').":</b><br/>";
        $arrErrores = $oForm->arrErroresValidacion;
        if(is_array($arrErrores) && count($arrErrores) > 0){
            foreach($arrErrores as $k=>$v) {
                $strErrorMsg .= "$k: [$v[mensaje]] <br /> ";
            }
        }
        $isError = true;
    }

    if($isError){ // errores de validación
        $smarty->assign("mb_title", _tr("Validation Error"));
        $smarty->assign("mb_message", $strErrorMsg);
        return NewViewZone($smarty, $module_name, $local_templates_dir, $pDB, $arrConf, $mode);
    }

    if($iJails->updateJail($id_except, $maxretry, $bantime, $ignoreip, $enabled)) {

        if ($iJails->F2BUpdateJails($pDB, $id_except)) {
            $smarty->assign("mb_title", _tr("Message"));
            $smarty->assign("mb_message", _tr("Update correctly"));
        } else {
            $smarty->assign("mb_title", _tr("Error"));
            $smarty->assign("mb_message", $iJails->errMsg);
        }
        }
        else{
           $smarty->assign("mb_title", _tr("Error"));
            $smarty->assign("mb_message", $iJails->errMsg);
            return NewViewZone($smarty, $module_name, $local_templates_dir, $pDB, $arrConf, $mode);
        }
    
    return reportJails($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
}

function getAction()
{
    if(getParameter("show")) //Obtener parámetro por POST (envío del formulario)
        return "show";
    else if(getParameter("save"))
        return "save";
    else if(getParameter("edit"))
        return "edit";
    else if(getParameter("cancel"))
        return "cancel";
    else if(getParameter("action")=="show") //Obtener parámetro por GET (patrón de comando, enlaces)
        return "show";
    else if(getParameter("action")=="view") //Obtener parámetro por GET (patrón de comando, enlaces)
        return "view";
    else if(getParameter("start")) //Obtener parámetro por GET (patrón de comando, enlaces)
        return "start";
    else if(getParameter("stop")) //Obtener parámetro por GET (patrón de comando, enlaces)
        return "stop";
    else
        return "report";
}

?>
