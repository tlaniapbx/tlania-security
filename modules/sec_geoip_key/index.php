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
 * SPDX-FileCopyrightText: Copyright (c) 2020 Issabel Foundation
 * SPDX-FileCopyrightText: The Initial Developer of the Original Code is Issabel Foundation
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only
 */
/* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Issabel version 4                                                    |
  | http://www.issabel.org                                               |
  +----------------------------------------------------------------------+
  | Copyright (c) 2020 Issabel Foundation                                |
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
  | The Initial Developer of the Original Code is Issabel Foundation     |
  +----------------------------------------------------------------------+
  $Id: index.php, Thu 13 May 2021 06:21:48 PM EDT, German Venturino german@issabel.com
*/
//incluir el framework de tlania
include_once "libs/paloSantoForm.class.php";

function _moduleContent(&$smarty, $module_name)
{
    //incluir archivos del módulo
    include_once "modules/$module_name/configs/default.conf.php";
    include_once "modules/sec_ports/libs/paloSantoSecurityCsrf.lib.php";
    include_once "modules/$module_name/libs/tlaniaGeoIP_KEY.class.php";

    //incluir el archivo de idioma según la configuración de tlania
    //si el archivo de idioma no existe, incluir el idioma por defecto (en)
    $lang=get_language();
    $base_dir=dirname($_SERVER['SCRIPT_FILENAME']);
    $lang_file="modules/$module_name/lang/$lang.lang";
    if (file_exists("$base_dir/$lang_file")) include_once "$lang_file";
    else include_once "modules/$module_name/lang/en.lang";

    //variables globales
    global $arrConf;
    global $arrConfModule;
    global $arrLang;
    global $arrLangModule;
    $arrConf = array_merge($arrConf,$arrConfModule);
    $arrLang = array_merge($arrLang,$arrLangModule);

    //ruta de las plantillas personalizadas
    $templates_dir=(isset($arrConf['templates_dir']))?$arrConf['templates_dir']:'themes';
    $local_templates_dir="$base_dir/modules/$module_name/".$templates_dir.'/'.$arrConf['theme'];

    $pDB = NULL;

    //acciones
    $action = getAction();
    $content = "";

    // Guardar la clave de licencia de GeoIP debe ser un POST con el token de sesión
    $csrfError = secCsrfGuard(in_array($action, array('save_new'), TRUE));
    if (!is_null($csrfError)) {
        $smarty->assign("mb_title", _tr("Error"));
        $smarty->assign("mb_message", $csrfError);
        secCsrfDropRequest();
        $action = getAction();
    }

    switch($action){
        case "save_new":
            $content = saveNewGeoIP_KEY($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
            break;
        default: // view_form
            $content = viewFormGeoIP_KEY($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
            break;
    }
    return secCsrfDecorate($content);
}

function viewFormGeoIP_KEY($smarty, $module_name, $local_templates_dir, &$pDB, $arrConf)
{
    $arrFormGeoIP_KEY = createFieldForm();
    $oForm = new paloForm($smarty,$arrFormGeoIP_KEY);

    $_DATA  = $_POST;
    $smarty->assign("ID", "");

    $smarty->assign("SAVE", _tr("Save"));
    $smarty->assign("EDIT", _tr("Edit"));
    $smarty->assign("CANCEL", _tr("Cancel"));
    $smarty->assign("REQUIRED_FIELD", _tr("Required field"));
    $smarty->assign("icon", "images/list.png");

    $htmlForm = $oForm->fetchForm("$local_templates_dir/form.tpl",_tr("GeoIP KEY"), $_DATA);
    $content = "<form  method='POST' style='margin-bottom:0;' action='?menu=$module_name'>".$htmlForm."</form>";

    return $content;
}

function saveNewGeoIP_KEY($smarty, $module_name, $local_templates_dir, &$pDB, $arrConf)
{
    $pGeoIP_KEY = new tlaniaGeoIP_KEY();
    $arrFormGeoIP_KEY = createFieldForm();
    $oForm = new paloForm($smarty,$arrFormGeoIP_KEY);

    if(!$oForm->validateForm($_POST)){
        // Validación básica: no vacío y VALIDATION_TYPE 
        $smarty->assign("mb_title", _tr("Validation Error"));
        $arrErrores = $oForm->arrErroresValidacion;
        $strErrorMsg = "<b>"._tr("The following fields contain errors").":</b><br/>";
        if(is_array($arrErrores) && count($arrErrores) > 0){
            foreach($arrErrores as $k=>$v)
                $strErrorMsg .= htmlspecialchars($k).", ";
        }
        $smarty->assign("mb_message", $strErrorMsg);
        $content = viewFormGeoIP_KEY($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
    }
    else{
        $key = trim((string)getParameter('key'));
        if ($pGeoIP_KEY->saveKey($key)) {
            $smarty->assign("mb_message", _tr("updated"));
        } else {
            $smarty->assign("mb_title", _tr("Validation Error"));
            $smarty->assign("mb_message", $pGeoIP_KEY->errMsg);
        }
        $content = viewFormGeoIP_KEY($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
    }
    return $content;
}

function createFieldForm()
{
    if (!isset($_POST['key'])) {
        $pGeoIP_KEY = new tlaniaGeoIP_KEY();
        $_POST['key'] = $pGeoIP_KEY->getKey();
    }

    $arrFields = array(
            "key"   => array( "LABEL"                  => _tr("key"),
                              "REQUIRED"               => "no",
                              "INPUT_TYPE"             => "TEXT",
                              "INPUT_EXTRA_PARAM"      => "",
                              "VALIDATION_TYPE"        => "text",
                              "VALIDATION_EXTRA_PARAM" => ""
                            ),

            );
    return $arrFields;
}

function getAction()
{
    if(getParameter("save_new")) //Obtener parámetro por POST (envío del formulario)
        return "save_new";
    else if(getParameter("save_edit"))
        return "save_edit";
    else if(getParameter("delete")) 
        return "delete";
    else if(getParameter("new_open")) 
        return "view_form";
    else if(getParameter("action")=="view")      //Obtener parámetro por GET (patrón de comando, enlaces)
        return "view_form";
    else if(getParameter("action")=="view_edit")
        return "view_form";
    else
        return "report"; //cancelar
}
?>
