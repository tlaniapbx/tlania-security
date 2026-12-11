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
    include_once "modules/sec_ports/libs/paloSantoSecurityCsrf.lib.php";
    include_once "modules/sec_fb_admin/libs/TlaniaF2Bservice.class.php";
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

    // Desbloquear direcciones debe ser un POST con el token de sesión
    $csrfError = secCsrfGuard(in_array($accion, array('delete'), TRUE));
    if (!is_null($csrfError)) {
        $smarty->assign("mb_title", _tr("Error"));
        $smarty->assign("mb_message", $csrfError);
        secCsrfDropRequest();
        $accion = getAction();
    }
  
    switch($accion){
        case 'delete':
            $content = deleteBloqueados($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
            break;
         default:
            $content = reportBloqueados($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
            break;
    }
    return secCsrfDecorate($content);
}

/* Direcciones bloqueadas de todos los jails conocidos (fb_client banned, una sola llamada),
 * numeradas en el orden de fail2ban */
function fail2ban_rejected()
{
    $rejected = array();
    foreach (TlaniaF2BService::banned() as $id => $b) {
        $rejected[] = array("id" => $id, "jail" => $b['jail'], "ip" => $b['ip']);
    }
    return $rejected;
}

// Nombre y código del país de una dirección; la extensión geoip de PHP es opcional
function fail2ban_country($ip)
{
    if (!function_exists('geoip_country_name_by_name') || strpos($ip, ':') !== FALSE)
        return array('', '');
    $country = @geoip_country_name_by_name($ip);
    $code = @geoip_country_code_by_name($ip);
    return array(is_string($country) ? $country : '', is_string($code) ? $code : '');
}

function reportBloqueados($smarty, $module_name, $local_templates_dir, &$pDB, $arrConf)
{

    $field_type = null;
    $field_pattern = null;
    //inicio de los parámetros del grid
    $oGrid  = new paloSantoGrid($smarty);

    $oGrid->deleteList("Are you sure you wish to unban the selected IP addresses?","delete",_tr("Unban"));

    $rejected=fail2ban_rejected();

    $totalBloqueados =  count($rejected);    
    $limit  = 20;
    $total  = $totalBloqueados;
    $oGrid->setLimit($limit);
    $oGrid->setTotal($total);
    $oGrid->setTitle(_tr("Rejected IP"));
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
    
    $arrResult = array_slice($rejected, $offset, ($totalBloqueados-$offset) < $limit ? ($totalBloqueados-$offset) : $limit);    
    $button_eliminar = "";
    $arrColumns = array($button_eliminar,_tr("Jail"),_tr("IP"),_tr("Country"));
    $oGrid->setColumns($arrColumns);
    if( is_array($arrResult) && $total>0 ){
        foreach($arrResult as $key => $value){
            list($country, $code) = fail2ban_country($value['ip']);
            $arrTmp[0] = TlaniaF2BService::banCheckbox($value['id'], $value['jail'], $value['ip']);
            $arrTmp[1] = htmlspecialchars($value['jail'], ENT_QUOTES, 'UTF-8');
            $arrTmp[2] = htmlspecialchars($value['ip'], ENT_QUOTES, 'UTF-8');
            $bandera = preg_match('/^[A-Za-z]{2}$/D', $code) ? "<div class='flag ".strtolower($code)."'></div>" : '';
            $arrTmp[3] = htmlspecialchars($country, ENT_QUOTES, 'UTF-8')." ".$bandera;



            $arrData[] = $arrTmp;
        }
    }
    $oGrid->setData($arrData);

    $contenidoModulo = $oGrid->fetchGrid();
    if (strpos($contenidoModulo, '<form') === FALSE)
        $contenidoModulo = "<form  method='POST' style='margin-bottom:0;' action='?menu=$module_name'>$contenidoModulo</form>";
    //fin de los parámetros del grid

    // Atribución exigida por las licencias de DB-IP (CC BY 4.0) y MaxMind GeoLite2: se traduce
    // la frase, pero los nombres y enlaces de ambos proveedores se conservan tal cual.
    $attribution="<div style='font-size:8px;'>".sprintf(_tr('Geolocation data provided either by %s or %s'),
        "<a href='https://db-ip.com'>DB-IP</a>", "<a href='https://www.maxmind.com'>MaxMind</a>")."</div>";
    return $contenidoModulo.$attribution;
}

function deleteBloqueados($smarty, $module_name, $local_templates_dir, &$pDB, $arrConf)
{
    // Cada casilla marcada lleva "JAIL IP"; solo se desbloquean los pares que siguen bloqueados
    $failed = array();
    foreach (TlaniaF2BService::selectedBans($_POST, TlaniaF2BService::banned()) as $b) {
        if (TlaniaF2BService::unban($b['jail'], $b['ip']) != 0) $failed[] = $b['jail'].' '.$b['ip'];
    }
    if (count($failed) == 0) {
        $smarty->assign("mb_title", _tr("Message"));
        $smarty->assign("mb_message", _tr("Unbanned correctly"));
    } else {
        $smarty->assign("mb_title", _tr("ERROR"));
        $smarty->assign("mb_message", _tr("Could not unban").': '.htmlspecialchars(implode(', ', $failed), ENT_QUOTES, 'UTF-8'));
    }

    return reportBloqueados($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
}

function getAction()
{
    if(getParameter("delete")) //Obtener parámetro por POST (envío del formulario)
        return "delete";
    else 
        return "report";
}
?>
