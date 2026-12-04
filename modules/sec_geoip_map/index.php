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
  $Id: index.php, Thu 13 May 2021 06:31:37 PM EDT, nicolas@issabel.com
  */

function _moduleContent(&$smarty, $module_name) {
    //incluir archivos del módulo
    include_once "modules/$module_name/configs/default.conf.php";
    include_once "modules/$module_name/libs/tlaniaAttacks.class.php";
    include_once "modules/$module_name/libs/tlaniaGeoIPMap.class.php";
    include_once "modules/sec_ports/libs/paloSantoSecurityCsrf.lib.php";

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

    $action = getAction();
    if($action=="") {
        $content = viewGeoIP_MAP($smarty, $module_name, $local_templates_dir, $arrConf, $arrLang);
        return $content;
    }

    // Bloquear/desbloquear/quitar un país debe ser un POST con el token de sesión
    $csrfError = secCsrfGuard(in_array($action, array('block', 'unblock', 'noneblock'), TRUE));
    if (!is_null($csrfError)) {
        header('Content-type: text/plain; charset=utf-8');
        return $csrfError;
    }

    $return = '';
    switch($action) {
        case 'block':
        case 'unblock':
        case 'noneblock':
            $r = tlaniaGeoIPMap::countryAction($action, (string)getParameter($action));
            $return = $r[1];
            break;
        case 'f2b':
            $return = tlaniaGeoIPMap::filterF2bJson(tlaniaGeoIPMap::helperLine('--listfail2banblocked'));
            break;
        case 'homecountry':
            $return = tlaniaGeoIPMap::filterHomeCountry(tlaniaGeoIPMap::helperLine('--homecountry'));
            break;
        case 'pass':
            $return = tlaniaGeoIPMap::filterCountryList(tlaniaGeoIPMap::helperLine('--listgeopass'));
            break;
        case 'blocked':
            $return = tlaniaGeoIPMap::filterCountryList(tlaniaGeoIPMap::helperLine('--listgeoblocked'));
            break;
        case 'getattacks':
            $pDB     = new paloDB($arrConf['dsn_conn_database']);
            $pAttack = new tlaniaAttacks($pDB);
            $result = tlaniaGeoIPMap::filterAttacks($pAttack->getAttacks());
            header('Content-type: application/json; charset=utf-8');
            echo tlaniaGeoIPMap::jsonForScript($result);
            return '';
        default:
            break;
    }
    header('Content-type: text/plain; charset=utf-8');
    return $return;
}

function viewGeoIP_MAP($smarty, $module_name, $local_templates_dir, $arrConf, $arrLang) {
    $lang = (string)get_language();
    if (!preg_match('/^[a-z]{2}$/D', $lang)) $lang = 'en';
    $smarty->assign("lang",strtoupper($lang));
    $smarty->assign("LANG_JSON", tlaniaGeoIPMap::jsonForScript((object)$arrLang));
    $smarty->assign('module_name', $module_name);
    // Sin los datos GeoLite2 el mapa no puede colorear países: el aviso explica qué falta y dónde poner la clave (SEG-006)
    $geoipAvailable = tlaniaGeoIPMap::geoipAvailable();
    $smarty->assign('GEOIP_UNAVAILABLE', $geoipAvailable
        ? '' : _tr('GeoIP data not installed: country rules are not applied until the GeoLite2 country data is available'));
    $smarty->assign('GEOIP_KEY_HINT', _tr('To download the MaxMind GeoLite2 country data, save your free MaxMind license key in Security > Firewall > GeoIP KEY.'));
    $smarty->assign('GEOIP_KEY_LINK', _tr('Open GeoIP KEY'));
    $content = $smarty->fetch("$local_templates_dir/map.tpl");
    return $content.secCsrfScript();
}

function getAction() {
    if(getParameter("block")) //Obtener parámetro por POST (envío del formulario)
        return "block";
    else if(getParameter("unblock"))
        return "unblock";
    else if(getParameter("noneblock"))
        return "noneblock";
    else if(getParameter("f2b")) 
        return "f2b";
    else if(getParameter("homecountry")) 
        return "homecountry";
    else if(getParameter("pass"))
        return "pass";
    else if(getParameter("blocked"))
        return "blocked";
    else if(getParameter("getattacks"))
        return "getattacks";
    else
        return ""; 
}

?>
