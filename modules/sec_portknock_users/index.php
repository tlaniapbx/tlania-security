<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-15, last modification 2026-12-04.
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
  | Issabel version 4.0                                                  |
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
  $Id: index.php, Thu 20 May 2021 03:49:26 PM EDT, nicolas@issabel.com
*/

include_once "libs/paloSantoGrid.class.php";
include_once "libs/paloSantoForm.class.php";
include_once "libs/paloSantoDB.class.php";
include_once "libs/paloSantoACL.class.php";
include_once "modules/sec_ports/libs/paloSantoPortService.class.php";

function _moduleContent(&$smarty, $module_name)
{
    require_once "modules/$module_name/configs/default.conf.php";
    require_once "modules/$module_name/libs/paloSantoPortKnockUsers.class.php";
    include_once "modules/sec_ports/libs/paloSantoSecurityCsrf.lib.php";

    load_language_module($module_name);

    global $arrConf;
    global $arrConfModule;
    $arrConf = array_merge($arrConf, $arrConfModule);

    //ruta de las plantillas personalizadas
    $base_dir = dirname($_SERVER['SCRIPT_FILENAME']);
    $templates_dir = (isset($arrConf['templates_dir'])) ? $arrConf['templates_dir'] : 'themes';
    $local_templates_dir = "$base_dir/modules/$module_name/".$templates_dir.'/'.$arrConf['theme'];

    $pDB = new paloDB($arrConf['dsn_conn_database']);

    // Borrar las autorizaciones de un usuario y aplicar cambios de puertos deben ser un POST con el token de sesión
    $csrfError = secCsrfGuard(isset($_POST['delete']) || isset($_POST['apply']));
    if (!is_null($csrfError)) {
        $smarty->assign("mb_title", _tr("ERROR"));
        $smarty->assign("mb_message", $csrfError);
        secCsrfDropRequest();
    }

    switch (getParameter('action')) {
    case 'new':
    case 'edit':
        $content = addRemovePortsUser($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
        break;
    default:
        $content = listPortKnockUsers($smarty, $module_name, $local_templates_dir, $pDB, $arrConf);
        break;
    }
    return is_string($content) ? secCsrfDecorate($content) : $content;
}

function listPortKnockUsers(&$smarty, $module_name, $local_templates_dir, &$pDB, $arrConf)
{
    $pACL = new paloACL($arrConf['tlania_dsn']['acl']);
    $pk = new paloSantoPortKnockUsers($pDB);

    // Manejar la operación de borrar todas las autorizaciones de un usuario
    if (isset($_POST['delete']) && isset($_POST['id_user']) && ctype_digit((string)$_POST['id_user'])) {
    	$r = $pk->deleteUserAuthorizations($_POST['id_user']);
        if (!$r) {
            $smarty->assign("mb_title", _tr("ERROR"));
            $smarty->assign("mb_message", $pk->errMsg);
        } else {
            // Ejecutar iptables para revocar las reglas del usuario
            require_once "modules/sec_rules/libs/paloSantoRules.class.php";
            $pr = new paloSantoRules($pDB);
            $pr->activateRules();

            $smarty->assign("mb_title", _tr("Message"));
            $smarty->assign("mb_message", _tr("Revocation successful"));
        }
    }

    $oGrid  = new paloSantoGrid($smarty);
    $oGrid->setTitle(_tr('PortKnock Users'));
    $oGrid->setColumns(array('', _tr('User'), _tr('Authorized ports'), _tr('Options')));
    $oGrid->deleteList(
        _tr('Are you sure you wish to revoke the user authorizations?'),
        'delete', _tr('Revoke authorizations'));
    $oGrid->addNew("?menu=$module_name&amp;action=new", _tr('Authorize new user'), true);

    // Construcción de la vista de usuarios autorizados
    $data = array();
    $recordset = $pk->listAuthorizedUsers();
    if (is_array($recordset)) {
    	foreach ($recordset as $id_user => $auths) {
    		$userinfo = $pACL->getUsers($id_user);
            $protocols = array();
            foreach ($auths as $a) { $protocols[] = $a['name']; }
            $data[] = array(
                '<input type="radio" name="id_user" value="'.(int)$id_user.'" />',
                isset($userinfo[0][1]) ? htmlspecialchars($userinfo[0][1], ENT_QUOTES, 'UTF-8') : '',    // Nombre de login del usuario
                htmlspecialchars(implode(' ', $protocols), ENT_QUOTES, 'UTF-8'),
                "<a href=\"?menu=$module_name&amp;action=edit&amp;id_user=".(int)$id_user."\">["._tr('Add/Remove Ports')."]</a>"
            );
    	}

        // Un usuario recién autorizado no puede tocar hasta que su clave de knock
        // (acl_user.md5_password) se guarde al iniciar sesión o al cambiar su contraseña
        $sinClave = paloSantoPortKnockUsers::listUsersWithoutKnockKey($pACL->_DB, array_keys($recordset));
        if (!empty($sinClave)) {
            $nombres = array();
            foreach ($sinClave as $nombre) $nombres[] = htmlspecialchars($nombre, ENT_QUOTES, 'UTF-8');
            $aviso = sprintf(_tr('These users are authorized but cannot knock yet: %s. Ask each of them to log in to Tlania again (or change their password) before knocking; until then the server rejects their knocks.'),
                implode(', ', $nombres));
            $previo = $smarty->get_template_vars('mb_message');
            if (empty($previo)) {
                $smarty->assign("mb_title", _tr("Message"));
                $smarty->assign("mb_message", $aviso);
            } else {
                $smarty->assign("mb_message", $previo.'<br />'.$aviso);
            }
        }
    }


    $oGrid->pagingShow(false);
    $url = array(
        "menu"         =>  $module_name,
    );    
    $oGrid->setURL($url);
    $oGrid->setData($data);
    return $oGrid->fetchGrid();
}

function addRemovePortsUser($smarty, $module_name, $local_templates_dir, $pDB, $arrConf)
{
    // Listar los usuarios y preparar el combo de usuarios disponibles
    $pACL = new paloACL($arrConf['tlania_dsn']['acl']);
    $id_user = getParameter('id_user');
    $userlist = $pACL->getUsers();
    $cbo_users = array();
    foreach ($userlist as $userinfo) {
    	$cbo_users[$userinfo[0]] = paloSantoPortKnockUsers::userLabel($userinfo[1], $userinfo[2]);
    }
    
    // Verificar si el usuario existe
    if (!is_null($id_user)) {
    	if (!ctype_digit((string)$id_user) || !isset($cbo_users[$id_user])) {
            Header("Location: ?menu=$module_name");
    		return NULL;
    	}
    } else {
    	$id_user = $userlist[0][0];
    }
    
    $ps = new paloSantoPortService($pDB);
    $pk = new paloSantoPortKnockUsers($pDB);

    // Construir lista de puertos autorizados
    $userauth = $pk->listAuthorizationsForUser($id_user);
    $portauths = array();
    if (is_array($userauth)) foreach ($userauth as $auth) {
        $portauths[$auth['id_port']] = $auth['id'];
    }

    $portlist = $ps->ObtainPuertos($ps->ObtainNumPuertos('', ''), 0, '', '');
    $listaIdPuertos = array();
    foreach ($portlist as $portinfo) $listaIdPuertos[] = $portinfo['id'];
    
    if (isset($_POST['apply'])) {
    	// Se requiere aplicar lista de cambios (sin casillas marcadas: revocar todo)
        $listaNuevosPuertos = array();
        if (isset($_POST['auth_port']) && is_array($_POST['auth_port'])) {
            foreach (array_keys($_POST['auth_port']) as $k) {
                if (ctype_digit((string)$k)) $listaNuevosPuertos[] = (string)$k;
            }
        }
        $bReglasBorradas = FALSE;
        
        // Borrar la autorización de todos los puertos que ya no aparecen
        $bExito = TRUE;
        foreach ($portauths as $id_port => $id_auth) {
        	if (!in_array((string)$id_port, $listaNuevosPuertos, TRUE)) {
        		if (!$pk->deleteAuthorization($id_auth)) {
                    $smarty->assign("mb_title", _tr("ERROR"));
                    $smarty->assign("mb_message", $pk->errMsg);
        			$bExito = FALSE;
                    break;
        		} else {
        			unset($portauths[$id_port]);
                    $bReglasBorradas = TRUE;
        		}
        	}
        }
        // Ingresar la autorización de los puertos nuevos (on a failed deletion
        // el formulario se muestra de nuevo con el error, como una inserción fallida)
        if ($bExito) foreach ($listaNuevosPuertos as $id_port) {
        	if (in_array($id_port, $listaIdPuertos) && !isset($portauths[$id_port])) {
        		$id_nueva_auth = $pk->insertAuthorization($id_user, $id_port);
                if (is_null($id_nueva_auth)) {
                    $smarty->assign("mb_title", _tr("ERROR"));
                    $smarty->assign("mb_message", $pk->errMsg);
                    $bExito = FALSE;
                    break;
        		} else {
        			$portauths[$id_port] = $id_nueva_auth;
        		}
        	}
        }
        
        if ($bExito) {
            if ($bReglasBorradas) {
                // Ejecutar iptables para revocar las reglas del usuario
                require_once "modules/sec_rules/libs/paloSantoRules.class.php";
                $pr = new paloSantoRules($pDB);
                $pr->activateRules();
            }
        	Header("Location: ?menu=$module_name");
            return NULL;
        }
    }
    
    $data = array();
    if (is_array($portlist)) {        
        foreach($portlist as $portinfo){
            $id_port = $portinfo['id'];
            
            $protocol_details = '';
            switch ($portinfo['protocol']) {
            case 'TCP':
            case 'UDP':
                $protocol_details = ((stripos($portinfo['details'], ':') === false ) 
                    ? _tr('Port') : _tr('Ports')).
                    ' '.htmlspecialchars($portinfo['details'], ENT_QUOTES, 'UTF-8');
                break;
            case 'ICMP':
                $arr = explode(':', $portinfo['details']);
                if(isset($arr[1]))
                    $protocol_details = _tr('Type').": ".htmlspecialchars($arr[0], ENT_QUOTES, 'UTF-8')." "._tr('Code').": ".htmlspecialchars($arr[1], ENT_QUOTES, 'UTF-8');
                break;
            default:
                $protocol_details = _tr('Protocol Number').': '.htmlspecialchars($portinfo['details'], ENT_QUOTES, 'UTF-8');
                break;
            }
            $data[] = array(
                "<input type=\"checkbox\" name=\"auth_port[".(int)$id_port."]\" ".
                    (isset($portauths[$id_port]) ? 'checked="checked"' : '').' />',
                htmlentities($portinfo['name'], ENT_COMPAT, 'UTF-8'),
                htmlentities($portinfo['protocol'], ENT_COMPAT, 'UTF-8'),
                $protocol_details,
            );
        }
    }

    $oGrid  = new paloSantoGrid($smarty);
    $oGrid->setTitle(_tr('Add/remove ports for user'));
    $oGrid->setColumns(array('', _tr('Port'), _tr('Protocol'), _tr('Details')));
    $oGrid->addSubmitAction('apply', _tr('Apply changes'), "modules/$module_name/images/Check.png");
    $oGrid->addComboAction('id_user', _tr('User'), $cbo_users, $id_user, 'refresh', 'submit();');
	
    // Construcción de la vista de puertos autorizados
    $oGrid->pagingShow(false);
    $url = array(
        "menu"         =>  $module_name,
    );    
    $oGrid->setURL($url);
    $oGrid->setData($data);
    return $oGrid->fetchGrid();
}
?>
