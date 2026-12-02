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
 * SPDX-FileCopyrightText: Copyright (c) 2017 Issabel Foundation
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only
 */
/* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Copyright (c) 2017 Issabel Foundation                                |
  +----------------------------------------------------------------------+
  | The contents of this file are subject to the General Public License  |
  | (GPL) Version 2 (the "License"); you may not use this file except in |
  | compliance with the License. You may obtain a copy of the License at |
  | http://www.opensource.org/licenses/gpl-license.php                   |
  +----------------------------------------------------------------------+
*/

/*
 * Endpoint AJAX del módulo Let's Encrypt (solo administradores):
 *   POST renew=1                         renueva el certificado
 *   POST domain, email[, staging]        solicita un certificado nuevo
 * Ambos requieren el token CSRF de sesión (encabezado X-CSRF-Token o campo sec_csrf).
 * Responde JSON {domain, email, result}; "0" cuando un campo está vacío.
 */
include("/var/www/html/libs/misc.lib.php");
include("/var/www/html/configs/default.conf.php");
include("/var/www/html/libs/paloSantoACL.class.php");
include_once("/var/www/html/libs/paloSantoDB.class.php");
include_once("/var/www/html/libs/paloSantoNetwork.class.php");
include_once(__DIR__."/libs/letsencrypt.lib.php");
include_once(__DIR__."/../sec_ports/libs/paloSantoSecurityCsrf.lib.php");

session_name("tlaniaSession");
session_start();

$pDB  = new paloDB($arrConf["tlania_dsn"]["acl"]);
$pACL = new paloACL($pDB);
$tlania_user = isset($_SESSION["tlania_user"]) ? $_SESSION["tlania_user"] : "";

session_commit();

if (!$pACL->isUserAdministratorGroup($tlania_user)) {
    die();
}

header('Content-Type: application/json');

// Renovar y solicitar un certificado nuevo cambian el sistema: POST con el token de sesión
$csrfError = secCsrfGuard(TRUE);
if (!is_null($csrfError)) {
    echo json_encode(array('domain' => '', 'email' => '', 'result' => htmlspecialchars($csrfError, ENT_QUOTES, 'UTF-8')));
    exit;
}

// certbot es solo Recommends: responder limpiamente cuando falta
if (!le_certbot_installed()) {
    echo json_encode(array('domain' => '', 'email' => '', 'result' => htmlspecialchars(LE_NO_CERTBOT, ENT_QUOTES, 'UTF-8')));
    exit;
}

// Renovar
if (isset($_POST['renew'])) {
    list($ret, $lines) = le_run(array(LE_HELPER, 'ssl_certbot', 'renewcertificate'));
    echo json_encode(array('result' => le_output_html($lines)));
    exit;
}

// Instala un certificado nuevo
$domainIn = (isset($_POST['domain']) && is_string($_POST['domain'])) ? trim($_POST['domain']) : '';
$emailIn  = (isset($_POST['email']) && is_string($_POST['email'])) ? trim($_POST['email']) : '';
if ($domainIn === '' || $emailIn === '') {
    echo "0";
    exit;
}
$domain = le_valid_domain($domainIn);
$email = le_valid_email($emailIn);
if (is_null($domain) || is_null($email)) {
    echo json_encode(array(
        'domain' => '',
        'email'  => '',
        'result' => htmlspecialchars(is_null($domain) ? 'Invalid domain' : 'Invalid email', ENT_QUOTES, 'UTF-8'),
    ));
    exit;
}
$staging = le_staging_requested($_POST);

// certbot necesita un ServerName en el vhost SSL
le_run(array(LE_HELPER, 'ssl_certbot',
    le_has_server_name(le_ssl_vhost()) ? 'editservername' : 'insertservername', $domain));

list($ret, $lines) = le_run(le_newcert_argv($email, $domain, $staging));
if ($ret != 0) {
    echo json_encode(array('domain' => '', 'email' => '', 'result' => le_output_html($lines)));
    exit;
}

le_run(array(LE_HELPER, 'ssl_certbot', 'writevars', $email, $domain));

// El certificado es para $domain: convertirlo en el nombre de host del sistema.
$pNet = new paloNetwork();
$arrNetwork = $pNet->obtener_configuracion_red();
if (is_array($arrNetwork)) {
    $pNet->escribir_configuracion_red_sistema(array(
        'host'        => $domain,
        'gateway_ip'  => isset($arrNetwork['gateway']) ? $arrNetwork['gateway'] : '',
        'gateway_dev' => isset($arrNetwork['gateway_dev']) ? $arrNetwork['gateway_dev'] : '',
        'dns_ip_1'    => isset($arrNetwork['dns'][0]) ? $arrNetwork['dns'][0] : '',
        'dns_ip_2'    => isset($arrNetwork['dns'][1]) ? $arrNetwork['dns'][1] : '',
    ));
}

$values = le_read_values();
echo json_encode(array(
    'domain' => $values['domain'],
    'email'  => $values['email'],
    'result' => le_output_html($lines),
));
