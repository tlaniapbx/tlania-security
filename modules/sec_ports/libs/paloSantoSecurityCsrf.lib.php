<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-17, last modification 2026-11-19.
 *
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only
 */
/* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Issabel version 5                                                    |
  | http://www.issabel.org                                               |
  +----------------------------------------------------------------------+
  | The contents of this file are subject to the General Public License  |
  | (GPL) Version 2 (the "License"); you may not use this file except in |
  | compliance with the License. You may obtain a copy of the License at |
  | http://www.opensource.org/licenses/gpl-license.php                   |
  +----------------------------------------------------------------------+
*/

/*
 * Protección CSRF compartida por todos los módulos sec_*.
 *
 * Un token aleatorio por sesión. Las solicitudes que cambian estado deben ser un POST que
 * lo lleve, ya sea en el encabezado X-CSRF-Token (AJAX, agregado por el prefilter
 * de jQuery que instala secCsrfScript()) o en el campo POST sec_csrf
 * (formularios normales, agregado por secCsrfInjectForms()). Las solicitudes de solo lectura no
 * se verifican.
 */

if (!defined('SEC_CSRF_KEY')) define('SEC_CSRF_KEY', 'sec_csrf');

function secCsrfTr($s)
{
    return function_exists('_tr') ? _tr($s) : $s;
}

/* Token por sesión, creado en el primer uso. */
function secCsrfToken()
{
    if (!isset($_SESSION[SEC_CSRF_KEY]) || !is_string($_SESSION[SEC_CSRF_KEY])
        || strlen($_SESSION[SEC_CSRF_KEY]) < 32) {
        $_SESSION[SEC_CSRF_KEY] = bin2hex(random_bytes(32));
    }
    return $_SESSION[SEC_CSRF_KEY];
}

function secCsrfValid($token)
{
    return is_string($token) && $token !== ''
        && isset($_SESSION[SEC_CSRF_KEY]) && is_string($_SESSION[SEC_CSRF_KEY])
        && $_SESSION[SEC_CSRF_KEY] !== ''
        && hash_equals($_SESSION[SEC_CSRF_KEY], $token);
}

/* Token enviado por la solicitud: encabezado X-CSRF-Token o campo POST, nunca la query string. */
function secCsrfFromRequest()
{
    if (isset($_SERVER['HTTP_X_CSRF_TOKEN']) && is_string($_SERVER['HTTP_X_CSRF_TOKEN']))
        return $_SERVER['HTTP_X_CSRF_TOKEN'];
    if (isset($_POST[SEC_CSRF_KEY]) && is_string($_POST[SEC_CSRF_KEY]))
        return $_POST[SEC_CSRF_KEY];
    return NULL;
}

/*
 * Comprueba una solicitud que cambia estado. Devuelve NULL cuando es un POST con un
 * token válido; en otro caso responde HTTP 403 y devuelve el mensaje de error.
 * Una solicitud que no cambia nada ($stateChanging FALSE) siempre pasa.
 */
function secCsrfGuard($stateChanging = TRUE)
{
    if (!$stateChanging) return NULL;
    $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string)$_SERVER['REQUEST_METHOD']) : 'GET';
    if ($method !== 'POST') {
        $msg = secCsrfTr('This action requires a POST request');
    } elseif (!secCsrfValid(secCsrfFromRequest())) {
        $msg = secCsrfTr('Invalid or missing security token. Reload the page and try again.');
    } else {
        return NULL;
    }
    if (!headers_sent()) http_response_code(403);
    return $msg;
}

/*
 * Una solicitud rechazada vuelve a la vista por defecto del módulo (solo lectura):
 * se descartan todos los parámetros salvo el menú, de modo que ningún handler vea la acción.
 */
function secCsrfDropRequest()
{
    $keep = array();
    foreach (array('menu', 'rawmode') as $k) {
        if (isset($_GET[$k])) $keep[$k] = $_GET[$k];
        elseif (isset($_POST[$k])) $keep[$k] = $_POST[$k];
    }
    $_POST = array();
    $_GET = $keep;
    $_REQUEST = $keep;
}

/* Cuerpo de error JSON usado por los endpoints AJAX. */
function secCsrfJson($message, $extra = array())
{
    return json_encode(array_merge(array('status' => 'error', 'message' => $message), $extra));
}

/* Campo oculto que lleva el token. */
function secCsrfInput()
{
    return "<input type='hidden' name='".SEC_CSRF_KEY."' value='".
        htmlspecialchars(secCsrfToken(), ENT_QUOTES, 'UTF-8')."' />";
}

/* Agrega el campo oculto del token a cada formulario POST de $html. */
function secCsrfInjectForms($html)
{
    if (!is_string($html) || $html === '') return $html;
    $input = secCsrfInput();
    return preg_replace_callback('/<form\b[^>]*>/i', function ($m) use ($input) {
        return preg_match('/\bmethod\s*=\s*["\']?post\b/i', $m[0]) ? $m[0].$input : $m[0];
    }, $html);
}

/*
 * Script que publica el token y lo agrega, como encabezado X-CSRF-Token,
 * a toda solicitud AJAX jQuery del mismo origen de la página.
 */
function secCsrfScript()
{
    $json = json_encode(secCsrfToken(), JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    return "<script type=\"text/javascript\">\n".
        "var sec_csrf = $json;\n".
        "if (typeof jQuery != 'undefined' && !window.sec_csrf_prefilter) {\n".
        "    window.sec_csrf_prefilter = true;\n".
        "    jQuery.ajaxPrefilter(function (options, originalOptions, jqXHR) {\n".
        "        if (!options.crossDomain && window.sec_csrf) jqXHR.setRequestHeader('X-CSRF-Token', window.sec_csrf);\n".
        "    });\n".
        "}\n".
        "</script>\n";
}

/* Decoración de página para respuestas HTML: campo del token en formularios POST más el script AJAX. */
function secCsrfDecorate($html)
{
    return secCsrfInjectForms($html).secCsrfScript();
}
?>
