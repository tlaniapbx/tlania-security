<?php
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
 * CSRF protection shared by every sec_* module.
 *
 * One random token per session. State-changing requests must be a POST that
 * carries it, either in the X-CSRF-Token header (AJAX, added by the jQuery
 * prefilter that secCsrfScript() installs) or in the sec_csrf POST field
 * (plain forms, added by secCsrfInjectForms()). Read-only requests are not
 * checked.
 */

if (!defined('SEC_CSRF_KEY')) define('SEC_CSRF_KEY', 'sec_csrf');

function secCsrfTr($s)
{
    return function_exists('_tr') ? _tr($s) : $s;
}

/* Per-session token, created on first use. */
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

/* Token sent by the request: X-CSRF-Token header or POST field, never the query string. */
function secCsrfFromRequest()
{
    if (isset($_SERVER['HTTP_X_CSRF_TOKEN']) && is_string($_SERVER['HTTP_X_CSRF_TOKEN']))
        return $_SERVER['HTTP_X_CSRF_TOKEN'];
    if (isset($_POST[SEC_CSRF_KEY]) && is_string($_POST[SEC_CSRF_KEY]))
        return $_POST[SEC_CSRF_KEY];
    return NULL;
}

/*
 * Checks a state-changing request. Returns NULL when it is a POST with a
 * valid token; otherwise answers HTTP 403 and returns the error message.
 * A request that changes nothing ($stateChanging FALSE) always passes.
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
 * A refused request falls back to the module's default (read-only) view:
 * drop every parameter but the menu, so no handler sees the action.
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

/* JSON error body used by the AJAX endpoints. */
function secCsrfJson($message, $extra = array())
{
    return json_encode(array_merge(array('status' => 'error', 'message' => $message), $extra));
}

/* Hidden field carrying the token. */
function secCsrfInput()
{
    return "<input type='hidden' name='".SEC_CSRF_KEY."' value='".
        htmlspecialchars(secCsrfToken(), ENT_QUOTES, 'UTF-8')."' />";
}

/* Adds the hidden token field to every POST form of $html. */
function secCsrfInjectForms($html)
{
    if (!is_string($html) || $html === '') return $html;
    $input = secCsrfInput();
    return preg_replace_callback('/<form\b[^>]*>/i', function ($m) use ($input) {
        return preg_match('/\bmethod\s*=\s*["\']?post\b/i', $m[0]) ? $m[0].$input : $m[0];
    }, $html);
}

/*
 * Script that publishes the token and adds it, as the X-CSRF-Token header,
 * to every same-origin jQuery AJAX request of the page.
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

/* Page decoration for HTML responses: token field in POST forms plus the AJAX script. */
function secCsrfDecorate($html)
{
    return secCsrfInjectForms($html).secCsrfScript();
}
?>
