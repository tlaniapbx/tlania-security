<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-15, last modification 2026-12-05.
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
 * Validación de entradas e invocación del helper para el módulo Let's Encrypt.
 * Los valores se validan aquí antes de cualquier llamada al helper, con las mismas
 * listas de permitidos que el helper root (ssl_certbot) vuelve a aplicar; el helper se ejecuta
 * con un array argv, nunca mediante un shell.
 */

define('LE_HELPER', '/usr/bin/tlania-helper');
define('LE_VALUES_FILE', '/etc/letsencrypt/values');
// certbot es solo una dependencia débil (hoy no instalable en AlmaLinux 10.2)
define('LE_CERTBOT', '/usr/bin/certbot');
define('LE_NO_CERTBOT', 'certbot is not installed');

/** ¿Está instalado el programa certbot? */
function le_certbot_installed($path = LE_CERTBOT)
{
    return is_file($path) && is_executable($path);
}

/** Nombre DNS ASCII en minúsculas (dos etiquetas o más, sin comodín) o NULL. */
function le_valid_domain($s)
{
    if (!is_string($s)) return NULL;
    $s = strtolower(trim($s));
    if (strlen($s) > 253) return NULL;
    if (!preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $s))
        return NULL;
    return $s;
}

/** Valor inicial del campo Dominio: el nombre de host solo si es un FQDN válido, si no "". */
function le_prefill_domain($hostname)
{
    $domain = le_valid_domain($hostname);
    return is_null($domain) ? '' : $domain;
}

/** Dirección de correo en ASCII imprimible (sin espacios ni saltos de línea) o NULL. */
function le_valid_email($s)
{
    if (!is_string($s)) return NULL;
    $s = trim($s);
    if (strlen($s) > 254 || !preg_match('/^[\x21-\x7e]+$/D', $s)) return NULL;
    if (filter_var($s, FILTER_VALIDATE_EMAIL) === FALSE) return NULL;
    return $s;
}

/** El checkbox staging como booleano (cualquier valor no vacío es "marcado"). */
function le_staging_requested(array $post)
{
    return isset($post['staging']) && is_string($post['staging']) && $post['staging'] !== '';
}

/** argv de la llamada al helper que solicita un certificado nuevo. */
function le_newcert_argv($email, $domain, $staging)
{
    $argv = array(LE_HELPER, 'ssl_certbot', 'newcertificate', $email, $domain);
    if ($staging) $argv[] = 'staging';
    return $argv;
}

/**
 * Ejecuta un programa con un array argv (sin shell). stderr se mezcla con las
 * líneas de salida devueltas. $stdin (opcional) se escribe en la entrada estándar
 * del programa: así viajan los secretos, nunca en argv. Sin $stdin, la entrada es
 * /dev/null. Devuelve array(código de salida, array de líneas).
 */
function le_run(array $argv, $stdin = NULL)
{
    $pipes = NULL;
    $proc = proc_open($argv, array(
        0 => is_null($stdin) ? array('file', '/dev/null', 'r') : array('pipe', 'r'),
        1 => array('pipe', 'w'),
        2 => array('pipe', 'w'),
    ), $pipes);
    if (!is_resource($proc)) return array(127, array("cannot run {$argv[0]}"));
    if (!is_null($stdin)) {
        fwrite($pipes[0], (string)$stdin);
        fclose($pipes[0]);
    }
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($proc);
    $text = rtrim($out."\n".$err);
    return array($rc, ($text === '') ? array() : explode("\n", $text));
}

/** dominio y email guardados por "ssl_certbot writevars" ('' si no hay). */
function le_read_values($file = LE_VALUES_FILE)
{
    $r = array('domain' => '', 'email' => '');
    $content = is_readable($file) ? file_get_contents($file) : FALSE;
    if ($content === FALSE) return $r;
    if (preg_match('/^domain=(.*)$/mi', $content, $m)) $r['domain'] = trim($m[1]);
    if (preg_match('/^email=(.*)$/mi', $content, $m)) $r['email'] = trim($m[1]);
    return $r;
}

/**
 * vhost SSL de Apache (file.apache_ssl_vhost de la capa de plataforma), o NULL cuando la capa
 * no está disponible: la página aún se muestra y el helper informa el error.
 */
function le_ssl_vhost()
{
    if (!class_exists('TlaniaPlatform')) @include_once '/var/www/html/libs/TlaniaPlatform.class.php';
    if (!class_exists('TlaniaPlatform')) return NULL;
    try {
        return TlaniaPlatform::get('file.apache_ssl_vhost');
    } catch (RuntimeException $e) {
        return NULL;
    }
}

/** ¿El vhost SSL tiene una directiva ServerName activa? (NULL: vhost desconocido, no) */
function le_has_server_name($sslfile)
{
    $lines = (is_string($sslfile) && is_readable($sslfile)) ? file($sslfile) : FALSE;
    if ($lines === FALSE) return FALSE;
    foreach ($lines as $line) {
        if (preg_match('/^\s*ServerName(\s|$)/', $line)) return TRUE;
    }
    return FALSE;
}

/** Salida del helper como bloque <pre> segura para insertar como HTML. */
function le_output_html($lines)
{
    return '<strong>Output log: </strong><br><pre>'.
        htmlspecialchars(implode("\n", $lines), ENT_QUOTES, 'UTF-8').'</pre>';
}

/*
 * Asistente DNS-01 (acme-dns). Solo configura: guarda el dominio, la cuenta de acme-dns y
 * los avisos por Telegram en /etc/tlania/acme mediante el helper root "acme_config"; nunca
 * emite certificados. Las mismas validaciones se repiten en el helper.
 */
define('LE_ACME_STATUS_KEYS', 'domain,email,server,staging,fulldomain,account,telegram,chat_id');

/** URL base del servidor acme-dns: "https://host[:puerto]" en minúsculas, o NULL. */
function le_acme_server_url($s)
{
    if (!is_string($s)) return NULL;
    $s = strtolower(trim($s));
    if (!preg_match('#^https://([a-z0-9.-]{1,253})(?::([0-9]{1,5}))?/?$#D', $s, $m)) return NULL;
    $host = $m[1];
    if (is_null(le_valid_domain($host)) && filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === FALSE) return NULL;
    $url = "https://$host";
    if (isset($m[2]) && $m[2] !== '') {
        $port = (int)$m[2];
        if ($port < 1 || $port > 65535) return NULL;
        $url .= ":$port";
    }
    return $url;
}

/**
 * Cuenta de acme-dns (JSON de POST /register o importado) validada de forma estricta:
 * array(username, password, subdomain, fulldomain) o NULL. allowfrom es opcional y se ignora.
 */
function le_acme_account($json)
{
    if (!is_string($json) || strlen($json) > 65536) return NULL;
    $a = json_decode($json, TRUE);
    if (!is_array($a) || array_keys($a) === range(0, count($a) - 1)) return NULL;
    $allowed = array('username', 'password', 'subdomain', 'fulldomain', 'allowfrom');
    if (count(array_diff(array_keys($a), $allowed)) > 0) return NULL;
    foreach (array('username', 'password', 'subdomain', 'fulldomain') as $k)
        if (!isset($a[$k]) || !is_string($a[$k])) return NULL;
    if (isset($a['allowfrom']) && !(is_array($a['allowfrom']) && array_keys($a['allowfrom']) === range(0, count($a['allowfrom']) - 1)
        || $a['allowfrom'] === array())) return NULL;
    $uuid = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D';
    $username = strtolower($a['username']);
    $subdomain = strtolower($a['subdomain']);
    if (!preg_match($uuid, $username) || !preg_match($uuid, $subdomain)) return NULL;
    if (!preg_match('/^[A-Za-z0-9_-]{20,128}$/D', $a['password'])) return NULL;
    $full = le_valid_domain(rtrim($a['fulldomain'], '.'));
    if (is_null($full) || strpos($full, "$subdomain.") !== 0) return NULL;
    return array('username' => $username, 'password' => $a['password'], 'subdomain' => $subdomain, 'fulldomain' => $full);
}

/** Registro que delega la validación: "_acme-challenge.<fqdn> CNAME <fulldomain>", o NULL. */
function le_acme_cname_record($fqdn, $fulldomain)
{
    $d = le_valid_domain($fqdn);
    $f = le_valid_domain($fulldomain);
    if (is_null($d) || is_null($f)) return NULL;
    return "_acme-challenge.$d CNAME $f";
}

/** Registro que apunta el dominio a la central: "<fqdn> A <ip>" (AAAA para IPv6), o NULL. */
function le_acme_a_record($fqdn, $ip)
{
    $d = le_valid_domain($fqdn);
    if (is_null($d) || !is_string($ip)) return NULL;
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== FALSE) return "$d A $ip";
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== FALSE) return "$d AAAA $ip";
    return NULL;
}

/** ¿Token de bot de Telegram con el formato que acepta tlania-notify? */
function le_telegram_token_valid($s)
{
    return is_string($s) && preg_match('/^[0-9]{1,20}:[A-Za-z0-9_-]{20,100}$/D', $s) === 1;
}

/** ¿chat_id de Telegram con el formato que acepta tlania-notify (número o @canal)? */
function le_telegram_chat_valid($s)
{
    return is_string($s) && preg_match('/^(?:-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$/D', $s) === 1;
}

/**
 * Salida "clave=valor" de "acme_config status" como arreglo con valores validados. Solo se
 * conservan las claves conocidas; un secreto que llegara en la salida se descarta.
 */
function le_acme_parse_status(array $lines)
{
    $r = array('domain' => '', 'email' => '', 'server' => '', 'staging' => FALSE, 'fulldomain' => '',
        'account' => FALSE, 'telegram' => FALSE, 'chat_id' => '');
    foreach ($lines as $line) {
        if (!is_string($line) || !preg_match('/^([a-z_]+)=(.*)$/D', trim($line), $m)) continue;
        list(, $k, $v) = $m;
        switch ($k) {
        case 'domain':
        case 'fulldomain':
            $r[$k] = (string)le_valid_domain($v);
            break;
        case 'email':
            $r[$k] = (string)le_valid_email($v);
            break;
        case 'server':
            $r[$k] = (string)le_acme_server_url($v);
            break;
        case 'staging':
            $r[$k] = ($v === '1');
            break;
        case 'account':
        case 'telegram':
            $r[$k] = ($v === 'yes');
            break;
        case 'chat_id':
            $r[$k] = le_telegram_chat_valid($v) ? $v : '';
            break;
        }
    }
    return $r;
}

/**
 * Compara registros de dns_get_record() (A, AAAA o CNAME) con los valores esperados (IP de la
 * central o fulldomain). Devuelve array('found' => valores resueltos, 'match' => bool).
 */
function le_dns_check($records, array $expected)
{
    $found = array();
    foreach ((array)$records as $rec) {
        if (!is_array($rec) || !isset($rec['type'])) continue;
        if ($rec['type'] === 'A' && isset($rec['ip'])) $found[] = (string)$rec['ip'];
        elseif ($rec['type'] === 'AAAA' && isset($rec['ipv6'])) $found[] = (string)$rec['ipv6'];
        elseif ($rec['type'] === 'CNAME' && isset($rec['target'])) $found[] = strtolower(rtrim((string)$rec['target'], '.'));
    }
    $want = array();
    foreach ($expected as $e) if (is_string($e) && $e !== '') $want[] = strtolower(rtrim($e, '.'));
    $match = count(array_intersect(array_map('strtolower', $found), $want)) > 0;
    return array('found' => $found, 'match' => $match);
}

/** Datos de "acme_config save" (stdin, clave=valor) o NULL si algún valor no es válido. */
function le_acme_save_payload($domain, $email, $server, $staging)
{
    $d = le_valid_domain($domain);
    $e = le_valid_email($email);
    $s = le_acme_server_url($server);
    if (is_null($d) || is_null($e) || is_null($s)) return NULL;
    return "domain=$d\nemail=$e\nserver=$s\nstaging=".($staging ? '1' : '0')."\n";
}

/**
 * Datos de "acme_config telegram-save" (stdin) o NULL. Sin token ('') se envía solo el
 * chat_id y el helper conserva el token guardado (la página nunca lo devuelve al navegador).
 */
function le_telegram_payload($token, $chat)
{
    if (!le_telegram_chat_valid($chat)) return NULL;
    if ($token === '' || is_null($token)) return "chat_id=$chat\n";
    if (!le_telegram_token_valid($token)) return NULL;
    return "bot_token=$token\nchat_id=$chat\n";
}

/** Registros DNS de $host del tipo 'A' (A y AAAA) o 'CNAME', consultados desde PHP (sin privilegios). */
function le_dns_resolve($host, $type)
{
    $r = @dns_get_record($host, ($type === 'CNAME') ? DNS_CNAME : (DNS_A | DNS_AAAA));
    return is_array($r) ? $r : array();
}

/** Valor de texto de un parámetro POST ('' si falta o no es texto). */
function le_post_str(array $post, $key)
{
    return (isset($post[$key]) && is_string($post[$key])) ? trim($post[$key]) : '';
}

/**
 * Ejecuta una acción del asistente DNS-01. $status: le_acme_parse_status() de lo guardado;
 * $pbxIp: la dirección de esta central; $run: function(argv, stdin) => array(rc, líneas)
 * (le_run); $resolve: function(host, 'A'|'CNAME') => registros (le_dns_resolve).
 * Devuelve array('level' => success|info|warning|danger, 'msg' => clave del mensaje,
 * 'arg' => detalle) o NULL para una acción desconocida. Todo se valida antes de llamar al
 * helper; los secretos van solo por stdin y nunca se devuelven.
 */
function le_wizard_action($action, array $post, array $status, $pbxIp, $run = 'le_run', $resolve = 'le_dns_resolve')
{
    $res = function ($level, $msg, $arg = '') {
        return array('level' => $level, 'msg' => $msg, 'arg' => (string)$arg);
    };
    $known = array('check_a', 'register', 'import', 'check_cname', 'save', 'tg_test');
    if (!in_array($action, $known, TRUE)) return NULL;

    $domain = NULL;
    if ($action !== 'tg_test') {
        $domain = le_valid_domain(le_post_str($post, 'acme_domain'));
        if (is_null($domain)) return $res('danger', 'bad_domain');
    }
    $replace = le_post_str($post, 'acme_replace') !== '';

    switch ($action) {
    case 'check_a':
        $chk = le_dns_check(call_user_func($resolve, $domain, 'A'), array((string)$pbxIp));
        if (count($chk['found']) == 0) return $res('danger', 'a_missing');
        return $res($chk['match'] ? 'success' : 'warning', $chk['match'] ? 'a_ok' : 'a_other', implode(', ', $chk['found']));

    case 'register':
        $server = le_acme_server_url(le_post_str($post, 'acme_server'));
        if (is_null($server)) return $res('danger', 'bad_server');
        $argv = array(LE_HELPER, 'acme_config', 'register', $server, $domain);
        if ($replace) $argv[] = 'replace';
        list($rc, $lines) = call_user_func($run, $argv, NULL);
        if ($rc == 3) return $res('warning', 'account_exists');
        if ($rc != 0) return $res('danger', 'register_failed', implode("\n", $lines));
        return $res('success', 'registered');

    case 'import':
        $account = le_acme_account(le_post_str($post, 'acme_import'));
        if (is_null($account)) return $res('danger', 'bad_import');
        $argv = array(LE_HELPER, 'acme_config', 'import', $domain);
        if ($replace) $argv[] = 'replace';
        list($rc) = call_user_func($run, $argv, json_encode($account));
        if ($rc == 3) return $res('warning', 'account_exists');
        if ($rc != 0) return $res('danger', 'import_failed');
        return $res('success', 'imported');

    case 'check_cname':
        if ($status['fulldomain'] === '') return $res('warning', 'no_account');
        $chk = le_dns_check(call_user_func($resolve, "_acme-challenge.$domain", 'CNAME'), array($status['fulldomain']));
        if (count($chk['found']) == 0) return $res('danger', 'cname_missing');
        return $res($chk['match'] ? 'success' : 'warning', $chk['match'] ? 'cname_ok' : 'cname_other', implode(', ', $chk['found']));

    case 'save':
        if (is_null(le_valid_email(le_post_str($post, 'acme_email')))) return $res('danger', 'bad_email');
        $payload = le_acme_save_payload($domain, le_post_str($post, 'acme_email'), le_post_str($post, 'acme_server'),
            le_post_str($post, 'acme_staging') !== '');
        if (is_null($payload)) return $res('danger', 'bad_server');
        $tg = NULL;
        $token = le_post_str($post, 'tg_token');
        $chat = le_post_str($post, 'tg_chat');
        if ($token !== '' || $chat !== '') {
            $tg = le_telegram_payload($token, $chat);
            if (is_null($tg)) return $res('danger', 'bad_telegram');
        }
        list($rc, $lines) = call_user_func($run, array(LE_HELPER, 'acme_config', 'save'), $payload);
        if ($rc != 0) return $res('danger', 'save_failed', implode("\n", $lines));
        if (!is_null($tg)) {
            list($rc, $lines) = call_user_func($run, array(LE_HELPER, 'acme_config', 'telegram-save'), $tg);
            if ($rc != 0) return $res('danger', 'save_failed', implode("\n", $lines));
        }
        return $res('success', 'saved');

    case 'tg_test':
        $token = le_post_str($post, 'tg_token');
        $chat = le_post_str($post, 'tg_chat');
        if ($token !== '' || $chat !== '') {
            $tg = le_telegram_payload($token, $chat);
            if (is_null($tg)) return $res('danger', 'bad_telegram');
            list($rc, $lines) = call_user_func($run, array(LE_HELPER, 'acme_config', 'telegram-save'), $tg);
            if ($rc != 0) return $res('danger', 'save_failed', implode("\n", $lines));
        }
        list($rc, $lines) = call_user_func($run, array(LE_HELPER, 'acme_config', 'telegram-test'), NULL);
        if ($rc == 0) return $res('success', 'tg_ok');
        if ($rc == 4) return $res('warning', 'tg_no_client');
        if ($rc == 3) return $res('warning', 'tg_not_configured');
        return $res('danger', 'tg_failed', implode("\n", $lines));
    }
    return NULL;
}
