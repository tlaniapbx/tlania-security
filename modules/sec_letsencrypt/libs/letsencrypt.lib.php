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
 * líneas de salida devueltas. Devuelve array(código de salida, array de líneas).
 */
function le_run(array $argv)
{
    $pipes = NULL;
    $proc = proc_open($argv, array(
        0 => array('file', '/dev/null', 'r'),
        1 => array('pipe', 'w'),
        2 => array('pipe', 'w'),
    ), $pipes);
    if (!is_resource($proc)) return array(127, array("cannot run {$argv[0]}"));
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
