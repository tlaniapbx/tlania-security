<?php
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
 * Input validation and helper invocation for the Let's Encrypt module.
 * The values are validated here before any helper call, with the same
 * allowlists the root helper (ssl_certbot) applies again; the helper runs
 * with an argv array, never through a shell.
 */

define('LE_HELPER', '/usr/bin/issabel-helper');
define('LE_VALUES_FILE', '/etc/letsencrypt/values');
// certbot is only a weak dependency (not installable on AlmaLinux 10.2 today)
define('LE_CERTBOT', '/usr/bin/certbot');
define('LE_NO_CERTBOT', 'certbot is not installed');

/** Is the certbot program installed? */
function le_certbot_installed($path = LE_CERTBOT)
{
    return is_file($path) && is_executable($path);
}

/** Lowercase ASCII DNS name (two labels or more, no wildcard) or NULL. */
function le_valid_domain($s)
{
    if (!is_string($s)) return NULL;
    $s = strtolower(trim($s));
    if (strlen($s) > 253) return NULL;
    if (!preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $s))
        return NULL;
    return $s;
}

/** E-mail address in printable ASCII (no spaces or newlines) or NULL. */
function le_valid_email($s)
{
    if (!is_string($s)) return NULL;
    $s = trim($s);
    if (strlen($s) > 254 || !preg_match('/^[\x21-\x7e]+$/D', $s)) return NULL;
    if (filter_var($s, FILTER_VALIDATE_EMAIL) === FALSE) return NULL;
    return $s;
}

/** The staging checkbox as a boolean (any non-empty value is "checked"). */
function le_staging_requested(array $post)
{
    return isset($post['staging']) && is_string($post['staging']) && $post['staging'] !== '';
}

/** argv of the helper call that requests a new certificate. */
function le_newcert_argv($email, $domain, $staging)
{
    $argv = array(LE_HELPER, 'ssl_certbot', 'newcertificate', $email, $domain);
    if ($staging) $argv[] = 'staging';
    return $argv;
}

/**
 * Run a program with an argv array (no shell). stderr is merged into the
 * returned output lines. Returns array(exit code, array of lines).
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

/** domain and email stored by "ssl_certbot writevars" ('' when absent). */
function le_read_values($file = LE_VALUES_FILE)
{
    $r = array('domain' => '', 'email' => '');
    $content = is_readable($file) ? file_get_contents($file) : FALSE;
    if ($content === FALSE) return $r;
    if (preg_match('/^domain=(.*)$/mi', $content, $m)) $r['domain'] = trim($m[1]);
    if (preg_match('/^email=(.*)$/mi', $content, $m)) $r['email'] = trim($m[1]);
    return $r;
}

/** Does ssl.conf already have an active ServerName directive? */
function le_has_server_name($sslfile)
{
    $lines = is_readable($sslfile) ? file($sslfile) : FALSE;
    if ($lines === FALSE) return FALSE;
    foreach ($lines as $line) {
        if (preg_match('/^\s*ServerName(\s|$)/', $line)) return TRUE;
    }
    return FALSE;
}

/** Helper output as a <pre> block safe to insert as HTML. */
function le_output_html($lines)
{
    return '<strong>Output log: </strong><br><pre>'.
        htmlspecialchars(implode("\n", $lines), ENT_QUOTES, 'UTF-8').'</pre>';
}
