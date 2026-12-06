<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/*
 * sec_letsencrypt: asistente DNS-01 (acme-dns) de la página Let's Encrypt.
 *  - new.tpl: el asistente (dominio, servidor acme-dns, importar cuenta, CNAME, correo, prueba,
 *    Telegram y sus botones) se muestra fuera del aviso "no acceda por IP", junto al
 *    formulario HTTP-01, que se conserva. El token de Telegram nunca vuelve al navegador.
 *  - le_wizard_action(): cada botón llama al helper acme_config con los argumentos validados;
 *    la contraseña de acme-dns y el token de Telegram viajan solo por stdin.
 *  - index.php: las acciones pasan por el token CSRF y no se escriben textos fijos sin _tr().
 *
 * Ejecutar: php tests/le_wizard_test.php   (salida 1 ante cualquier fallo)
 */
error_reporting(E_ALL);
ini_set('display_errors', '1');

$ROOT = dirname(__DIR__);
$failures = 0;
$passes = 0;
function check($cond, $name)
{
    global $failures, $passes;
    if ($cond) { $passes++; echo "PASS: $name\n"; }
    else { $failures++; echo "FAIL: $name\n"; }
}

/* Fin del bloque {if} que abre en $start (posición de su {/if}) o NULL. */
function tpl_if_end($tpl, $start)
{
    $depth = 0;
    preg_match_all('/\{(\/?if\b)/', $tpl, $m, PREG_OFFSET_CAPTURE, $start);
    foreach ($m[1] as $tok) {
        list($t, $pos) = $tok;
        if ($t === 'if') $depth++;
        elseif ($t === '/if' && --$depth === 0) return $pos;
    }
    return NULL;
}

// ===================================================================== plantilla
echo "--- new.tpl\n";
$tpl = file_get_contents("$ROOT/modules/sec_letsencrypt/themes/default/new.tpl");
$open = strpos($tpl, "{if \$NO_HOSTNAME_NOTICE ne ''}");
$close = ($open === FALSE) ? NULL : tpl_if_end($tpl, $open);
check($close !== NULL, 'the access-by-IP notice block is still there and closed');
$form = strpos($tpl, '<form method="post" id="acme-wizard"');
check($form !== FALSE, 'the DNS-01 wizard is a POST form (the CSRF token is injected into it)');
$elements = array('id="acme_domain"', 'id="acme_server"', 'id="acme_import"', 'id="acme_email"', 'id="acme_staging"',
    'id="tg_token"', 'id="tg_chat"', 'id="acme_replace"',
    'value="check_a"', 'value="register"', 'value="import"', 'value="check_cname"', 'value="tg_test"', 'value="save"',
    '{$ACME_A_RECORD', '{$ACME_CNAME_RECORD', 'id="acme-status"');
foreach ($elements as $el) {
    $p = strpos($tpl, $el);
    check($p !== FALSE && $close !== NULL && $p > $close, "wizard element $el is rendered outside the notice block");
}
check(substr_count($tpl, 'name="le_action"') >= 6, 'every wizard button submits le_action');
check(preg_match('/<input[^>]*id="tg_token"[^>]*>/', $tpl, $m) === 1 && strpos($m[0], 'type="password"') !== FALSE
    && strpos($m[0], 'value=') === FALSE, 'the Telegram token field is a password field that never carries a value');
check(preg_match('/<textarea[^>]*id="acme_import"[^>]*>\s*<\/textarea>/', $tpl) === 1, 'the import field is always rendered empty');
foreach (array('id="domain"', 'id="email"', 'id="btninstall"', 'id="btnrenew"') as $el)
    check(strpos($tpl, $el) !== FALSE, "HTTP-01 form keeps $el");
check(!preg_match('/\{\$[A-Za-z_]*(PASSWORD|TOKEN)[A-Za-z_]*\}/i', $tpl), 'no template variable carries a password or token');

// ===================================================================== acciones
echo "--- le_wizard_action\n";
require_once "$ROOT/modules/sec_letsencrypt/libs/letsencrypt.lib.php";
if (!function_exists('le_wizard_action')) {
    check(FALSE, 'le_wizard_action() exists');
    echo "\n$passes passed, $failures failed\n";
    exit(1);
}
$PASS = 'example_fake_password_0123456789abcdef';
$TOKEN = '123456789:example_fake_token-abcdefghij';
$S = 'c36f50e8-4632-44f0-83fe-e070fef28a10';
$ACC = json_encode(array('username' => '3f2504e0-4f89-41d3-9a0c-0305e82c3301', 'password' => $PASS,
    'fulldomain' => "$S.auth.example.org", 'subdomain' => $S, 'allowfrom' => array()));
$calls = array();
$answers = array();
$run = function (array $argv, $stdin = NULL) use (&$calls, &$answers) {
    $calls[] = array('argv' => $argv, 'stdin' => $stdin);
    $key = implode(' ', array_slice($argv, 1, 2));
    return isset($answers[$key]) ? $answers[$key] : array(0, array());
};
$dns = array();
$lookups = array();
$resolve = function ($host, $type) use (&$dns, &$lookups) {
    $lookups[] = "$host $type";
    return isset($dns["$host $type"]) ? $dns["$host $type"] : array();
};
$status = le_acme_parse_status(array('domain=pbx.cliente.mx', "fulldomain=$S.auth.example.org", 'account=yes'));
$act = function ($action, array $post, $st = NULL) use (&$calls, $run, $resolve, $status) {
    $calls = array();
    return le_wizard_action($action, $post, is_null($st) ? $status : $st, '172.16.21.202', $run, $resolve);
};
$H = '/usr/bin/tlania-helper';

// Paso 1: registro A
$dns['pbx.cliente.mx A'] = array(array('type' => 'A', 'ip' => '172.16.21.202'));
$r = $act('check_a', array('acme_domain' => 'PBX.cliente.mx'));
check($r['msg'] === 'a_ok' && $r['level'] === 'success' && $r['arg'] === '172.16.21.202', 'check_a: the A record points to this PBX');
check($lookups === array('pbx.cliente.mx A'), 'check_a resolves the validated, lowercased domain');
check($calls === array(), 'check_a needs no privileged helper');
$dns['pbx.cliente.mx A'] = array(array('type' => 'A', 'ip' => '203.0.113.7'));
$r = $act('check_a', array('acme_domain' => 'pbx.cliente.mx'));
check($r['msg'] === 'a_other' && $r['level'] === 'warning' && $r['arg'] === '203.0.113.7', 'check_a: the A record points elsewhere');
$dns['pbx.cliente.mx A'] = array();
$r = $act('check_a', array('acme_domain' => 'pbx.cliente.mx'));
check($r['msg'] === 'a_missing' && $r['level'] === 'danger', 'check_a: no A record');
$r = $act('check_a', array('acme_domain' => 'tlania'));
check($r['msg'] === 'bad_domain', 'check_a: invalid domain rejected');

// Paso 2: acme-dns y CNAME
$r = $act('register', array('acme_domain' => 'pbx.cliente.mx', 'acme_server' => 'https://auth.example.org/'));
check($r['msg'] === 'registered' && $calls[0]['argv'] === array($H, 'acme_config', 'register', 'https://auth.example.org', 'pbx.cliente.mx')
    && is_null($calls[0]['stdin']), 'register: helper argv with the normalized URL and domain');
$r = $act('register', array('acme_domain' => 'pbx.cliente.mx', 'acme_server' => 'https://auth.example.org', 'acme_replace' => '1'));
check(end($calls[0]['argv']) === 'replace', 'register: "replace" only when the checkbox is set');
foreach (array('http://auth.example.org', 'https://auth.example.org;id', '') as $bad) {
    $r = $act('register', array('acme_domain' => 'pbx.cliente.mx', 'acme_server' => $bad));
    check($r['msg'] === 'bad_server' && $calls === array(), 'register rejects '.json_encode($bad).' before any helper call');
}
$answers['acme_config register'] = array(3, array('ERR: exists'));
$r = $act('register', array('acme_domain' => 'pbx.cliente.mx', 'acme_server' => 'https://auth.example.org'));
check($r['msg'] === 'account_exists' && $r['level'] === 'warning', 'register: an existing account asks for "replace"');
$answers['acme_config register'] = array(1, array('ERR: acme-dns registration failed'));
$r = $act('register', array('acme_domain' => 'pbx.cliente.mx', 'acme_server' => 'https://auth.example.org'));
check($r['msg'] === 'register_failed' && $r['level'] === 'danger' && strpos($r['arg'], 'registration failed') !== FALSE,
    'register: helper failure reported with its output');
$answers = array();

$r = $act('import', array('acme_domain' => 'pbx.cliente.mx', 'acme_import' => $ACC));
check($r['msg'] === 'imported' && $calls[0]['argv'] === array($H, 'acme_config', 'import', 'pbx.cliente.mx'),
    'import: helper argv holds only the domain');
check(strpos(json_encode($calls[0]['argv']), $PASS) === FALSE && strpos((string)$calls[0]['stdin'], $PASS) !== FALSE,
    'import: the password travels on stdin, never in argv');
check(strpos(json_encode($r), $PASS) === FALSE, 'import: the result never carries the password');
foreach (array('nope{', json_encode(array('username' => 'x'))) as $bad) {
    $r = $act('import', array('acme_domain' => 'pbx.cliente.mx', 'acme_import' => $bad));
    check($r['msg'] === 'bad_import' && $calls === array(), 'import rejects bad JSON before any helper call');
}

$dns["_acme-challenge.pbx.cliente.mx CNAME"] = array(array('type' => 'CNAME', 'target' => "$S.auth.example.org"));
$r = $act('check_cname', array('acme_domain' => 'pbx.cliente.mx'));
check($r['msg'] === 'cname_ok' && $r['level'] === 'success', 'check_cname: the CNAME points to the fulldomain');
$dns["_acme-challenge.pbx.cliente.mx CNAME"] = array(array('type' => 'CNAME', 'target' => 'other.auth.example.org'));
$r = $act('check_cname', array('acme_domain' => 'pbx.cliente.mx'));
check($r['msg'] === 'cname_other' && $r['arg'] === 'other.auth.example.org', 'check_cname: the CNAME points elsewhere');
$dns["_acme-challenge.pbx.cliente.mx CNAME"] = array();
$r = $act('check_cname', array('acme_domain' => 'pbx.cliente.mx'));
check($r['msg'] === 'cname_missing', 'check_cname: no CNAME');
$r = $act('check_cname', array('acme_domain' => 'pbx.cliente.mx'), le_acme_parse_status(array()));
check($r['msg'] === 'no_account', 'check_cname: no account yet');

// Paso 3: guardar y Telegram
$save = array('acme_domain' => 'pbx.cliente.mx', 'acme_server' => 'https://auth.example.org', 'acme_email' => 'admin@cliente.mx',
    'acme_staging' => '1', 'tg_token' => $TOKEN, 'tg_chat' => '-100123');
$r = $act('save', $save);
check($r['msg'] === 'saved' && $r['level'] === 'success', 'save succeeds');
check(count($calls) == 2 && $calls[0]['argv'] === array($H, 'acme_config', 'save')
    && $calls[0]['stdin'] === "domain=pbx.cliente.mx\nemail=admin@cliente.mx\nserver=https://auth.example.org\nstaging=1\n",
    'save: acme.conf values on stdin');
check($calls[1]['argv'] === array($H, 'acme_config', 'telegram-save') && $calls[1]['stdin'] === "bot_token=$TOKEN\nchat_id=-100123\n",
    'save: the Telegram token travels on stdin');
check(strpos(json_encode(array_column($calls, 'argv')), 'example_fake_token') === FALSE && strpos(json_encode($r), 'example_fake_token') === FALSE,
    'save: the token never appears in argv or in the result');
$r = $act('save', array_merge($save, array('tg_token' => '', 'tg_chat' => '')));
check($r['msg'] === 'saved' && count($calls) == 1, 'save without Telegram fields does not touch telegram.conf');
$r = $act('save', array_merge($save, array('acme_staging' => '')));
check(strpos($calls[0]['stdin'], "staging=0\n") !== FALSE, 'save: staging unchecked is 0');
foreach (array('bad_domain' => array('acme_domain' => 'tlania'), 'bad_email' => array('acme_email' => 'x'),
               'bad_server' => array('acme_server' => 'http://auth.example.org'), 'bad_telegram' => array('tg_token' => 'bad'),
               'bad_telegram ' => array('tg_chat' => '@x')) as $msg => $over) {
    $r = $act('save', array_merge($save, $over));
    check($r['msg'] === trim($msg) && $calls === array(), "save rejects invalid input ($msg) before any helper call");
}
$answers['acme_config save'] = array(1, array('ERR: cannot create /etc/tlania/acme'));
$r = $act('save', $save);
check($r['msg'] === 'save_failed' && $r['level'] === 'danger', 'save: helper failure reported');
$answers = array();

$r = $act('tg_test', array('tg_token' => '', 'tg_chat' => ''));
check($r['msg'] === 'tg_ok' && $calls[0]['argv'] === array($H, 'acme_config', 'telegram-test'), 'tg_test runs telegram-test');
$r = $act('tg_test', array('tg_token' => $TOKEN, 'tg_chat' => '-100123'));
check(count($calls) == 2 && $calls[0]['argv'] === array($H, 'acme_config', 'telegram-save')
    && $calls[1]['argv'] === array($H, 'acme_config', 'telegram-test'), 'tg_test saves the typed Telegram data first');
$answers['acme_config telegram-test'] = array(4, array('ERR: tlania-notify is not installed (package tlania-acme-client)'));
$r = $act('tg_test', array());
check($r['msg'] === 'tg_no_client' && $r['level'] === 'warning', 'tg_test: tlania-acme-client not installed');
$answers['acme_config telegram-test'] = array(3, array());
$r = $act('tg_test', array());
check($r['msg'] === 'tg_not_configured', 'tg_test: Telegram not configured');
$answers['acme_config telegram-test'] = array(1, array('tlania-notify: HTTP 401'));
$r = $act('tg_test', array());
check($r['msg'] === 'tg_failed' && $r['level'] === 'danger', 'tg_test: sending failed');
$answers = array();

$r = $act('frobnicate', array());
check(is_null($r) && $calls === array(), 'unknown action: nothing happens');
$r = $act('register', array('acme_domain' => array('x'), 'acme_server' => array('y')));
check($r['msg'] === 'bad_domain' && $calls === array(), 'array parameters are rejected');

// ===================================================================== index.php
echo "--- index.php\n";
$ix = file_get_contents("$ROOT/modules/sec_letsencrypt/index.php");
check(preg_match('/secCsrfGuard\(\s*!is_null\(\$acmeAction\)\s*\)/', $ix) === 1 && strpos($ix, 'secCsrfDropRequest()') !== FALSE,
    'wizard actions require the CSRF token (rejected requests are dropped)');
check(strpos($ix, "le_wizard_action(") !== FALSE && strpos($ix, "'acme_config', 'status'") !== FALSE,
    'index.php runs the wizard actions and reads the saved status');
check(strpos($ix, 'tlania-acme-client') !== FALSE, 'index.php explains that tlania-acme-client is missing');
check(!preg_match('/\bexec\s*\(/', $ix), 'index.php: no exec');
check(strpos($ix, "SERVER_ADDR") !== FALSE, 'index.php shows the IP this PBX was reached on');

echo "\n$passes passed, $failures failed\n";
exit($failures ? 1 : 0);
