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
 * sec_letsencrypt, asistente DNS-01 (acme-dns): funciones puras de libs/letsencrypt.lib.php.
 *  - URL del servidor acme-dns: solo https://, sin ruta, usuario ni consulta.
 *  - Cuenta importada (JSON de /register): claves y formatos estrictos.
 *  - Textos de los registros A y CNAME que el administrador crea en su DNS.
 *  - Token y chat_id de Telegram con los mismos formatos que acepta tlania-notify.
 *  - Lectura de la salida de "acme_config status" (nunca devuelve secretos).
 *  - Comprobación de los registros DNS resueltos y argv/stdin de las llamadas al helper.
 *
 * Ejecutar: php tests/le_acme_lib_test.php   (salida 1 ante cualquier fallo)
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

require_once "$ROOT/modules/sec_letsencrypt/libs/letsencrypt.lib.php";
foreach (array('le_acme_server_url', 'le_acme_account', 'le_acme_cname_record', 'le_acme_a_record',
               'le_telegram_token_valid', 'le_telegram_chat_valid', 'le_acme_parse_status', 'le_dns_check',
               'le_acme_save_payload', 'le_telegram_payload') as $f) {
    if (!function_exists($f)) {
        check(FALSE, "$f() exists");
        echo "\n$passes passed, $failures failed\n";
        exit(1);
    }
}

// ---- URL del servidor acme-dns
check(le_acme_server_url('https://auth.example.org') === 'https://auth.example.org', 'https URL accepted');
check(le_acme_server_url(' HTTPS://Auth.Example.org:8444/ ') === 'https://auth.example.org:8444',
    'URL trimmed, lowercased, trailing slash dropped, port kept');
check(le_acme_server_url('https://127.0.0.1:8444') === 'https://127.0.0.1:8444', 'IPv4 host accepted');
foreach (array('http://auth.example.org', 'ftp://auth.example.org', 'auth.example.org', 'https://',
               'https://auth.example.org/register', 'https://user:pw@auth.example.org', 'https://auth.example.org?x=1',
               'https://auth.example.org:0', 'https://auth.example.org:65536', "https://auth.example.org\nserver=x",
               'https://auth.example.org;id', 'https://$(id).example.org', 'https://auth example.org',
               'https://-a.example.org', '', array('https://auth.example.org')) as $bad)
    check(is_null(le_acme_server_url($bad)), 'URL rejected: '.json_encode($bad));

// ---- Cuenta de acme-dns
$U = '3f2504e0-4f89-41d3-9a0c-0305e82c3301';
$S = 'c36f50e8-4632-44f0-83fe-e070fef28a10';
$P = 'example_fake_password_0123456789abcdef';
$acc = array('username' => $U, 'password' => $P, 'fulldomain' => "$S.auth.example.org", 'subdomain' => $S, 'allowfrom' => array());
$parsed = le_acme_account(json_encode($acc));
check($parsed === array('username' => $U, 'password' => $P, 'subdomain' => $S, 'fulldomain' => "$S.auth.example.org"),
    'valid /register reply parsed to the four keys');
$noallow = $acc; unset($noallow['allowfrom']);
check(!is_null(le_acme_account(json_encode($noallow))), 'allowfrom is optional');
check(!is_null(le_acme_account(json_encode(array_merge($acc, array('fulldomain' => strtoupper("$S.auth.example.org."))))))
    && le_acme_account(json_encode(array_merge($acc, array('fulldomain' => "$S.auth.example.org."))))['fulldomain'] === "$S.auth.example.org",
    'fulldomain lowercased, final dot dropped');
$bads = array(
    'not JSON' => 'nope{',
    'JSON list' => '[1,2]',
    'missing password' => json_encode(array_diff_key($acc, array('password' => 1))),
    'missing username' => json_encode(array_diff_key($acc, array('username' => 1))),
    'missing subdomain' => json_encode(array_diff_key($acc, array('subdomain' => 1))),
    'missing fulldomain' => json_encode(array_diff_key($acc, array('fulldomain' => 1))),
    'unknown key' => json_encode(array_merge($acc, array('extra' => 'x'))),
    'username not a UUID' => json_encode(array_merge($acc, array('username' => 'root; id'))),
    'password too short' => json_encode(array_merge($acc, array('password' => 'abc'))),
    'password with a newline' => json_encode(array_merge($acc, array('password' => substr($P, 0, 30)."\nx=y12345"))),
    'subdomain not a UUID' => json_encode(array_merge($acc, array('subdomain' => 'a.b'))),
    'fulldomain outside the subdomain' => json_encode(array_merge($acc, array('fulldomain' => 'evil.example.org'))),
    'fulldomain with shell characters' => json_encode(array_merge($acc, array('fulldomain' => "$S.auth.example.org;id"))),
    'password not a string' => json_encode(array_merge($acc, array('password' => 12345678901234567890))),
    'allowfrom not a list' => json_encode(array_merge($acc, array('allowfrom' => 'x'))),
);
foreach ($bads as $name => $json) check(is_null(le_acme_account($json)), "account rejected: $name");
check(is_null(le_acme_account(str_repeat(' ', 70000).json_encode($acc))), 'account JSON over 64 KiB rejected');

// ---- Registros A y CNAME
check(le_acme_cname_record('PBX.Cliente.MX', "$S.auth.example.org") === "_acme-challenge.pbx.cliente.mx CNAME $S.auth.example.org",
    'CNAME record text');
check(is_null(le_acme_cname_record('tlania', "$S.auth.example.org")) && is_null(le_acme_cname_record('pbx.cliente.mx', 'x;y')),
    'CNAME record: invalid domain or fulldomain gives NULL');
check(le_acme_a_record('pbx.cliente.mx', '172.16.21.202') === 'pbx.cliente.mx A 172.16.21.202', 'A record text');
check(le_acme_a_record('pbx.cliente.mx', '2001:db8::1') === 'pbx.cliente.mx AAAA 2001:db8::1', 'AAAA record text for IPv6');
check(is_null(le_acme_a_record('pbx.cliente.mx', 'x')) && is_null(le_acme_a_record('x', '172.16.21.202')),
    'A record: invalid IP or domain gives NULL');

// ---- Telegram (formatos de tlania-notify)
check(le_telegram_token_valid('123456789:example_fake_token-abcdefghij'), 'bot token accepted');
foreach (array('', '123456789', '123:short', "123456789:example_fake_token-abcdefghij\n",
               '123456789:example_fake_token abcdefghij', 'x123:example_fake_token-abcdefghij',
               '123456789:example_fake_token;abcdefghij', array()) as $bad)
    check(!le_telegram_token_valid($bad), 'bot token rejected: '.json_encode($bad));
foreach (array('123456', '-1001234567890', '@mi_canal') as $ok) check(le_telegram_chat_valid($ok), "chat_id accepted: $ok");
foreach (array('', '@abc', '@1canal', '12a', "123\n", '-', '@canal;id', str_repeat('1', 21)) as $bad)
    check(!le_telegram_chat_valid($bad), 'chat_id rejected: '.json_encode($bad));

// ---- Salida de "acme_config status"
$st = le_acme_parse_status(array(
    'domain=pbx.cliente.mx', 'email=admin@cliente.mx', 'server=https://auth.example.org', 'staging=1',
    'method=dns-01', "fulldomain=$S.auth.example.org", 'account=yes', 'telegram=yes', 'chat_id=-1001234567890',
    "password=$P", 'bot_token=123456789:example_fake_token-abcdefghij', 'garbage line',
));
check($st['domain'] === 'pbx.cliente.mx' && $st['email'] === 'admin@cliente.mx' && $st['server'] === 'https://auth.example.org'
    && $st['staging'] === TRUE && $st['fulldomain'] === "$S.auth.example.org" && $st['account'] === TRUE
    && $st['telegram'] === TRUE && $st['chat_id'] === '-1001234567890', 'status output parsed');
check(strpos(json_encode($st), $P) === FALSE && strpos(json_encode($st), 'example_fake_token') === FALSE,
    'status parsing never keeps secrets');
$empty = le_acme_parse_status(array());
check($empty === array('domain' => '', 'email' => '', 'server' => '', 'staging' => FALSE, 'fulldomain' => '',
    'account' => FALSE, 'telegram' => FALSE, 'chat_id' => ''), 'no status: empty defaults');
$evil = le_acme_parse_status(array('domain=<script>', 'server=http://x.org', 'fulldomain=a;b', 'chat_id=@x'));
check($evil['domain'] === '' && $evil['server'] === '' && $evil['fulldomain'] === '' && $evil['chat_id'] === '',
    'invalid status values discarded');

// ---- Comprobación de registros DNS (forma de dns_get_record())
$recA = array(array('host' => 'pbx.cliente.mx', 'type' => 'A', 'ip' => '172.16.21.202'),
              array('host' => 'pbx.cliente.mx', 'type' => 'AAAA', 'ipv6' => '2001:db8::1'));
check(le_dns_check($recA, array('172.16.21.202')) === array('found' => array('172.16.21.202', '2001:db8::1'), 'match' => TRUE),
    'A record points to this PBX');
check(le_dns_check($recA, array('10.0.0.1')) === array('found' => array('172.16.21.202', '2001:db8::1'), 'match' => FALSE),
    'A record points elsewhere');
check(le_dns_check(array(), array('10.0.0.1')) === array('found' => array(), 'match' => FALSE), 'no record: no match');
$recC = array(array('host' => "_acme-challenge.pbx.cliente.mx", 'type' => 'CNAME', 'target' => strtoupper("$S.auth.example.org")));
check(le_dns_check($recC, array("$S.auth.example.org")) === array('found' => array("$S.auth.example.org"), 'match' => TRUE),
    'CNAME target matches the fulldomain (case-insensitive)');
check(le_dns_check($recC, array('')) ['match'] === FALSE, 'CNAME with no expected fulldomain: no match');

// ---- Datos que viajan al helper por stdin
check(le_acme_save_payload('PBX.cliente.mx', 'admin@cliente.mx', 'https://auth.example.org/', TRUE)
    === "domain=pbx.cliente.mx\nemail=admin@cliente.mx\nserver=https://auth.example.org\nstaging=1\n", 'save payload');
check(le_acme_save_payload('pbx.cliente.mx', 'admin@cliente.mx', 'https://auth.example.org', FALSE)
    === "domain=pbx.cliente.mx\nemail=admin@cliente.mx\nserver=https://auth.example.org\nstaging=0\n", 'save payload without staging');
check(is_null(le_acme_save_payload('pbx.cliente.mx', "a@b.mx\nmethod=x", 'https://auth.example.org', FALSE))
    && is_null(le_acme_save_payload('pbx.cliente.mx', 'a@b.mx', 'http://auth.example.org', FALSE))
    && is_null(le_acme_save_payload('tlania', 'a@b.mx', 'https://auth.example.org', FALSE)), 'save payload rejects invalid values');
check(le_telegram_payload('123456789:example_fake_token-abcdefghij', '-100123')
    === "bot_token=123456789:example_fake_token-abcdefghij\nchat_id=-100123\n", 'telegram payload');
check(le_telegram_payload('', '-100123') === "chat_id=-100123\n", 'telegram payload without token keeps the saved token');
check(is_null(le_telegram_payload('bad', '-100123')) && is_null(le_telegram_payload('', 'x')), 'telegram payload rejects invalid values');

// ---- le_run con stdin (los secretos van por stdin, nunca en argv)
list($rc, $lines) = le_run(array('/bin/cat'), "secret-line\n");
check($rc == 0 && $lines == array('secret-line'), 'le_run passes stdin to the program');
list($rc, $lines) = le_run(array('/bin/echo', 'a;b $(id)'));
check($rc == 0 && $lines == array('a;b $(id)'), 'le_run without stdin still works');

echo "\n$passes passed, $failures failed\n";
exit($failures ? 1 : 0);
