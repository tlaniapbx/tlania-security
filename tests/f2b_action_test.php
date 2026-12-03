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
/* Bajo SELinux el helper se ejecuta confinado en fail2ban_t; con el PHP de Remi, el opcache
 * de la CLI (opcache.enable_cli=1) necesita memoria compartida que fail2ban_t puede no
 * poder bloquear/mapear, por lo que PHP moría ("Cannot create lock - Permission denied") y ningún bloqueo
 * llegaba a nft (detectado en un servidor AlmaLinux 10 real). */
$__helper = file(dirname(__DIR__).'/setup/usr/libexec/tlania-f2b-nft');
if (trim($__helper[0]) !== '#!/usr/bin/php -dopcache.enable_cli=0') {
    echo "FAIL: tlania-f2b-nft runs PHP without the CLI opcache (shebang)\n"; exit(1);
}
echo "PASS: tlania-f2b-nft runs PHP without the CLI opcache (shebang)\n";
/*
 * Acción de fail2ban nftables-tlania (action.d/nftables-tlania.conf) y su
 * backend root /usr/libexec/tlania-f2b-nft: los comandos nft generados para
 * bloqueos y desbloqueos IPv4/IPv6, las definiciones idempotentes de tabla/sets del
 * contrato de firewall compartido, la validación de argumentos y el registro
 * attacks.db seguro frente a SQL.
 *
 * Uso: php tests/f2b_action_test.php   (estado de salida 1 ante cualquier FAIL)
 */
require __DIR__.'/f2b_testlib.inc.php';

$ACTION = "$REPO/setup/etc/fail2ban/action.d/nftables-tlania.conf";
$BACKEND = "$REPO/setup/usr/libexec/tlania-f2b-nft";
$D2_SETS = "add table inet tlania\n".
    "add set inet tlania f2b_v4 { type ipv4_addr; flags timeout; }\n".
    "add set inet tlania f2b_v6 { type ipv6_addr; flags timeout; }\n";

/* --- archivo de la acción --------------------------------------------- */
ok(glob("$REPO/setup/etc/fail2ban/action.d/iptables*") === array(),
    'no iptables action is shipped (the el8 iptables-multiport action is gone)');
$ini = parseF2bConf($ACTION);
ok(is_array($ini) && isset($ini['Definition']), 'nftables-tlania.conf parses with a [Definition] section');
$def = is_array($ini) && isset($ini['Definition']) ? $ini['Definition'] : array();
$expect = array(
    'actionstart'   => '/usr/libexec/tlania-f2b-nft start',
    'actioncheck'   => '/usr/libexec/tlania-f2b-nft check',
    'actionban'     => '/usr/libexec/tlania-f2b-nft ban <ip> <bantime> <name>',
    'actionunban'   => '/usr/libexec/tlania-f2b-nft unban <ip> <name>',
    'actionstop'    => '',
);
foreach ($expect as $k => $v) {
    ok(isset($def[$k]) && $def[$k] === $v, "action $k = '$v'");
}
$text = is_file($ACTION) ? preg_replace('/^#.*$/m', '', file_get_contents($ACTION)) : '';
ok(!preg_match('/iptables|flush|chain|delete table/i', $text), 'action never touches chains, iptables or flushes');

/* --- backend ---------------------------------------------------------- */
$sb = new Sandbox('action');
$nft = $sb->stub('nft');
$runuser = $sb->stub('runuser', TRUE);
$geo = $sb->stub('geoiplookup');
$db = "$sb->dir/attacks.db";
$pdo = new PDO("sqlite:$db");
$pdo->exec('CREATE TABLE attacks (source text not null, datetime datetime, done int default 0, ip text)');
$pdo = NULL;
$stateDir = "$sb->dir/run-f2b";
$script = $sb->helper($BACKEND, array(
    '/usr/sbin/nft'         => $nft,
    '/usr/sbin/runuser'     => $runuser,
    '/usr/bin/geoiplookup'  => $geo,
    '/var/www/db/attacks.db'=> $db,
    '/run/tlania-f2b-nft'  => $stateDir,
));
ok(!is_null($script), 'backend /usr/libexec/tlania-f2b-nft exists');

// fail2ban sustituye las etiquetas de la línea de comandos de la acción
function actionArgs($line, array $tags)
{
    foreach ($tags as $k => $v) $line = str_replace("<$k>", $v, $line);
    $argv = preg_split('/\s+/', trim($line));
    array_shift($argv);   // la ruta del backend
    return $argv;
}

function nftCalls(Sandbox $sb)
{
    $r = array();
    foreach ($sb->calls() as $i => $c) if ($c[0] == 'nft') $r[$i] = array_slice($c, 1);
    return $r;
}

// start / check: un nft -f - con exactamente las definiciones del contrato compartido, dos veces lo mismo
foreach (array('actionstart', 'actioncheck') as $k) {
    $sb->reset();
    list($rc) = runPhp($script, actionArgs(isset($def[$k]) ? $def[$k] : 'x start', array()));
    $calls = nftCalls($sb);
    $first = key($calls);
    ok($rc === 0 && count($calls) == 1 && current($calls) === array('-f', '-'), "$k runs nft -f - once");
    ok(!is_null($first) && $sb->stdinOf($first) === $D2_SETS, "$k ruleset equals the expected table/set definitions");
}
$sb->reset();
runPhp($script, array('start'));
runPhp($script, array('start'));
$calls = nftCalls($sb);
$keys = array_keys($calls);
ok(count($calls) == 2 && $sb->stdinOf($keys[0]) === $sb->stdinOf($keys[1])
    && !preg_match('/\b(flush|delete|chain)\b/', (string)$sb->stdinOf($keys[0])),
    'start is idempotent: only "add" statements, no flush/delete/chain');

// ban IPv4 con timeout
$sb->reset();
$sb->stubOutput('geoiplookup', "GeoIP Country Edition: US, United States\n");
list($rc) = runPhp($script, actionArgs(isset($def['actionban']) ? $def['actionban'] : '', array('ip' => '203.0.113.5', 'bantime' => '43200', 'name' => 'sshd')));
$calls = nftCalls($sb);
ok($rc === 0 && array_values($calls) === array(array('add', 'element', 'inet', 'tlania', 'f2b_v4', '{ 203.0.113.5 timeout 43200s }')),
    'ban IPv4: nft add element inet tlania f2b_v4 { 203.0.113.5 timeout 43200s }');
$all = $sb->calls();
$ru = array_values(array_filter($all, function ($c) { return $c[0] == 'runuser'; }));
ok(count($ru) == 1 && array_slice($ru[0], 1, 3) === array('-u', 'asterisk', '--')
    && end($ru[0]) === '203.0.113.5' && $ru[0][count($ru[0]) - 2] === 'log',
    'attack is recorded through runuser -u asterisk -- ... log IP');

// ban IPv6 permanente (bantime -1), entrada en mayúsculas normalizada
$sb->reset();
list($rc) = runPhp($script, actionArgs(isset($def['actionban']) ? $def['actionban'] : '', array('ip' => '2001:DB8:0::7', 'bantime' => '-1', 'name' => 'sshd')));
ok($rc === 0 && array_values(nftCalls($sb)) === array(array('add', 'element', 'inet', 'tlania', 'f2b_v6', '{ 2001:db8::7 }')),
    'ban IPv6 with bantime -1: f2b_v6 element without timeout');

// bantime.increment puede entregar un float
$sb->reset();
runPhp($script, array('ban', '198.51.100.1', '600.5'));
ok(array_values(nftCalls($sb)) === array(array('add', 'element', 'inet', 'tlania', 'f2b_v4', '{ 198.51.100.1 timeout 601s }')),
    'fractional bantime is rounded up to whole seconds');

// desbloqueo
foreach (array(array('203.0.113.5', 'f2b_v4', '203.0.113.5'), array('2001:db8::7', 'f2b_v6', '2001:db8::7')) as $u) {
    $sb->reset();
    list($rc) = runPhp($script, actionArgs(isset($def['actionunban']) ? $def['actionunban'] : '', array('ip' => $u[0], 'name' => 'sshd')));
    ok($rc === 0 && array_values(nftCalls($sb)) === array(array('destroy', 'element', 'inet', 'tlania', $u[1], "{ {$u[2]} }")),
        "unban {$u[0]}: nft destroy element inet tlania {$u[1]}");
}

// Los jails comparten un elemento de set por dirección: desbloquearla desde un jail conserva
// el bloqueo de otro jail, y el elemento dura lo que el bloqueo más largo.
function rewriteOf(Sandbox $sb)
{
    $calls = nftCalls($sb);
    if (count($calls) != 1 || current($calls) !== array('-f', '-')) return NULL;
    return $sb->stdinOf(key($calls));
}
$sb->reset();
runPhp($script, array('ban', '198.51.100.20', '600', 'asterisk'));
ok(array_values(nftCalls($sb)) === array(array('add', 'element', 'inet', 'tlania', 'f2b_v4', '{ 198.51.100.20 timeout 600s }')),
    'shared ban: first jail adds the element');
$sb->reset();
list($rc) = runPhp($script, array('ban', '198.51.100.20', '43200', 'sshd'));
$t = rewriteOf($sb);
ok($rc === 0 && preg_match('/^destroy element inet tlania f2b_v4 \{ 198\.51\.100\.20 \}\nadd element inet tlania f2b_v4 \{ 198\.51\.100\.20 timeout (4319[0-9]|43200)s \}\n\z/', (string)$t),
    'shared ban: a longer ban of a second jail extends the element in one nft transaction');
$sb->reset();
list($rc) = runPhp($script, array('unban', '198.51.100.20', 'asterisk'));
$t = rewriteOf($sb);
ok($rc === 0 && preg_match('/^destroy element inet tlania f2b_v4 \{ 198\.51\.100\.20 \}\nadd element inet tlania f2b_v4 \{ 198\.51\.100\.20 timeout (4319[0-9]|43200)s \}\n\z/', (string)$t),
    'shared ban: unban from asterisk keeps the sshd ban (element re-added with its remaining time)');
$sb->reset();
list($rc) = runPhp($script, array('unban', '198.51.100.20', 'sshd'));
ok($rc === 0 && array_values(nftCalls($sb)) === array(array('destroy', 'element', 'inet', 'tlania', 'f2b_v4', '{ 198.51.100.20 }')),
    'shared ban: unban from the last jail removes the element');
$sb->reset();
runPhp($script, array('ban', '2001:db8::20', '-1', 'asterisk'));
runPhp($script, array('ban', '2001:db8::20', '600', 'sshd'));
$t = rewriteOf($sb);
ok($t === NULL && count(nftCalls($sb)) == 2 && strpos((string)$sb->stdinOf(array_keys(nftCalls($sb))[1]), "add element inet tlania f2b_v6 { 2001:db8::20 }\n") !== FALSE,
    'shared ban: a permanent ban stays permanent when another jail bans for less');
$sb->reset();
runPhp($script, array('unban', '2001:db8::20', 'asterisk'));
$t = rewriteOf($sb);
ok(preg_match('/add element inet tlania f2b_v6 \{ 2001:db8::20 timeout (59[0-9]|600)s \}\n\z/', (string)$t) === 1,
    'shared ban: unban of the permanent jail leaves the other jail\'s timed ban');
$sb->reset();
runPhp($script, array('unban', '2001:db8::20'));
ok(array_values(nftCalls($sb)) === array(array('destroy', 'element', 'inet', 'tlania', 'f2b_v6', '{ 2001:db8::20 }')),
    'unban without a jail name (old action file) removes the element');
ok(is_dir($stateDir) && (fileperms($stateDir) & 0777) === 0700 && count(glob("$stateDir/*")) == 0,
    'ban state directory is 0700 and empty once every ban is lifted');
foreach (array(array('ban', '1.2.3.4', '60', 'x;id'), array('ban', '1.2.3.4', '60', '../../etc'), array('unban', '1.2.3.4', '-x'),
    array('ban', '1.2.3.4', '60', 'sshd', 'extra')) as $args) {
    $sb->reset();
    list($rc) = runPhp($script, $args);
    ok($rc === 2 && count($sb->calls()) == 0, 'rejected jail name without running anything: '.implode(' ', $args));
}

// tabla inexistente: ban crea los sets y reintenta una vez
$sb->reset();
$sb->stubExit('nft', 1);
list($rc) = runPhp($script, array('ban', '203.0.113.6', '60'));
ok($rc === 1 && count(nftCalls($sb)) == 2, 'ban fails (exit 1) when nft keeps failing after creating the sets');
unlink("$sb->dir/bin/nft.rc");

// los argumentos hostiles nunca llegan a nft
foreach (array(
    array('ban', '1.2.3.4;id', '60'), array('ban', '1.2.3.4', '60;id'), array('ban', '1.2.3.4', '0'),
    array('ban', '1.2.3.4', 'abc'), array('ban', '1.2.3.4/24', '60'), array('unban', '$(id)'),
    array('ban', '1.2.3.4'), array('start', 'extra'), array('flush')) as $args) {
    $sb->reset();
    list($rc) = runPhp($script, $args);
    ok($rc === 2 && count($sb->calls()) == 0, 'rejected without running anything: '.implode(' ', $args));
}

/* attacks.db: el texto del país se guarda mediante una sentencia preparada */
function lastAttack($db)
{
    $pdo = new PDO("sqlite:$db");
    $row = $pdo->query('SELECT source, ip FROM attacks ORDER BY rowid DESC LIMIT 1')->fetch(PDO::FETCH_NUM);
    return $row;
}
$sb->stubOutput('geoiplookup', "GeoIP Country Edition: Cote d'Ivoire\n");
runPhp($script, array('ban', '203.0.113.7', '60'));
ok(lastAttack($db) === array("Cote d'Ivoire", '203.0.113.7'), "country \"Cote d'Ivoire\" is stored verbatim");

$sb->stubOutput('geoiplookup', "GeoIP Country Edition: X'); DROP TABLE attacks; --\n");
runPhp($script, array('ban', '203.0.113.8', '60'));
ok(lastAttack($db) === array("X'); DROP TABLE attacks; --", '203.0.113.8'),
    'SQL in the geoiplookup output is stored as text, table intact');

$row = (new PDO("sqlite:$db"))->query('SELECT COUNT(*) FROM attacks')->fetch(PDO::FETCH_NUM);
ok($row[0] == 9, 'every ban produced one attacks row');

// geoiplookup es opcional
$noGeo = $sb->helper($BACKEND, array(
    '/usr/sbin/nft'         => $nft,
    '/usr/sbin/runuser'     => $runuser,
    '/usr/bin/geoiplookup'  => "$sb->dir/bin/absent-geoiplookup",
    '/var/www/db/attacks.db'=> $db,
));
list($rc) = runPhp($noGeo, array('ban', '203.0.113.9', '60'));
ok($rc === 0 && lastAttack($db) === array('IP Address not found', '203.0.113.9'),
    'without geoiplookup the attack is stored as "IP Address not found"');

// sin attacks.db: el bloqueo igualmente tiene éxito
unlink($db);
$sb->reset();
list($rc) = runPhp($script, array('ban', '203.0.113.10', '60'));
ok($rc === 0 && count(nftCalls($sb)) == 1, 'ban succeeds when attacks.db does not exist');

finish();
