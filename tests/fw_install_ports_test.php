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
 * FX-62: TCP 587 (submission), 8088-8089 (Asterisk HTTP/WebSocket for WebRTC) and 5281 (XMPP
 * BOSH/WebSocket) are added by the update scripts 5_* and 7_*, not by 1_schema.sql. A fresh
 * install still gets them: tlania-dbprocess install (run by tlania-module-sync) executes the
 * install schema followed by every version_sql script (getSQLUpdateString from version 0.0.0-0),
 * and update runs the scripts whose target version is newer than the recorded one. Every path
 * must end with exactly one ACCEPT rule per port, before the INPUT catch-all REJECT.
 * Run: php tests/fw_install_ports_test.php   (exit 1 on any failure)
 */
$fails = 0;
function check($name, $ok, $detail = '')
{
    global $fails;
    echo ($ok ? 'PASS' : 'FAIL').": $name".((!$ok && $detail !== '') ? "\n  $detail" : '')."\n";
    if (!$ok) $fails++;
}
$repo = dirname(__DIR__);
$schema = file_get_contents("$repo/setup/db/install/iptables/1_schema.sql");
$updates = glob("$repo/setup/db/update/iptables/version_sql/*.sql");
usort($updates, function ($a, $b) { return (int)basename($a) - (int)basename($b); });
$PORTS = array('587', '8088:8089', '5281');

function db_from($sql)
{
    $db = new PDO('sqlite::memory:');
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $db->exec($sql);
    return $db;
}
// the scripts tlania-dbprocess runs from a version (V-R form): those whose target version
// (third field of N_before_current.sql) is newer
function updates_after(array $files, $from)
{
    $r = array();
    foreach ($files as $f) {
        $parts = explode('_', basename($f, '.sql'));
        if (version_compare(str_replace('-', '.', $parts[2]), str_replace('-', '.', $from), '>')) $r[] = $f;
    }
    return $r;
}
function apply(PDO $db, array $files)
{
    foreach ($files as $f) $db->exec(file_get_contents($f));
}
function accept_rules(PDO $db, $details)
{
    $st = $db->prepare("SELECT f.rule_order FROM filter f JOIN port p ON CAST(p.id AS TEXT) = f.dport
        WHERE f.traffic = 'INPUT' AND f.target = 'ACCEPT' AND f.protocol = 'TCP' AND f.activated = 1
        AND p.protocol = 'TCP' AND p.details = ?");
    $st->execute(array($details));
    return $st->fetchAll(PDO::FETCH_COLUMN);
}
function reject_order(PDO $db)
{
    return (int)$db->query("SELECT MIN(rule_order) FROM filter WHERE traffic = 'INPUT' AND protocol = 'ALL'
        AND target = 'REJECT'")->fetchColumn();
}
function assert_ports(PDO $db, $label)
{
    global $PORTS;
    foreach ($PORTS as $p) {
        $o = accept_rules($db, $p);
        check("$label: exactly one ACCEPT rule for TCP $p before the INPUT REJECT",
            count($o) == 1 && $o[0] < reject_order($db), json_encode($o).' reject at '.reject_order($db));
        $n = $db->prepare("SELECT COUNT(*) FROM port WHERE protocol = 'TCP' AND details = ?");
        $n->execute(array($p));
        check("$label: exactly one port row for TCP $p", $n->fetchColumn() == 1);
    }
    $orders = $db->query("SELECT rule_order FROM filter WHERE protocol <> 'GEOIP'")->fetchAll(PDO::FETCH_COLUMN);
    check("$label: rule order stays unique", count($orders) == count(array_unique($orders)), json_encode($orders));
}

// fresh install: what tlania-dbprocess install executes (schema, then every update script)
check('update scripts present', count($updates) >= 7);
$db = db_from($schema);
apply($db, updates_after($updates, '0.0.0-0'));
assert_ports($db, 'fresh install');

// the same installation upgraded later: no script that adds these ports runs again
foreach (array('5.0.0-16', '5.0.0-23') as $from) {
    $run = updates_after($updates, $from);
    $before = $db->query('SELECT COUNT(*) FROM filter')->fetchColumn();
    apply($db, $run);
    assert_ports($db, "fresh install, then update from $from");
    check("update from $from adds no filter row", $db->query('SELECT COUNT(*) FROM filter')->fetchColumn() == $before);
}

// an installation that predates 5_* (4.0.0-4) updated to the current version
$db = db_from($schema);
apply($db, updates_after($updates, '0.0.0-0'));
$db->exec("DELETE FROM filter WHERE dport IN (SELECT CAST(id AS TEXT) FROM port WHERE protocol = 'TCP' AND details IN ('587','8088:8089','5281'))");
$db->exec("DELETE FROM port WHERE protocol = 'TCP' AND details IN ('587','8088:8089','5281')");
check('fixture: old installation lacks the three rules', count(accept_rules($db, '587')) + count(accept_rules($db, '8088:8089')) + count(accept_rules($db, '5281')) == 0);
apply($db, updates_after($updates, '4.0.0-4'));
assert_ports($db, 'update from 4.0.0-4');

echo $fails ? "$fails FAILED\n" : "ALL PASS\n";
exit($fails ? 1 : 0);
