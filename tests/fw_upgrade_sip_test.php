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
 * Los firewalls instalados antes de que SIP-TCP 5060 y SIP-TLS 5061 estuvieran en las
 * reglas por defecto nunca los recibieron al actualizar (solo setup/db/install los tenía):
 * PJSIP sobre TCP/TLS era rechazado. El script de actualización agrega ambos puertos y sus
 * reglas ACCEPT antes del REJECT final de INPUT, sin duplicados en una
 * instalación nueva (cuyo esquema ya los tiene).
 * Ejecutar: php tests/fw_upgrade_sip_test.php   (salida 1 ante cualquier fallo)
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
// la actualización que se ejecuta al actualizar desde las versiones anteriores
$updates = array_merge(glob("$repo/setup/db/update/iptables/version_sql/6_*.sql"), glob("$repo/setup/db/update/iptables/version_sql/7_*.sql"));

function db_from($sql)
{
    $db = new PDO('sqlite::memory:');
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $db->exec($sql);
    return $db;
}
function apply_updates(PDO $db, array $files)
{
    foreach ($files as $f) $db->exec(file_get_contents($f));
}
function sip_rules(PDO $db)
{
    return $db->query("SELECT p.details, f.rule_order FROM filter f JOIN port p ON CAST(p.id AS TEXT) = f.dport
        WHERE f.traffic = 'INPUT' AND f.target = 'ACCEPT' AND f.protocol = 'TCP' AND p.protocol = 'TCP'
        AND p.details IN ('5060', '5061') ORDER BY f.rule_order")->fetchAll(PDO::FETCH_NUM);
}
function reject_order(PDO $db)
{
    return (int)$db->query("SELECT MIN(rule_order) FROM filter WHERE traffic = 'INPUT' AND protocol = 'ALL'
        AND target = 'REJECT'")->fetchColumn();
}

// Una instalación antigua: el esquema por defecto sin los puertos y reglas SIP-TCP/TLS
$old = preg_replace("/^INSERT INTO port[^\n]*'SIP-T(CP|LS)'[^\n]*\n/m", '', $schema);
$old = preg_replace("/^INSERT INTO filter[^\n]*'TCP','ANY','1[89]',[^\n]*\n/m", '', $old);
$db = db_from($old);
check('update scripts 6_* and 7_* exist', count($updates) == 2);
check('fixture: old installation has neither port', $db->query("SELECT COUNT(*) FROM port WHERE details IN ('5060','5061') AND protocol='TCP'")->fetchColumn() == 0);
$db->exec("INSERT INTO port(name,protocol,details,comment) VALUES ('CUSTOM','TCP','8443','admin port')");
apply_updates($db, $updates);
$rules = sip_rules($db);
check('upgrade adds SIP-TCP 5060 and SIP-TLS 5061 ACCEPT rules', array_column($rules, 0) == array('5060', '5061'), json_encode($rules));
check('both rules come before the INPUT catch-all REJECT', count($rules) == 2 && $rules[1][1] < reject_order($db),
    json_encode($rules).' reject at '.reject_order($db));
$orders = $db->query("SELECT rule_order FROM filter WHERE protocol <> 'GEOIP' ORDER BY rule_order")->fetchAll(PDO::FETCH_COLUMN);
check('rule order stays unique', count($orders) == count(array_unique($orders)));
apply_updates($db, $updates);
check('running the updates again adds nothing', count(sip_rules($db)) == 2
    && $db->query("SELECT COUNT(*) FROM port WHERE protocol='TCP' AND details IN ('5060','5061')")->fetchColumn() == 2);

// Una instalación nueva ya los tiene: sin duplicados
$db = db_from($schema);
$before = $db->query('SELECT COUNT(*) FROM filter')->fetchColumn();
apply_updates($db, $updates);
check('fresh install: no duplicate port or rule', count(sip_rules($db)) == 2
    && $db->query('SELECT COUNT(*) FROM filter')->fetchColumn() == $before + 1);   // solo + SUBMISSION 587

// Envío de correo (TCP 587): agregado una sola vez, antes del catch-all, en instalaciones antiguas y nuevas
foreach (array('old' => $old, 'fresh' => $schema) as $kind => $sql) {
    $db = db_from($sql);
    apply_updates($db, $updates); apply_updates($db, $updates);
    $r = $db->query("SELECT f.rule_order FROM filter f JOIN port p ON CAST(p.id AS TEXT) = f.dport
        WHERE f.traffic = 'INPUT' AND f.target = 'ACCEPT' AND f.protocol = 'TCP' AND p.protocol = 'TCP' AND p.details = '587'")->fetchAll(PDO::FETCH_COLUMN);
    check("$kind install: one SUBMISSION 587 ACCEPT rule before the catch-all REJECT", count($r) == 1 && $r[0] < reject_order($db), json_encode($r));
}

echo $fails ? "$fails FAILED\n" : "ALL PASS\n";
exit($fails ? 1 : 0);
