<?php
/*
 * Firewalls installed before SIP-TCP 5060 and SIP-TLS 5061 were in the
 * default rules never got them on upgrade (only setup/db/install had them):
 * PJSIP over TCP/TLS was rejected. The update script adds both ports and their
 * ACCEPT rules before the INPUT catch-all REJECT, without duplicates on a
 * fresh install (whose schema already has them).
 * Run: php tests/fw_upgrade_sip_test.php   (exit 1 on any failure)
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
// the update that runs when upgrading from the releases before it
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

// An old installation: the default schema without the SIP-TCP/TLS ports and rules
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

// A fresh installation already has them: no duplicate
$db = db_from($schema);
$before = $db->query('SELECT COUNT(*) FROM filter')->fetchColumn();
apply_updates($db, $updates);
check('fresh install: no duplicate port or rule', count(sip_rules($db)) == 2
    && $db->query('SELECT COUNT(*) FROM filter')->fetchColumn() == $before + 1);   // + SUBMISSION 587 only

// Mail submission (TCP 587): added once, before the catch-all, on old and fresh installs
foreach (array('old' => $old, 'fresh' => $schema) as $kind => $sql) {
    $db = db_from($sql);
    apply_updates($db, $updates); apply_updates($db, $updates);
    $r = $db->query("SELECT f.rule_order FROM filter f JOIN port p ON CAST(p.id AS TEXT) = f.dport
        WHERE f.traffic = 'INPUT' AND f.target = 'ACCEPT' AND f.protocol = 'TCP' AND p.protocol = 'TCP' AND p.details = '587'")->fetchAll(PDO::FETCH_COLUMN);
    check("$kind install: one SUBMISSION 587 ACCEPT rule before the catch-all REJECT", count($r) == 1 && $r[0] < reject_order($db), json_encode($r));
}

echo $fails ? "$fails FAILED\n" : "ALL PASS\n";
exit($fails ? 1 : 0);
