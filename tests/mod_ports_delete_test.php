<?php
/*
 * sec_ports: deleting a port that no firewall rule uses reports success and
 * raises no warning; a port used by a rule is kept and named in the error.
 * Found by the functional GUI run (the else branch had no braces, so every
 * deletion also ran the "port in use" message with an undefined $portRow).
 * Run: php tests/mod_ports_delete_test.php   (exit 1 on any failure)
 */
require __DIR__.'/mod_bootstrap.inc.php';
require_once 'modules/sec_ports/libs/paloSantoFirewallInput.class.php';
require_once 'modules/sec_ports/libs/paloSantoPortService.class.php';

class R4Smarty {
    var $vars = array();
    function assign($k, $v = NULL) { $this->vars[$k] = $v; }
}
function r4_reportPuertos() { return 'REPORT'; }

// Only deletePuertos() is needed: take it from the module source
$src = file_get_contents($ROOT.'/modules/sec_ports/index.php');
check(preg_match('/\nfunction deletePuertos\(.*?\n}\n/s', $src, $m) === 1, 'deletePuertos found in sec_ports/index.php');
eval(str_replace('reportPuertos(', 'r4_reportPuertos(', $m[0]));

$db = new FakePaloDB();
$db->exec("CREATE TABLE port (id INTEGER PRIMARY KEY, name TEXT, protocol TEXT, details TEXT, comment TEXT)");
$db->exec("CREATE TABLE filter (id INTEGER PRIMARY KEY, sport TEXT, dport TEXT, icmp_type TEXT, number_ip TEXT)");
$db->exec("INSERT INTO port VALUES (7, 'FREE', 'TCP', '4000', ''), (8, 'USED', 'TCP', '4001', '')");
$db->exec("CREATE TABLE portknock_user_auth (id INTEGER PRIMARY KEY, id_port INTEGER)");
// isPortInService(): in use = referenced by a rule that port knocking authorizes
$db->exec("INSERT INTO filter VALUES (1, '', '8', '', '')");
$db->exec("INSERT INTO portknock_user_auth VALUES (1, 8)");

$smarty = new R4Smarty();
$_POST = array('delete' => 'Delete', '7' => 'on');
$threw = FALSE;
try { $ret = deletePuertos($smarty, 'sec_ports', '', $db, array()); } catch (Throwable $e) { $threw = $e->getMessage(); }
check($threw === FALSE, 'deleting an unused port raises no warning'.($threw ? ": $threw" : ''));
check($db->getFirstRowQuery('SELECT COUNT(*) FROM port WHERE id = 7')[0] == 0, 'unused port is deleted');
check(($smarty->vars['mb_message'] ?? '') === 'Delete correctly', 'unused port: success message, no "in use" error');

$smarty = new R4Smarty();
$_POST = array('delete' => 'Delete', '8' => 'on');
$threw = FALSE;
try { deletePuertos($smarty, 'sec_ports', '', $db, array()); } catch (Throwable $e) { $threw = $e->getMessage(); }
check($threw === FALSE, 'deleting a port in use raises no warning'.($threw ? ": $threw" : ''));
check($db->getFirstRowQuery('SELECT COUNT(*) FROM port WHERE id = 8')[0] == 1, 'port used by a rule is kept');
check(strpos($smarty->vars['mb_message'] ?? '', 'Port used in a firewall rule: USED') !== FALSE, 'in-use error names the port');

finish();
