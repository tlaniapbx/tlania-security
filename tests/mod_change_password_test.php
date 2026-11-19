<?php
/*
 * Security -> Advanced settings: changing the database password of
 * issabelPBX touches ampusers, the MariaDB user asteriskuser (ALTER USER
 * commits implicitly: no transaction) and the configuration files (helper).
 * When a later step failed, the earlier ones stayed changed: MariaDB and the
 * configuration files disagreed and issabelPBX / CDR over ODBC could no longer
 * connect. The earlier steps are now undone with the values read before.
 * Run: php tests/mod_change_password_test.php   (exit 1 on any failure)
 */
$fails = 0;
function check($name, $ok, $detail = '')
{
    global $fails;
    echo ($ok ? 'PASS' : 'FAIL').": $name".((!$ok && $detail !== '') ? "\n  $detail" : '')."\n";
    if (!$ok) $fails++;
}
$repo = dirname(__DIR__);
$scratch = sys_get_temp_dir().'/sec-chpw-'.getmypid();
@mkdir($scratch, 0700);
register_shutdown_function(function () use ($scratch) { exec('rm -rf '.escapeshellarg($scratch)); });
file_put_contents("$scratch/issabelpbx.conf", "<?php\n\$amp_conf['AMPDBUSER'] = 'asteriskuser';\n\$amp_conf['AMPDBPASS']  = 'Old\\'Pw';\n");

class paloDB
{
    public $errMsg = '';
    public $connStatus = TRUE;
    public $queries = array();
    public $failOn = NULL;      // regex: genQuery fails when the SQL matches
    function __construct($dsn = NULL) {}
    function genQuery($sql, $params = array())
    {
        $this->queries[] = array($sql, $params);
        if (!is_null($this->failOn) && preg_match($this->failOn, $sql)) { $this->errMsg = 'simulated failure'; return FALSE; }
        return TRUE;
    }
    function getFirstRowQuery($sql, $assoc = FALSE, $params = array())
    {
        return (strpos($sql, 'FROM ampusers') !== FALSE) ? array('password_sha1' => 'oldsha1') : array();
    }
}
if (!function_exists('_tr')) { function _tr($s) { return $s; } }
require_once "$repo/modules/sec_advanced_settings/libs/paloSantoChangePassword.class.php";

class TestSettings extends paloSantoAdvancedSecuritySettings
{
    public static $helperRc = 0;
    public static $helperCalls = 0;
    static function runHelper(array $argv, $stdin = '')
    {
        self::$helperCalls++;
        return array(self::$helperRc, self::$helperRc == 0 ? array('CHANGED /etc/amportal.conf') : array('ERR: failed'));
    }
}
function run_change($failOn, $helperRc)
{
    global $scratch;
    $db = new paloDB();
    $db->failOn = $failOn;
    TestSettings::$helperRc = $helperRc;
    TestSettings::$helperCalls = 0;
    $s = new TestSettings(array('ipbx_conf' => "$scratch/issabelpbx.conf"), $db);
    $r = $s->changeIssabelPBXPassword('N3w.Pw', array());
    return array($r, $db->queries);
}
function q_has(array $queries, $sqlRe, $param = NULL)
{
    foreach ($queries as $q) {
        if (preg_match($sqlRe, $q[0]) && (is_null($param) || in_array($param, $q[1], TRUE))) return TRUE;
    }
    return FALSE;
}

// 1. everything works
list($r, $q) = run_change(NULL, 0);
check('all steps succeed: result true', is_array($r) && $r['result'] === TRUE, json_encode($r));
check('admin hash and asteriskuser set to the new password',
    q_has($q, '/UPDATE ampusers SET password_sha1=sha1\(\?\)/', 'N3w.Pw') && q_has($q, "/ALTER USER 'asteriskuser'/", 'N3w.Pw'));
check('nothing undone on success', !q_has($q, "/ALTER USER 'asteriskuser'/", "Old'Pw") && !q_has($q, '/password_sha1 = \?/', 'oldsha1'));

// 2. configuration files fail after MariaDB changed: both earlier steps undone
list($r, $q) = run_change(NULL, 1);
check('files step fails: result false', (is_array($r) ? $r['result'] : $r) === FALSE);
check('asteriskuser gets its previous password back (read from issabelpbx.conf)',
    q_has($q, "/ALTER USER 'asteriskuser'/", "Old'Pw"), json_encode($q));
check('admin keeps its previous hash', q_has($q, '/UPDATE ampusers SET password_sha1 = \? WHERE/', 'oldsha1'), json_encode($q));

// 3. ALTER USER fails: admin hash undone, files untouched
list($r, $q) = run_change('/ALTER USER/', 0);
check('ALTER USER fails: result false', (is_array($r) ? $r['result'] : $r) === FALSE);
check('admin keeps its previous hash', q_has($q, '/UPDATE ampusers SET password_sha1 = \? WHERE/', 'oldsha1'));
check('configuration files not touched', TestSettings::$helperCalls == 0);

echo $fails ? "$fails FAILED\n" : "ALL PASS\n";
exit($fails ? 1 : 0);
