<?php
/*
 * Shared bootstrap for the module tests (tests/mod_*_test.php).
 *  - E_ALL with every notice/deprecation turned into a failure
 *  - framework stubs (_tr, getParameter, paloNetwork) in a scratch dir
 *  - FakePaloDB: the paloDB interface over an in-memory SQLite PDO
 *  - helper runner stub that records the issabel-helper argv
 * Scratch lives in sys_get_temp_dir(), outside the repository.
 */
error_reporting(E_ALL);
ini_set('display_errors', '1');
set_error_handler(function ($no, $str, $file, $line) {
    if (!(error_reporting() & $no)) return FALSE;   // @-suppressed
    throw new ErrorException($str, 0, $no, $file, $line);
});

$ROOT = dirname(__DIR__);
$failures = 0;
$passes = 0;

function check($cond, $name)
{
    global $failures, $passes;
    if ($cond) { $passes++; echo "PASS: $name\n"; }
    else { $failures++; echo "FAIL: $name\n"; }
}

function finish()
{
    global $failures, $passes;
    echo "\n$passes passed, $failures failed\n";
    exit($failures ? 1 : 0);
}

// Scratch dir with framework stubs resolvable as "libs/..." through include_path
$MOD_TMP = rtrim(sys_get_temp_dir(), '/').'/issabel-sec-modtest-'.getmypid();
@mkdir("$MOD_TMP/libs", 0700, TRUE);
file_put_contents("$MOD_TMP/libs/paloSantoNetwork.class.php", <<<'PHP'
<?php
class paloNetwork {
    function obtener_interfases_red() { return array('eth0' => array('Name' => 'eth0')); }
}
PHP
);
set_include_path($ROOT.PATH_SEPARATOR.$MOD_TMP.PATH_SEPARATOR.get_include_path());
register_shutdown_function(function () use ($MOD_TMP) {
    @unlink("$MOD_TMP/libs/paloSantoNetwork.class.php");
    @rmdir("$MOD_TMP/libs");
    @rmdir($MOD_TMP);
});

if (!function_exists('_tr')) {
    function _tr($s) { return $s; }
}
if (!function_exists('getParameter')) {
    function getParameter($p)
    {
        if (isset($_POST[$p])) return $_POST[$p];
        if (isset($_GET[$p])) return $_GET[$p];
        return NULL;
    }
}

/** paloDB look-alike over SQLite (same return conventions as paloDB). */
class FakePaloDB
{
    public $conn;
    public $errMsg = '';
    public $connStatus = FALSE;
    public $queries = array();

    function __construct()
    {
        $this->conn = new PDO('sqlite::memory:');
        $this->conn->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    }

    private function _run($query, $param)
    {
        $this->queries[] = array($query, $param);
        try {
            $st = $this->conn->prepare($query);
            $st->execute(is_array($param) ? array_values($param) : array());
            $this->errMsg = '';
            return $st;
        } catch (PDOException $e) {
            $this->errMsg = $e->getMessage();
            return FALSE;
        }
    }

    function genQuery($query, $param = NULL)
    {
        return $this->_run($query, $param) !== FALSE;
    }

    function genExec($query, $param = NULL)
    {
        return $this->genQuery($query, $param);
    }

    function fetchTable($query, $arr_colnames = FALSE, $param = NULL)
    {
        $st = $this->_run($query, $param);
        if ($st === FALSE) return FALSE;
        return $st->fetchAll($arr_colnames ? PDO::FETCH_ASSOC : PDO::FETCH_NUM);
    }

    function getFirstRowQuery($query, $arr_colnames = FALSE, $param = NULL)
    {
        $r = $this->fetchTable($query, $arr_colnames, $param);
        if ($r === FALSE) return FALSE;
        return count($r) > 0 ? $r[0] : array();
    }

    function exec($sql)
    {
        $this->conn->exec($sql);
    }
}

/** Install a recording helper runner. $answers maps "joined argv" => array(rc, lines). */
$HELPER_CALLS = array();
function stub_helper(array $answers = array())
{
    global $HELPER_CALLS;
    $HELPER_CALLS = array();
    paloSantoSecurityHelper::$runner = function (array $argv) use ($answers) {
        global $HELPER_CALLS;
        $HELPER_CALLS[] = $argv;
        $key = implode(' ', array_slice($argv, 1));
        return isset($answers[$key]) ? $answers[$key] : array(0, array());
    };
}
?>
