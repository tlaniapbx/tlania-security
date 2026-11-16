<?php
/*
 * Shared helpers of the fail2ban (f2b_*) and portknock (pk_*) tests.
 *
 * The root helpers call absolute paths (/usr/sbin/nft, /usr/bin/fail2ban-client,
 * /var/www/db/...). A Sandbox copies a helper into a scratch directory with
 * those paths replaced by stubs that record their argv (and stdin), so the
 * tests need no root, network, nft kernel access or docker.
 *
 * TEST_REPO=<dir> runs the tests against another checkout (RED on the base).
 */
error_reporting(E_ALL);
ini_set('display_errors', 'stderr');

$REPO = getenv('TEST_REPO') ? rtrim(getenv('TEST_REPO'), '/') : dirname(__DIR__);
$fails = 0;

$SCRATCH = rtrim(sys_get_temp_dir(), '/').'/security-f2b-test.'.bin2hex(random_bytes(6));
mkdir($SCRATCH, 0700);
register_shutdown_function(function () use ($SCRATCH) { rmTree($SCRATCH); });

function ok($cond, $desc)
{
    global $fails;
    if ($cond) {
        echo "PASS: $desc\n";
    } else {
        echo "FAIL: $desc\n";
        $fails++;
    }
}

function finish()
{
    global $fails;
    echo ($fails == 0) ? "ALL PASS\n" : "$fails FAILURE(S)\n";
    exit($fails == 0 ? 0 : 1);
}

function rmTree($path)
{
    if (is_link($path) || is_file($path)) { unlink($path); return; }
    if (!is_dir($path)) return;
    foreach (scandir($path) as $e) if ($e != '.' && $e != '..') rmTree("$path/$e");
    rmdir($path);
}

class Sandbox
{
    public $dir;
    public $log;

    function __construct($name)
    {
        global $SCRATCH;
        $this->dir = "$SCRATCH/$name";
        mkdir($this->dir, 0700, TRUE);
        mkdir("$this->dir/bin");
        $this->log = "$this->dir/calls.log";
        touch($this->log);
    }

    /* Stub binary: records "name\0arg1\0arg2...\n" (and its stdin, see
     * stdinOf()), prints <name>.out, exits with <name>.rc. With
     * $passthrough it then runs the arguments after "--" (runuser). */
    function stub($name, $passthrough = FALSE)
    {
        $path = "$this->dir/bin/$name";
        $q = function ($s) { return escapeshellarg($s); };
        $script = "#!/bin/bash\n".
            "{ printf '%s' ".$q($name)."; for a in \"\$@\"; do printf '\\0%s' \"\$a\"; done; printf '\\n'; } >> ".$q($this->log)."\n".
            "n=\$(wc -l < ".$q($this->log)."); cat > ".$q("$this->dir/stdin.")."\$n\n".
            "[ -f ".$q("$path.out")." ] && cat ".$q("$path.out")."\n";
        if ($passthrough) {
            $script .= "while [ \$# -gt 0 ] && [ \"\$1\" != \"--\" ]; do shift; done; shift\nexec \"\$@\"\n";
        } else {
            $script .= "[ -f ".$q("$path.rc")." ] && exit \$(cat ".$q("$path.rc").")\nexit 0\n";
        }
        file_put_contents($path, $script);
        chmod($path, 0755);
        return $path;
    }

    function stubOutput($name, $out) { file_put_contents("$this->dir/bin/$name.out", $out); }
    function stubExit($name, $rc) { file_put_contents("$this->dir/bin/$name.rc", "$rc"); }
    // stdin of the call number $i of calls() (0-based)
    function stdinOf($i)
    {
        $f = "$this->dir/stdin.".($i + 1);
        return is_file($f) ? file_get_contents($f) : NULL;
    }

    // Copy a helper replacing quoted literal paths ('...' => '...')
    function helper($src, array $replace)
    {
        if (!is_file($src)) return NULL;
        $code = file_get_contents($src);
        foreach ($replace as $from => $to) {
            // Never run a helper that would call the real command (e.g. an old
            // version using the path inside a shell string)
            if (strpos($code, "'$from'") === FALSE && strpos($code, $from) !== FALSE) {
                echo "INFO: ".basename($src)." uses $from in a form the test cannot stub; not run\n";
                return NULL;
            }
            $code = str_replace("'$from'", var_export($to, TRUE), $code);
        }
        $dst = "$this->dir/".basename($src);
        file_put_contents($dst, $code);
        chmod($dst, 0755);
        return $dst;
    }

    // Recorded calls: list of argv arrays (argv[0] = stub name)
    function calls()
    {
        $calls = array();
        foreach (file($this->log, FILE_IGNORE_NEW_LINES) as $line) $calls[] = explode("\0", $line);
        return $calls;
    }

    function reset()
    {
        file_put_contents($this->log, '');
        foreach (glob("$this->dir/stdin.*") as $f) unlink($f);
    }
}

// Run php <script> args...; returns array(exit status, stdout, stderr)
function runPhp($script, array $args, $stdin = NULL)
{
    if (is_null($script)) return array(255, '', 'missing script');
    $cmd = array_merge(array(PHP_BINARY, '-d', 'error_reporting=E_ALL', '-d', 'display_errors=stderr', $script), $args);
    $p = proc_open($cmd, array(0 => is_null($stdin) ? array('file', '/dev/null', 'r') : array('pipe', 'r'),
        1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes);
    if (!is_null($stdin)) { fwrite($pipes[0], $stdin); fclose($pipes[0]); }
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    return array(proc_close($p), $out, $err);
}

/* Minimal fail2ban (Python configparser) reader: [section], "key = value",
 * '#'/';' comment lines, indented continuation lines joined with "\n". */
function parseF2bConf($file)
{
    if (!is_file($file)) return FALSE;
    $conf = array();
    $section = NULL;
    $key = NULL;
    foreach (file($file, FILE_IGNORE_NEW_LINES) as $line) {
        if (preg_match('/^\s*[#;]/', $line) || trim($line) === '') { $key = NULL; continue; }
        $regs = NULL;
        if (preg_match('/^\[([^\]]+)\]\s*$/', $line, $regs)) {
            $section = $regs[1];
            $conf[$section] = array();
            $key = NULL;
        } elseif (preg_match('/^\s+(\S.*)$/', $line, $regs) && !is_null($key)) {
            $conf[$section][$key] .= "\n".rtrim($regs[1]);
        } elseif (!is_null($section) && preg_match('/^([^=:\s]+)\s*[=:]\s*(.*)$/', $line, $regs)) {
            $key = $regs[1];
            $conf[$section][$key] = rtrim($regs[2]);
        }
    }
    return $conf;
}
