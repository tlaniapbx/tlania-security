<?php
/*
 * fail2ban filters asterisk-ami and issabel-gui against the sample log lines
 * kept inside each filter ("# MATCH: line" / "# NOMATCH: line", taken from
 * Asterisk 24.0.0 and the framework's audit.log writer).
 *
 * With fail2ban-regex installed the samples go through it; otherwise the
 * failregex is checked by an emulation: %(name)s interpolation from the
 * filter, fail2ban's date removal (the bracketed date becomes "[]"), a
 * simplified __prefix_line and <HOST> as an IPv4/IPv6 address.
 *
 * Usage: php tests/f2b_filters_test.php   (exit status 1 on any FAIL)
 */
require __DIR__.'/f2b_testlib.inc.php';

$FILTERS = array(
    'asterisk-ami'  => array('203.0.113.5', '2001:db8::5', '198.51.100.7'),
    'issabel-gui'   => array('203.0.113.9', '2001:db8::9', '198.51.100.9', '203.0.113.10'),
);

function samples($file, $kind)
{
    $r = array();
    foreach (file($file, FILE_IGNORE_NEW_LINES) as $line) {
        if (strpos($line, "# $kind: ") === 0) $r[] = substr($line, strlen("# $kind: "));
    }
    return $r;
}

// Emulated host captured by the failregex of $file for $line, or NULL
function emulatedHost($file, $line)
{
    $conf = parseF2bConf($file);
    $def = $conf['Definition'];
    $def['__prefix_line'] = '(?:\[\])?\s*';
    $expand = function ($s) use (&$expand, $def) {
        return preg_replace_callback('/%\((\w+)\)s/', function ($m) use ($expand, $def) {
            return $expand($def[$m[1]]);
        }, $s);
    };
    $host = '(?P<host>(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:]+)';
    // fail2ban cuts the matched date out of the line, leaving its brackets
    $line = preg_replace('/^\[[^\]]+\]/', '[]', $line);
    foreach (explode("\n", $def['failregex']) as $re) {
        $re = str_replace('<HOST>', $host, $expand(trim($re)));
        $m = NULL;
        if (preg_match('/'.str_replace('/', '\/', $re).'/', $line, $m)) return $m['host'];
    }
    return NULL;
}

$regexBin = trim((string)shell_exec('command -v fail2ban-regex 2>/dev/null'));
echo ($regexBin !== '') ? "INFO: using $regexBin\n" : "INFO: fail2ban-regex not installed, emulating the failregex\n";

foreach ($FILTERS as $name => $hosts) {
    $file = "$REPO/setup/etc/fail2ban/filter.d/$name.conf";
    $match = is_file($file) ? samples($file, 'MATCH') : array();
    $nomatch = is_file($file) ? samples($file, 'NOMATCH') : array();
    ok(count($match) == count($hosts) && count($nomatch) > 0, "$name.conf carries its sample lines");
    foreach ($match as $i => $line) {
        if ($regexBin !== '') {
            $out = shell_exec(escapeshellarg($regexBin).' '.escapeshellarg($line).' '.escapeshellarg($file).' 2>&1');
            ok(preg_match('/Lines: 1 lines, 0 ignored, 1 matched/', (string)$out), "$name matches: $line");
        } else {
            $h = emulatedHost($file, $line);
            ok(isset($hosts[$i]) && $h === $hosts[$i], "$name matches host ".(isset($hosts[$i]) ? $hosts[$i] : '?').": $line");
        }
    }
    foreach ($nomatch as $line) {
        if ($regexBin !== '') {
            $out = shell_exec(escapeshellarg($regexBin).' '.escapeshellarg($line).' '.escapeshellarg($file).' 2>&1');
            ok(preg_match('/Lines: 1 lines, 0 ignored, 0 matched/', (string)$out), "$name ignores: $line");
        } else {
            ok(is_null(emulatedHost($file, $line)), "$name ignores: $line");
        }
    }
}

finish();
