<?php
/*
 * sec_accessaudit without the reports package: the class loads, reports a
 * clear message and the page never reaches a fatal "class not found".
 * With a parser present, log lines are parsed and the search highlight is
 * HTML-escaped.
 * Run: php tests/mod_accessaudit_test.php   (exit 1 on any failure)
 */
require __DIR__.'/mod_bootstrap.inc.php';

// No modules/asterisk_log in this tree: LogParser_Full is missing
$threw = FALSE;
try {
    require_once 'modules/sec_accessaudit/libs/paloSantoAccessAudit.class.php';
    $a = new paloSantoAccessaudit();
} catch (Throwable $e) { $threw = $e->getMessage(); }
check($threw === FALSE, 'class loads and constructs without LogParser_Full'.($threw ? ": $threw" : ''));
check(isset($a) && is_null($a->astLog), 'astLog is NULL without the parser');
check(isset($a) && $a->errMsg === 'The audit log viewer needs the Asterisk log module (issabel-reports package), which is not installed',
    'missing parser reports a clear message');
check(isset($a) && $a->ObtainNumAccessLogs('2026-01-01') === array(0) && $a->ObtainAccessLogs(100, 0, '2026-01-01') === array(),
    'queries degrade to empty results');

// With a parser: a fake LogParser_Full fed from an array of lines
if (TRUE) {   // conditional: declared only after the missing-parser checks
class LogParser_Full
{
    public $lines; public $i = 0;
    function __construct($dir = '', $name = '') { $this->lines = $GLOBALS['FAKE_LOG']; }
    function listarFechas() { return array('2026-11-15'); }
    function numeroBytesMensajesFecha($f) { return 1000; }
    function posicionarMensaje($f, $off) { $this->i = 0; }
    function obtenerPosicionMensaje() { return array('2026-11-15', $this->i * 10); }
    function siguienteMensaje() { return isset($this->lines[$this->i]) ? $this->lines[$this->i++] : NULL; }
}
}
$GLOBALS['FAKE_LOG'] = array(
    '[Nov 15 10:00:01] LOGIN admin: Web Interface login successful. Accepted request from 10.0.0.5.',
    '[Nov 15 10:00:09] LOGOUT admin: Web Interface logout successful.',
);
$b = new paloSantoAccessaudit();
check(is_object($b->astLog), 'parser is used when available');
$rows = $b->ObtainAccessLogs(1000, 0, '2026-11-15');
check(count($rows) == 2 && $rows[0]['tipo'] === 'LOGIN' && $rows[0]['origen'] === 'admin', 'log lines are parsed');

$src = file_get_contents($ROOT.'/modules/sec_accessaudit/index.php');
$src = preg_replace('/^<\?php/', '', $src);
$src = preg_replace('/\?>\s*$/', '', $src);
eval($src);
$out = formatLogEntry('login from <b>x</b>', '<script>');
check(strpos($out, '<script>') === FALSE, 'search highlight is escaped');
$out = formatLogEntry('user <b> logged', '<b>');
check(strpos($out, '<span style="background:#ffff00;">&lt;b&gt;</span>') !== FALSE, 'highlight matches the escaped text');

finish();
