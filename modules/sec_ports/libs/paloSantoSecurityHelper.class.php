<?php
/* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Issabel version 5                                                    |
  | http://www.issabel.org                                               |
  +----------------------------------------------------------------------+
  | The contents of this file are subject to the General Public License  |
  | (GPL) Version 2 (the "License"); you may not use this file except in |
  | compliance with the License. You may obtain a copy of the License at |
  | http://www.opensource.org/licenses/gpl-license.php                   |
  +----------------------------------------------------------------------+
*/

/**
 * Runs /usr/bin/issabel-helper with an argv array (no shell involved), so
 * web input is never interpreted by /bin/sh. Callers validate every value
 * before building the argv. Tests replace the runner through $runner.
 */
class paloSantoSecurityHelper
{
    const HELPER = '/usr/bin/issabel-helper';

    /**
     * Optional replacement: callable(array $argv) returning
     * array(int $exitcode, array $outputLines).
     */
    public static $runner = NULL;

    /**
     * Run issabel-helper with the given arguments (helper name first).
     * $output receives stdout+stderr split in lines without line endings.
     * Returns the exit code (-1 when the helper could not be started).
     */
    static function run(array $args, &$output = NULL)
    {
        $argv = array(self::HELPER);
        foreach ($args as $a) $argv[] = (string)$a;
        $output = array();

        if (is_callable(self::$runner)) {
            $r = call_user_func(self::$runner, $argv);
            $output = isset($r[1]) ? (array)$r[1] : array();
            return isset($r[0]) ? (int)$r[0] : -1;
        }

        $proc = @proc_open($argv, array(
            0 => array('file', '/dev/null', 'r'),
            1 => array('pipe', 'w'),
            2 => array('redirect', 1),
        ), $pipes);
        if (!is_resource($proc)) return -1;
        $data = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        $ret = proc_close($proc);
        $data = rtrim((string)$data, "\n");
        $output = ($data === '') ? array() : explode("\n", $data);
        return $ret;
    }
}
?>
