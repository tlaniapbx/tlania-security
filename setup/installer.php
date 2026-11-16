<?php
/* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Issabel version 4.0.3                                                |
  | http://www.issabel.org                                               |
  +----------------------------------------------------------------------+
  | Copyright (c) 2006 Palosanto Solutions S. A.                         |
  +----------------------------------------------------------------------+
  | The contents of this file are subject to the General Public License  |
  | (GPL) Version 2 (the "License"); you may not use this file except in |
  | compliance with the License. You may obtain a copy of the License at |
  | http://www.opensource.org/licenses/gpl-license.php                   |
  |                                                                      |
  | Software distributed under the License is distributed on an "AS IS"  |
  | basis, WITHOUT WARRANTY OF ANY KIND, either express or implied. See  |
  | the License for the specific language governing rights and           |
  | limitations under the License.                                       |
  +----------------------------------------------------------------------+
  | The Initial Developer of the Original Code is PaloSanto Solutions    |
  +----------------------------------------------------------------------+
*/

/*
 * issabel-security module installer. The RPM %post runs it as the asterisk
 * user (setsid -w runuser -u asterisk -- /usr/bin/php installer.php), after
 * issabel-dbprocess created or updated iptables.db and countries.db. It runs
 * no shell commands; SQLite is accessed through PDO. Every step is
 * idempotent, so install and upgrade run the same steps:
 *
 *  - iptables.db: legacy columns filter.state and tmp_execute.first_time
 *    (old checkFields) and the fail2ban "jails" table with its default rows
 *    (old reloadIssabelconf). /etc/fail2ban/jail.d/issabel.conf is root's
 *    (written by the fb_client helper), never touched here.
 *  - attacks.db: the fail2ban attack log read by the GeoIP map. Owned by
 *    asterisk (this user), mode 0640; the fail2ban action writes it as
 *    asterisk too (runuser), root never opens it.
 *
 * Exit status: 0 when every step succeeded, 1 otherwise (each step still runs).
 */

if (isset($_SERVER['SCRIPT_FILENAME']) && realpath($_SERVER['SCRIPT_FILENAME']) === __FILE__) {
    if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
        fwrite(STDERR, "installer.php must not run as root; run it as the asterisk user\n");
        exit(1);
    }
    exit(securityInstall('/var/www/db') ? 0 : 1);
}

function securityInstall($dbDir)
{
    $ok = TRUE;
    $ok = runStep('iptables.db', function () use ($dbDir) {
        setupIptablesDB("$dbDir/iptables.db");
    }) && $ok;
    $ok = runStep('attacks.db', function () use ($dbDir) {
        setupAttacksDB("$dbDir/attacks.db");
    }) && $ok;
    return $ok;
}

function runStep($name, callable $step)
{
    try {
        $step();
        return TRUE;
    } catch (Throwable $e) {
        fwrite(STDERR, "ERR: $name: ".$e->getMessage()."\n");
        return FALSE;
    }
}

function openSqlite($path)
{
    $db = new PDO('sqlite:'.$path);
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    return $db;
}

function tableExists(PDO $db, $table)
{
    $st = $db->prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?");
    $st->execute(array($table));
    return (bool)$st->fetchColumn();
}

function columnExists(PDO $db, $table, $column)
{
    // PRAGMA takes no bound parameters: $table comes from this file only.
    foreach ($db->query('PRAGMA table_info('.$table.')') as $col) {
        if ($col['name'] === $column) return TRUE;
    }
    return FALSE;
}

function setupIptablesDB($path)
{
    if (!file_exists($path)) throw new RuntimeException("$path does not exist (issabel-dbprocess did not run?)");
    $db = openSqlite($path);

    // Columns added in 2.2.0-1 (databases restored from very old backups).
    $legacy = array(
        array('filter', 'state', 'varchar(50)'),
        array('tmp_execute', 'first_time', 'integer'),
    );
    foreach ($legacy as $c) {
        list($table, $column, $type) = $c;
        if (tableExists($db, $table) && !columnExists($db, $table, $column))
            $db->exec("ALTER TABLE $table ADD COLUMN $column $type");
    }

    // fail2ban jails edited from Security >> Fail2Ban
    if (!tableExists($db, 'jails')) {
        $db->beginTransaction();
        $db->exec('CREATE TABLE jails (id integer primary key, name varchar(30) not null, '.
            'maxretry integer, bantime integer, ignoreip text, enabled integer)');
        $st = $db->prepare('INSERT INTO jails (name, maxretry, bantime, ignoreip, enabled) VALUES (?, ?, ?, ?, ?)');
        foreach (array('asterisk', 'sshd', 'postfix', 'apache', 'cyrus') as $jail) {
            $st->execute(array($jail, 5, 12, '127.0.0.1 ::1', 1));   // as in jail.d/issabel.conf
        }
        $db->commit();
    }
}

function setupAttacksDB($path)
{
    $db = openSqlite($path);
    $db->exec('CREATE TABLE IF NOT EXISTS attacks (source text not null, datetime datetime, '.
        'done int default 0, ip text)');
    $db = NULL;
    if (!chmod($path, 0640)) throw new RuntimeException("cannot chmod $path");
}
