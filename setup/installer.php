<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-15, last modification 2026-11-21.
 *
 * SPDX-FileCopyrightText: Copyright (c) 2006 Palosanto Solutions S. A.
 * SPDX-FileCopyrightText: The Initial Developer of the Original Code is PaloSanto Solutions
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only
 */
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
 * Instalador del módulo tlania-security. El %post del RPM lo ejecuta como el usuario
 * asterisk (setsid -w runuser -u asterisk -- /usr/bin/php installer.php), después de que
 * tlania-dbprocess creó o actualizó iptables.db y countries.db. No ejecuta
 * comandos de shell; SQLite se accede mediante PDO. Cada paso es
 * idempotente, de modo que instalar y actualizar ejecutan los mismos pasos:
 *
 *   - iptables.db: columnas heredadas filter.state y tmp_execute.first_time
 *     (antiguo checkFields) y la tabla "jails" de fail2ban con sus filas por defecto
 *     (antigua recarga de la configuración de fail2ban). /etc/fail2ban/jail.d/tlania.conf es de root
 *     (lo escribe el helper fb_client), aquí nunca se toca.
 *   - jails: las listas blancas de fábrica reciben las redes privadas de las interfaces
 *     (SEG-005); el postinst hace lo mismo en jail.d/tlania.conf con fb_client localnets.
 *   - attacks.db: el registro de ataques de fail2ban que lee el mapa GeoIP. Pertenece a
 *     asterisk (este usuario), modo 0640; la acción de fail2ban también lo escribe como
 *     asterisk (runuser), root nunca lo abre.
 *
 * Estado de salida: 0 cuando todos los pasos tuvieron éxito, 1 en caso contrario (cada paso se ejecuta igualmente).
 */

if (isset($_SERVER['SCRIPT_FILENAME']) && realpath($_SERVER['SCRIPT_FILENAME']) === __FILE__) {
    if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
        fwrite(STDERR, "installer.php must not run as root; run it as the asterisk user\n");
        exit(1);
    }
    exit(securityInstall('/var/www/db') ? 0 : 1);
}

function securityInstall($dbDir, $ifaces = NULL)
{
    $ok = TRUE;
    $ok = runStep('iptables.db', function () use ($dbDir) {
        setupIptablesDB("$dbDir/iptables.db");
    }) && $ok;
    $ok = runStep('jails local networks', function () use ($dbDir, $ifaces) {
        if (is_null($ifaces)) $ifaces = net_get_interfaces();
        addLocalNetworks("$dbDir/iptables.db", localNetworks(is_array($ifaces) ? $ifaces : array()));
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
    // PRAGMA no admite parámetros enlazados: $table proviene solo de este archivo.
    foreach ($db->query('PRAGMA table_info('.$table.')') as $col) {
        if ($col['name'] === $column) return TRUE;
    }
    return FALSE;
}

function setupIptablesDB($path)
{
    if (!file_exists($path)) throw new RuntimeException("$path does not exist (tlania-dbprocess did not run?)");
    $db = openSqlite($path);

    // Columnas agregadas en 2.2.0-1 (bases de datos restauradas desde respaldos muy antiguos).
    $legacy = array(
        array('filter', 'state', 'varchar(50)'),
        array('tmp_execute', 'first_time', 'integer'),
    );
    foreach ($legacy as $c) {
        list($table, $column, $type) = $c;
        if (tableExists($db, $table) && !columnExists($db, $table, $column))
            $db->exec("ALTER TABLE $table ADD COLUMN $column $type");
    }

    // jails de fail2ban editados desde Seguridad >> Fail2Ban
    if (!tableExists($db, 'jails')) {
        $db->beginTransaction();
        $db->exec('CREATE TABLE jails (id integer primary key, name varchar(30) not null, '.
            'maxretry integer, bantime integer, ignoreip text, enabled integer)');
        $st = $db->prepare('INSERT INTO jails (name, maxretry, bantime, ignoreip, enabled) VALUES (?, ?, ?, ?, ?)');
        foreach (array('asterisk', 'sshd', 'postfix', 'apache', 'cyrus') as $jail) {
            $st->execute(array($jail, 5, 12, '127.0.0.1 ::1', 1));   // igual que en jail.d/tlania.conf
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

/* Redes privadas IPv4 (RFC 1918) de las interfaces del equipo, en forma red/prefijo y
 * ordenadas; $ifaces tiene la forma de net_get_interfaces(). Las direcciones públicas,
 * de loopback e IPv6 no cuentan. La misma regla aplica fb_client localnets al archivo de jails. */
function localNetworks(array $ifaces)
{
    $private = array(array('10.0.0.0', 8), array('172.16.0.0', 12), array('192.168.0.0', 16));
    $nets = array();
    foreach ($ifaces as $iface) {
        if (!isset($iface['unicast']) || !is_array($iface['unicast'])) continue;
        foreach ($iface['unicast'] as $a) {
            if (!isset($a['family'], $a['address'], $a['netmask']) || $a['family'] != 2) continue;
            $ip = ip2long($a['address']);
            $mask = ip2long($a['netmask']);
            if ($ip === FALSE || $mask === FALSE) continue;
            $prefix = substr_count(decbin($mask), '1');
            if ($prefix == 0 || (($mask << $prefix) & 0xFFFFFFFF) != 0) continue;   // máscara no contigua
            foreach ($private as $p) {
                $pmask = (0xFFFFFFFF << (32 - $p[1])) & 0xFFFFFFFF;
                if ($prefix >= $p[1] && ($ip & $pmask) == ip2long($p[0])) {
                    $nets[$ip & $mask] = long2ip($ip & $mask)."/$prefix";
                    break;
                }
            }
        }
    }
    ksort($nets);
    return array_values($nets);
}

/* SEG-005: un administrador en la red local no debe quedar bloqueado. Las listas blancas
 * que siguen siendo las de fábrica (127.0.0.1 ::1) reciben las redes locales; las que el
 * administrador cambió se conservan tal cual. Idempotente: tras agregarlas la lista ya no
 * es la de fábrica. */
function addLocalNetworks($path, array $nets)
{
    if (count($nets) == 0) return;
    $db = openSqlite($path);
    if (!tableExists($db, 'jails')) return;
    $st = $db->prepare('UPDATE jails SET ignoreip = ? WHERE ignoreip = ?');
    $st->execute(array('127.0.0.1 ::1 '.implode(' ', $nets), '127.0.0.1 ::1'));
}
