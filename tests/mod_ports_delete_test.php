<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/*
 * sec_ports: eliminar un puerto que ninguna regla del firewall usa informa éxito y
 * no genera ninguna advertencia; un puerto usado por una regla se conserva y se nombra en el error.
 * Detectado por la ejecución funcional de la GUI (la rama else no tenía llaves, así que cada
 * eliminación también ejecutaba el mensaje "port in use" con un $portRow indefinido).
 * Ejecutar: php tests/mod_ports_delete_test.php   (salida 1 ante cualquier fallo)
 */
require __DIR__.'/mod_bootstrap.inc.php';
require_once 'modules/sec_ports/libs/paloSantoFirewallInput.class.php';
require_once 'modules/sec_ports/libs/paloSantoPortService.class.php';

class R4Smarty {
    var $vars = array();
    function assign($k, $v = NULL) { $this->vars[$k] = $v; }
}
function r4_reportPuertos() { return 'REPORT'; }

// Solo se necesita deletePuertos(): tomarlo del código fuente del módulo
$src = file_get_contents($ROOT.'/modules/sec_ports/index.php');
check(preg_match('/\nfunction deletePuertos\(.*?\n}\n/s', $src, $m) === 1, 'deletePuertos found in sec_ports/index.php');
eval(str_replace('reportPuertos(', 'r4_reportPuertos(', $m[0]));

$db = new FakePaloDB();
$db->exec("CREATE TABLE port (id INTEGER PRIMARY KEY, name TEXT, protocol TEXT, details TEXT, comment TEXT)");
$db->exec("CREATE TABLE filter (id INTEGER PRIMARY KEY, sport TEXT, dport TEXT, icmp_type TEXT, number_ip TEXT)");
$db->exec("INSERT INTO port VALUES (7, 'FREE', 'TCP', '4000', ''), (8, 'USED', 'TCP', '4001', '')");
$db->exec("CREATE TABLE portknock_user_auth (id INTEGER PRIMARY KEY, id_port INTEGER)");
// isPortInService(): en uso = referenciado por una regla que port knocking autoriza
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
