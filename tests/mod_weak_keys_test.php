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
 * sec_weak_keys sobre PJSIP (S6): la auditoría lista dispositivos sip, pjsip e iax2
 * con su secret (tlaniaPBX guarda los secrets de pjsip en la tabla sip,
 * palabra clave 'secret'), los conteos coinciden con las filas listadas, el filtro funciona, y un
 * secret nuevo para un dispositivo pjsip se escribe donde lo escribe tlaniaPBX.
 * Usa un fixture SQLite detrás de la interfaz paloDB.
 * Ejecutar: php tests/mod_weak_keys_test.php   (salida 1 ante cualquier fallo)
 */
require __DIR__.'/mod_bootstrap.inc.php';
require_once 'modules/sec_weak_keys/libs/paloSantoWeakKeys.class.php';

$db = new FakePaloDB();
$db->exec("CREATE TABLE devices (id varchar(20), tech varchar(10), dial varchar(50), devicetype varchar(5), user varchar(50), description varchar(50), emergency_cid varchar(100))");
$db->exec("CREATE TABLE sip (id varchar(20), keyword varchar(30), data varchar(255), flags int)");
$db->exec("CREATE TABLE iax (id varchar(20), keyword varchar(30), data varchar(255), flags int)");
$db->exec("INSERT INTO devices (id, tech, description) VALUES
    ('100', 'pjsip', 'Reception'), ('101', 'pjsip', 'Sales'), ('200', 'sip', 'Legacy'),
    ('300', 'iax2', 'Branch'), ('400', 'dahdi', 'Analog'), ('102', 'pjsip', 'NoSecretRow')");
$db->exec("INSERT INTO sip (id, keyword, data, flags) VALUES
    ('100', 'secret', '100', 2), ('100', 'account', '100', 40), ('100', 'context', 'from-internal', 3),
    ('101', 'secret', 'Str0ngPassw0rd', 2), ('101', 'account', '101', 40),
    ('200', 'secret', 'abc', 2),
    ('102', 'account', '102', 40)");
$db->exec("INSERT INTO iax (id, keyword, data, flags) VALUES ('300', 'secret', 'iaxpass300', 2)");

$wk = new paloSantoWeakKeys($db);

$rows = $wk->getWeakKeys(30, 0, '', '');
$ids = array();
foreach ($rows as $r) { if (is_array($r) && isset($r['id'])) $ids[$r['id']] = $r; }
check(isset($ids['100']) && isset($ids['101']), 'audit lists pjsip devices');
check(isset($ids['200']), 'audit still lists chan_sip devices');
check(isset($ids['300']), 'audit still lists iax2 devices');
check(!isset($ids['400']), 'audit ignores dahdi devices');
check(isset($ids['100']) && $ids['100']['data'] === '100' && $ids['100']['tech'] === 'pjsip', 'pjsip secret read from sip table keyword secret');
check(isset($ids['300']) && $ids['300']['data'] === 'iaxpass300', 'iax2 secret read from iax table');
check(count($rows) == 4, 'one row per device with a secret (got '.count($rows).')');
check($wk->getNumWeakKeys('', '') == 4, 'count matches the listed rows');

$rows = $wk->getWeakKeys(30, 0, 'extension', '10');
check(count($rows) == 2, 'filter by extension prefix (10 -> 100, 101)');
check($wk->getNumWeakKeys('extension', '10') == 2, 'filtered count matches');

$page = $wk->getWeakKeys(2, 2, '', '');
check(count($page) == 2 && $page[0]['id'] === '200' && $page[1]['id'] === '300', 'paging spans technologies in id order');

check(getMensaje('12345', '12345') === 'Same Key' && getMensaje('100', '100') === 'Same Key, Short Key', 'weak-key rule: secret equal to extension');
check(getMensaje('101', 'abc') === 'Short Key', 'weak-key rule: short secret');
check(getMensaje('101', 'Str0ngPassw0rd') === 'OK', 'weak-key rule: strong secret is OK');

$dev = $wk->getWeakKeyById('100');
check(is_array($dev) && $dev['tech'] === 'pjsip' && $dev['data'] === '100', 'getWeakKeyById finds a pjsip device');

check($wk->saveNewKey(array('id' => '100', 'new_key' => 'NewSecret99'), 'pjsip') === TRUE, 'saveNewKey accepts a pjsip device');
$sec = $db->getFirstRowQuery("SELECT data FROM sip WHERE id = '100' AND keyword = 'secret'");
check($sec[0] === 'NewSecret99', 'pjsip secret updated in sip table keyword secret');
$ctx = $db->getFirstRowQuery("SELECT data FROM sip WHERE id = '100' AND keyword = 'context'");
check($ctx[0] === 'from-internal', 'other pjsip keywords untouched');
check($wk->saveNewKey(array('id' => '400', 'new_key' => 'NewSecret99'), 'dahdi') === FALSE, 'saveNewKey refuses other technologies');

/* MariaDB (modo estricto) rechazaba el UPDATE cuando el id se enlazaba como número y
 * la tabla sip contenía filas de troncales PJSIP ("Truncated incorrect DECIMAL value:
 * 'pjsip-1'", detectado en un servidor real): el id se compara como texto. */
$src = file_get_contents(dirname(__DIR__).'/modules/sec_weak_keys/libs/paloSantoWeakKeys.class.php');
check(strpos($src, "WHERE id = CAST(? AS CHAR) AND keyword = 'secret'") !== FALSE, 'saveNewKey compares the device id as text');

finish();
