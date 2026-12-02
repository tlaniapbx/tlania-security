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
 * sec_whitelist, sec_geoip_map y sec_geoip_key: el constructor de PHP 8, la
 * validación IPv4/IPv6/CIDR, el argv exacto de tlania-helper y la regla de que
 * el helper nunca se llama con entrada inválida. También se comprueba el filtrado de salida
 * de los datos del mapa (listas de países, JSON de fail2ban, ataques).
 * Ejecutar: php tests/mod_whitelist_geoip_test.php   (salida 1 ante cualquier fallo)
 */
require __DIR__.'/mod_bootstrap.inc.php';

require_once 'modules/sec_ports/libs/paloSantoSecurityHelper.class.php';
require_once 'modules/sec_whitelist/libs/Tlaniawhitelist.class.php';

// ------------------------------------------------------------ lista de permitidos
$db = new FakePaloDB();
$wl = new Tlaniawhitelist($db);
check($wl->_DB === $db, 'Tlaniawhitelist constructor runs on PHP 8 (keeps the DB)');
$threw = FALSE;
try { $wl->checkTable(); } catch (Throwable $e) { $threw = $e->getMessage(); }
check($threw === FALSE, 'checkTable creates the whitelist table'.($threw ? ": $threw" : ''));

$accept = array('10.0.0.1', '192.168.0.0/16', '0.0.0.0/0', '2001:db8::1', '2001:db8::/32', 'fe80::1/128');
$reject = array('', '10.0.0.300', '10.0.0.0/33', '2001:db8::/129', "10.0.0.1\n", '10.0.0.1;reboot',
    '10.0.0.1 -j ACCEPT', '$(id)', '10.0.0.0/8/8', 'fe80::1%eth0', 'example.com');
foreach ($accept as $ip) check($wl->validateIpOrMask($ip) === '', 'whitelist accepts '.json_encode($ip));
foreach ($reject as $ip) check($wl->validateIpOrMask($ip) !== '', 'whitelist rejects '.json_encode($ip));

stub_helper();
check($wl->savewhitelist('2001:DB8::1:5/64', 'office v6') === TRUE, 'savewhitelist IPv6 CIDR succeeds');
check($HELPER_CALLS === array(array('/usr/bin/tlania-helper', 'fwconfig', '--add_wl=2001:db8::/64')),
    'savewhitelist calls fwconfig --add_wl with the normalized network as one argv element');
$row = $db->getFirstRowQuery('SELECT * FROM whitelist', TRUE);
check($row['ip_address'] === '2001:db8::/64' && $row['note'] === 'office v6', 'savewhitelist stores the normalized network');

stub_helper();
check($wl->savewhitelist('10.0.0.1;reboot', 'x') !== TRUE, 'savewhitelist refuses an invalid address');
check(count($HELPER_CALLS) == 0, 'invalid address never reaches tlania-helper');
check($db->getFirstRowQuery('SELECT COUNT(*) FROM whitelist')[0] == 1, 'invalid address is not stored');

stub_helper(array('fwconfig --add_wl=10.1.1.1' => array(1, array('fail'))));
check($wl->savewhitelist('10.1.1.1', '') === FALSE, 'savewhitelist reports a helper failure');

stub_helper();
check($wl->deletewhitelist('2001:db8::/64') === TRUE, 'deletewhitelist succeeds');
check($HELPER_CALLS === array(array('/usr/bin/tlania-helper', 'fwconfig', '--remove_wl=2001:db8::/64')),
    'deletewhitelist calls fwconfig --remove_wl as argv');

// fila basura heredada: eliminada de la BD, nunca pasada al helper
$db->genQuery('INSERT INTO whitelist (ip_address, note) VALUES (?, ?)', array('1.2.3.4 -j DROP', ''));
stub_helper();
$wl->deletewhitelist('1.2.3.4 -j DROP');
check(count($HELPER_CALLS) == 0, 'deletewhitelist never passes an invalid stored value to the helper');
check($db->getFirstRowQuery('SELECT COUNT(*) FROM whitelist WHERE ip_address = ?', FALSE, array('1.2.3.4 -j DROP'))[0] == 0,
    'deletewhitelist removes the invalid stored row');

// ------------------------------------------------------------ mapa geoip
require_once 'modules/sec_geoip_map/libs/tlaniaGeoIPMap.class.php';
$M = 'tlaniaGeoIPMap';

$acts = array(
    'block'     => '--block_country=CN',
    'unblock'   => '--whitelist_country=CN',
    'noneblock' => '--none_country=CN',
);
foreach ($acts as $action => $opt) {
    stub_helper();
    $r = $M::countryAction($action, 'CN');
    check($r[0] === TRUE && $HELPER_CALLS === array(array('/usr/bin/tlania-helper', 'fwconfig', $opt)),
        "geoip $action builds argv fwconfig $opt");
}
foreach (array('cn', 'CHN', "CN\n", "CN'; DROP TABLE filter;--", '', 'C1') as $bad) {
    stub_helper();
    $r = $M::countryAction('block', $bad);
    check($r[0] === FALSE && count($HELPER_CALLS) == 0, 'geoip block rejects '.json_encode($bad).' without calling the helper');
}
stub_helper();
$r = $M::countryAction('reboot', 'CN');
check($r[0] === FALSE && count($HELPER_CALLS) == 0, 'geoip rejects an unknown action');

stub_helper(array('fwconfig --isactivegeoip' => array(1, array('GeoIP data not installed'))));
check($M::geoipAvailable() === FALSE, 'geoipAvailable is FALSE when fwconfig --isactivegeoip fails');
stub_helper(array('fwconfig --isactivegeoip' => array(0, array())));
check($M::geoipAvailable() === TRUE, 'geoipAvailable is TRUE when fwconfig --isactivegeoip succeeds');

check($M::filterCountryList('CN,RU,<script>,us,EC') === 'CN,RU,EC', 'country list keeps only valid codes');
check($M::filterCountryList('') === '', 'empty country list stays empty');
check($M::filterF2bJson('{"CN":3,"<img src=x>":1,"RU":"2x","EC":1}') === '{"CN":3,"EC":1}', 'fail2ban map JSON keeps valid codes and integer counts');
check($M::filterF2bJson('not json') === '{}', 'invalid fail2ban JSON becomes an empty object');
check($M::filterHomeCountry('EC,190.1.2.3') === 'EC,190.1.2.3', 'home country passes a valid answer');
check($M::filterHomeCountry('EC,<b>') === 'EC,', 'home country drops an invalid address');
check($M::filterHomeCountry('ZZ') === 'ZZ,' && $M::filterHomeCountry('') === 'ZZ,', 'home country ZZ or empty (backend without public IP lookup) stays unknown');
$tpl = file_get_contents($ROOT.'/modules/sec_geoip_map/themes/default/map.tpl');
check(strpos($tpl, 'ipwhois') === FALSE && strpos($tpl, "ret[0] != 'ZZ'") !== FALSE && strpos($tpl, 'addHomeFromCountry();') !== FALSE,
    'map places home from the reported country, ZZ stays unknown, no third-party lookup (Tlania T3.8)');
check($M::filterHomeCountry('</script>,1.2.3.4') === 'ZZ,1.2.3.4', 'home country replaces an invalid code');
$attacks = $M::filterAttacks(array(
    array('rowid' => '1', 'source' => 'CN', 'hour' => '10:11:12'),
    array('rowid' => '2', 'source' => '<svg onload=1>', 'hour' => '10:11:12'),
    array('rowid' => '3', 'source' => 'RU', 'hour' => '"><b>'),
));
check($attacks === array(array('rowid' => 1, 'source' => 'CN', 'hour' => '10:11:12'), array('rowid' => 3, 'source' => 'RU', 'hour' => '')),
    'attacks keep valid codes and times only');
$json = $M::jsonForScript(array('k' => '</script><script>alert(1)</script>', 'q' => "a\"b'c&"));
check(strpos($json, '<') === FALSE && strpos($json, '>') === FALSE && strpos($json, "'") === FALSE && strpos($json, '&') === FALSE,
    'jsonForScript escapes markup for an inline script');
check(json_decode($json, TRUE)['k'] === '</script><script>alert(1)</script>', 'jsonForScript round-trips the value');

// ------------------------------------------------------------ llave geoip
require_once 'modules/sec_geoip_key/libs/tlaniaGeoIP_KEY.class.php';
$K = new tlaniaGeoIP_KEY();
foreach (array('abcDEF0123456789', 'AbCdEf_0123456789abcdefghij_mmk') as $k) {
    stub_helper();
    check($K->saveKey($k) === TRUE && $HELPER_CALLS === array(array('/usr/bin/tlania-helper', 'manage_geoip_key', 'save', $k)),
        'geoip key '.json_encode($k).' is saved through argv');
}
foreach (array('', 'abc', 'key with space', 'abc;reboot', '$(id)abcdef', "abcdef\n", str_repeat('a', 65), 'abc`id`def') as $k) {
    stub_helper();
    check($K->saveKey($k) === FALSE && count($HELPER_CALLS) == 0, 'geoip key '.json_encode($k).' is rejected without calling the helper');
}
stub_helper(array('manage_geoip_key get' => array(0, array('abcDEF0123456789'))));
check($K->getKey() === 'abcDEF0123456789', 'getKey returns the stored key');
stub_helper(array('manage_geoip_key get' => array(0, array('<script>'))));
check($K->getKey() === '', 'getKey ignores an invalid stored value');

finish();
