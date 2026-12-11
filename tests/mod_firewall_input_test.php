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
 * Validación de entrada del firewall usada por sec_rules / sec_ports / sec_whitelist /
 * sec_geoip_map: tablas de aceptar/rechazar para los validadores compartidos, validación
 * de reglas (paloSantoRules::validateRule) y validación de puertos
 * (paloSantoPortService::validatePort).
 * Ejecutar: php tests/mod_firewall_input_test.php   (salida 1 ante cualquier fallo)
 */
require __DIR__.'/mod_bootstrap.inc.php';

require_once 'modules/sec_ports/libs/paloSantoFirewallInput.class.php';
require_once 'modules/sec_ports/libs/paloSantoPortService.class.php';
require_once 'modules/sec_rules/libs/paloSantoRules.class.php';

$V = 'paloSantoFirewallInput';

// ------------------------------------------------------------ tablas de validadores
$table = array(
    'isIPv4' => array(
        'accept' => array('10.0.0.1', '0.0.0.0', '255.255.255.255', '192.168.1.10'),
        'reject' => array('', '256.1.1.1', '1.2.3', '1.2.3.4/24', "1.2.3.4\n", '01.2.3.4', '1.2.3.4 ', '::1', 'a.b.c.d', '1.2.3.4;id'),
    ),
    'isIPv6' => array(
        'accept' => array('::1', '::', '2001:db8::1', 'fe80::1:2:3:4', '2001:DB8:0:0:0:0:0:1'),
        'reject' => array('', '2001:db8::1/64', "::1\n", 'fe80::1%eth0', '1.2.3.4', '2001:db8:::1', 'gggg::1'),
    ),
    'isCidr' => array(
        'accept' => array('10.0.0.0/8', '10.0.0.1', '0.0.0.0/0', '2001:db8::/32', '::/0', '2001:db8::1/128', '1.2.3.4/32'),
        'reject' => array('', '10.0.0.0/33', '2001:db8::/129', '10.0.0.0/', '10.0.0.0/8/8', "10.0.0.0/8\n", '10.0.0.0/-1', '10.0.0.0/08x', 'host/24', '10.0.0.0/8 ;reboot'),
    ),
    'isPortSpec' => array(
        'accept' => array('80', '1', '65535', '5004:5082', '10000:20000'),
        'reject' => array('', '0', '65536', '20000:10000', '80:80', '80-90', '80:', ':80', "80\n", '80,443', 'http', '1:2:3'),
    ),
    'isInterface' => array(
        'accept' => array('ANY', 'eth0', 'eth0.100', 'enp3s0f1', 'br-lan', 'wg0', 'eth0:1'),
        'reject' => array('', '-eth0', 'eth0;ls', 'eth0 ', 'averyveryverylongname', "eth0\n", 'eth"0', 'eth0}'),
    ),
    'isCountryCode' => array(
        'accept' => array('US', 'EC', 'AR', 'CN'),
        'reject' => array('', 'us', 'USA', 'U', "US\n", 'U1', "US' OR 1=1", 'U S'),
    ),
    'isTarget' => array(
        'accept' => array('ACCEPT', 'DROP', 'REJECT'),
        'reject' => array('', 'accept', 'RETURN', 'ACCEPT ', 'LOG', 'JUMP'),
    ),
    'isTraffic' => array(
        'accept' => array('INPUT', 'OUTPUT', 'FORWARD'),
        'reject' => array('', 'input', 'PREROUTING', 'INPUT;'),
    ),
    'isProtocol' => array(
        'accept' => array('ALL', 'TCP', 'UDP', 'ICMP', 'IP', 'STATE', 'GEOIP'),
        'reject' => array('', 'tcp', 'SCTP', 'TCP '),
    ),
    'isState' => array(
        'accept' => array('Established', 'Related', 'Established,Related'),
        'reject' => array('', 'NEW', 'Related,Established', 'established', 'Established;'),
    ),
    'isIcmpType' => array(
        'accept' => array('8', '0', '255', 'echo-request', 'destination-unreachable'),
        'reject' => array('', '256', '-8', 'echo request', "8\n", 'echo;'),
    ),
);
foreach ($table as $fn => $cases) {
    foreach ($cases['accept'] as $v) check($V::$fn($v) == TRUE, "$fn accepts ".json_encode($v));
    foreach ($cases['reject'] as $v) check($V::$fn($v) == FALSE, "$fn rejects ".json_encode($v));
}
check($V::isPrefix('24', 4) && !$V::isPrefix('33', 4) && $V::isPrefix('128', 6) && !$V::isPrefix('129', 6), 'isPrefix bounds per family');
check($V::normalizeCidr('192.168.1.77/24') === '192.168.1.0/24', 'normalizeCidr clears IPv4 host bits');
check($V::normalizeCidr('2001:DB8::1:2/64') === '2001:db8::/64', 'normalizeCidr clears IPv6 host bits, lower case');
check($V::normalizeCidr('10.1.2.3/32') === '10.1.2.3', 'normalizeCidr /32 is a host');
check($V::normalizeCidr('10.1.2.3') === '10.1.2.3', 'normalizeCidr plain address');
check(is_null($V::normalizeCidr('10.1.2.3/40')), 'normalizeCidr rejects bad prefix');

// ------------------------------------------------------------ datos de prueba de reglas
function rules_db()
{
    $db = new FakePaloDB();
    $db->exec("CREATE TABLE filter(id integer primary key, traffic varchar(15) not null, eth_in varchar(15) not null,
        eth_out varchar(15) not null, ip_source varchar(50), ip_destiny varchar(50), protocol varchar(10) not null,
        sport varchar(20), dport varchar(20), icmp_type varchar(50), number_ip varchar(25), target varchar(15) not null,
        rule_order integer not null, activated integer not null default 1, state varchar(50))");
    $db->exec("CREATE TABLE port(id integer primary key, name varchar(15) not null, protocol varchar(7) not null, details varchar(50) not null, comment varchar(100))");
    $db->exec("CREATE TABLE tmp_execute(id integer primary key, exec_in_sys integer not null, first_time integer not null)");
    $db->exec("INSERT INTO tmp_execute(exec_in_sys,first_time) VALUES (1,0)");
    $db->exec("INSERT INTO port(id,name,protocol,details,comment) VALUES (1,'HTTP','TCP','80','80'),(11,'SIP','UDP','5004:5082',''),(30,'ping','ICMP','8:0',''),(31,'GRE','IP','47','')");
    return $db;
}

function base_rule(array $over = array())
{
    return array_merge(array(
        'traffic' => 'INPUT', 'interface_in' => 'eth0', 'interface_out' => NULL,
        'ip_source' => '0.0.0.0', 'mask_source' => '0', 'ip_destin' => '0.0.0.0', 'mask_destin' => '0',
        'protocol' => 'TCP', 'port_in' => 'ANY', 'port_out' => '1', 'type_icmp' => NULL, 'id_ip' => NULL,
        'state' => '', 'geoipcountries' => '', 'geoipcontinents' => '', 'target' => 'ACCEPT', 'orden' => '',
    ), $over);
}

$db = rules_db();
$pRules = new paloSantoRules($db);
$cols = array_column($db->fetchTable('PRAGMA table_info(filter)', TRUE), 'name');
check(in_array('countries', $cols) && in_array('continents', $cols), 'updateStructure adds missing countries/continents columns');
$db->queries = array();
$errs = 0;
new paloSantoRules($db);
foreach ($db->queries as $q) if (stripos($q[0], 'ALTER TABLE') !== FALSE) $errs++;
check($pRules->hasField('filter', 'countries') == 1 && $pRules->hasField('filter', 'nosuch') == 0, 'hasField reports existing and missing columns');
check($errs == 0, 'no ALTER TABLE once the columns exist (backend schema already created them)');
check(method_exists($pRules, 'validateRule'), 'paloSantoRules::validateRule exists');

$cases = array(
    'valid TCP rule'                => array(base_rule(), TRUE),
    'valid IPv6 source /64'         => array(base_rule(array('ip_source' => '2001:db8::5', 'mask_source' => '64')), TRUE),
    'valid IPv6 source and dest'    => array(base_rule(array('ip_source' => '2001:db8::5', 'mask_source' => '64', 'ip_destin' => 'fd00::1', 'mask_destin' => '128')), TRUE),
    'valid ICMP rule'               => array(base_rule(array('protocol' => 'ICMP', 'port_in' => NULL, 'port_out' => NULL, 'type_icmp' => '30')), TRUE),
    'valid IP rule'                 => array(base_rule(array('protocol' => 'IP', 'port_in' => NULL, 'port_out' => NULL, 'id_ip' => '31')), TRUE),
    'valid STATE rule'              => array(base_rule(array('protocol' => 'STATE', 'port_in' => NULL, 'port_out' => NULL, 'state' => 'Established,Related')), TRUE),
    'valid GEOIP rule'              => array(base_rule(array('protocol' => 'GEOIP', 'port_in' => NULL, 'port_out' => NULL, 'target' => 'DROP', 'geoipcountries' => array('CN', 'RU'), 'geoipcontinents' => array('AF'))), TRUE),
    'valid FORWARD rule'            => array(base_rule(array('traffic' => 'FORWARD', 'interface_out' => 'ANY', 'protocol' => 'ALL', 'port_in' => NULL, 'port_out' => NULL)), TRUE),
    'bad traffic'                   => array(base_rule(array('traffic' => 'PREROUTING')), FALSE),
    'bad target'                    => array(base_rule(array('target' => 'RETURN')), FALSE),
    'target injection'              => array(base_rule(array('target' => "ACCEPT'; drop")), FALSE),
    'bad protocol'                  => array(base_rule(array('protocol' => 'SCTP')), FALSE),
    'bad interface'                 => array(base_rule(array('interface_in' => 'eth0"; reboot')), FALSE),
    'IPv4 mask 33'                  => array(base_rule(array('ip_source' => '10.0.0.1', 'mask_source' => '33')), FALSE),
    'IPv6 mask 129'                 => array(base_rule(array('ip_source' => '2001:db8::1', 'mask_source' => '129')), FALSE),
    'bad ip'                        => array(base_rule(array('ip_source' => '10.0.0.300', 'mask_source' => '24')), FALSE),
    'ip with shell'                 => array(base_rule(array('ip_destin' => '1.2.3.4;id', 'mask_destin' => '32')), FALSE),
    'mixed families'                => array(base_rule(array('ip_source' => '10.0.0.1', 'mask_source' => '32', 'ip_destin' => 'fd00::1', 'mask_destin' => '128')), FALSE),
    'non-any ip with mask 0'        => array(base_rule(array('ip_source' => '10.0.0.1', 'mask_source' => '0')), FALSE),
    'port id not numeric'           => array(base_rule(array('port_out' => '80:90')), FALSE),
    'port id of wrong protocol'     => array(base_rule(array('port_out' => '11')), FALSE),
    'unknown port id'               => array(base_rule(array('port_out' => '999')), FALSE),
    'icmp id of a TCP port'         => array(base_rule(array('protocol' => 'ICMP', 'port_in' => NULL, 'port_out' => NULL, 'type_icmp' => '1')), FALSE),
    'bad state'                     => array(base_rule(array('protocol' => 'STATE', 'port_in' => NULL, 'port_out' => NULL, 'state' => 'NEW')), FALSE),
    'bad country'                   => array(base_rule(array('protocol' => 'GEOIP', 'port_in' => NULL, 'port_out' => NULL, 'geoipcountries' => array("CN' OR '1"))), FALSE),
    'lower case country'            => array(base_rule(array('protocol' => 'GEOIP', 'port_in' => NULL, 'port_out' => NULL, 'geoipcountries' => array('cn'))), FALSE),
    'bad order'                     => array(base_rule(array('orden' => '1; DROP')), FALSE),
);
foreach ($cases as $name => $c) {
    $v = $c[0];
    $err = $pRules->validateRule($v);
    check(($err === '') === $c[1], "validateRule: $name".($c[1] ? '' : ' is rejected'));
}

$v = base_rule(array('ip_source' => '192.168.10.77', 'mask_source' => '24'));
$pRules->validateRule($v);
check($v['ip_source'] === '192.168.10.0' && $v['mask_source'] === '24', 'validateRule normalizes IPv4 network address');
$v = base_rule(array('ip_source' => '2001:DB8::1:2', 'mask_source' => '64'));
$pRules->validateRule($v);
check($v['ip_source'] === '2001:db8::' && $v['mask_source'] === '64', 'validateRule normalizes IPv6 network address');
// C-13: un origen vacío ya no se guarda en silencio como «cualquier origen»
$v = base_rule(array('ip_source' => '', 'mask_source' => ''));
check($pRules->validateRule($v) === 'The source address is required (write 0.0.0.0 with mask 0 for any source)',
    'validateRule rejects an empty source address and asks for an explicit value');
$v = base_rule(array('ip_source' => '  ', 'mask_source' => '24'));
check($pRules->validateRule($v) !== '', 'validateRule rejects a blank source address');
$v = base_rule(array('ip_source' => '0.0.0.0', 'mask_source' => '0'));
check($pRules->validateRule($v) === '' && $v['ip_source'] === '0.0.0.0' && $v['mask_source'] === '0', 'explicit 0.0.0.0 source still means any source');
$v = base_rule(array('ip_destin' => '', 'mask_destin' => ''));
check($pRules->validateRule($v) === '' && $v['ip_destin'] === '0.0.0.0' && $v['mask_destin'] === '0', 'validateRule still maps an empty destination to any');
$esLang = file_get_contents($ROOT.'/modules/sec_rules/lang/es.lang');
check(strpos($esLang, '"The source address is required (write 0.0.0.0 with mask 0 for any source)" =>') !== FALSE, 'es.lang translates the empty source message');
check(strpos($esLang, '"Wrong value for ip" => "Valor inválido para ip"') === FALSE, 'es.lang explains an invalid IP address in full Spanish');

// saveRule guarda la regla IPv6 exactamente, mediante sentencias preparadas
$v = base_rule(array('ip_source' => '2001:db8::5', 'mask_source' => '64'));
check($pRules->validateRule($v) === '' && $pRules->saveRule($v) == TRUE, 'saveRule stores a validated IPv6 rule');
$row = $db->getFirstRowQuery("SELECT * FROM filter ORDER BY id DESC LIMIT 1", TRUE);
check($row['ip_source'] === '2001:db8::/64' && $row['ip_destiny'] === '0.0.0.0/0' && $row['dport'] === '1' && $row['target'] === 'ACCEPT', 'stored IPv6 row has canonical source and any destination');

// Una regla nueva va antes del REJECT/DROP final catch-all de su propia cadena, no
// después: agregada al final (comportamiento upstream) una regla ACCEPT nunca coincidía
// hasta que el usuario la reordenaba (detectado en un servidor real).
$db2 = rules_db();
$p2 = new paloSantoRules($db2);
$p2->updateStructure();
$db2->exec("INSERT INTO filter(traffic,eth_in,eth_out,ip_source,ip_destiny,protocol,target,rule_order,activated,state) VALUES
    ('INPUT','ANY','','0.0.0.0/0','0.0.0.0/0','STATE','ACCEPT',1,1,'Established,Related'),
    ('INPUT','ANY','','0.0.0.0/0','0.0.0.0/0','ALL','REJECT',2,1,''),
    ('FORWARD','ANY','ANY','0.0.0.0/0','0.0.0.0/0','ALL','REJECT',3,1,'')");
$v = base_rule(array('ip_source' => '192.0.2.0', 'mask_source' => '24'));
check($p2->validateRule($v) === '' && $p2->saveRule($v) == TRUE, 'saveRule with a catch-all REJECT present');
$ord = array();
foreach ($db2->fetchTable("SELECT traffic, protocol, ip_source, rule_order FROM filter ORDER BY rule_order", TRUE) as $r)
    $ord[] = $r['traffic'].':'.$r['protocol'].':'.$r['ip_source'].':'.$r['rule_order'];
check($ord === array('INPUT:STATE:0.0.0.0/0:1', 'INPUT:TCP:192.0.2.0/24:2', 'INPUT:ALL:0.0.0.0/0:3', 'FORWARD:ALL:0.0.0.0/0:4'),
    'new INPUT rule placed before the INPUT catch-all REJECT; later rules shifted', implode(' ', $ord));
$v = base_rule(array('traffic' => 'OUTPUT', 'interface_in' => NULL, 'interface_out' => 'eth0', 'ip_source' => '198.51.100.0', 'mask_source' => '24'));
$p2->validateRule($v); $p2->saveRule($v);
$last = $db2->getFirstRowQuery("SELECT traffic, rule_order FROM filter ORDER BY rule_order DESC LIMIT 1", TRUE);
check($last['traffic'] === 'OUTPUT' && (int)$last['rule_order'] === 5, 'a chain without a catch-all still appends at the end', json_encode($last));

// Un REJECT limitado a una interfaz no es el catch-all de la cadena: las reglas agregadas
// después de él deben quedar después.
$db3 = rules_db(); $p3 = new paloSantoRules($db3); $p3->updateStructure();
$db3->exec("INSERT INTO filter(traffic,eth_in,eth_out,ip_source,ip_destiny,protocol,target,rule_order,activated,state) VALUES
    ('INPUT','eth1','','0.0.0.0/0','0.0.0.0/0','ALL','REJECT',1,1,''), ('INPUT','ANY','','0.0.0.0/0','0.0.0.0/0','ALL','REJECT',2,1,'')");
$v = base_rule(array('interface_in' => 'ANY')); $p3->validateRule($v); $p3->saveRule($v);
$o3 = $db3->fetchTable("SELECT eth_in, protocol, rule_order FROM filter ORDER BY rule_order", TRUE);
check(array_column($o3, 'eth_in') === array('eth1', 'ANY', 'ANY') && $o3[1]['protocol'] === 'TCP',
    'interface-scoped REJECT is not taken as the catch-all', json_encode($o3));

// resort() ya no toca un manejador de archivo no definido (fatal en PHP 8)
$threw = FALSE;
try { $pRules->resort(array(array('newPosition' => 0, 'oldPosition' => 0))); } catch (Throwable $e) { $threw = $e->getMessage(); }
check($threw === FALSE, 'resort runs without errors'.($threw ? ": $threw" : ''));

// ------------------------------------------------------------ validación de puertos
$pPort = new paloSantoPortService($db);
check(method_exists($pPort, 'validatePort'), 'paloSantoPortService::validatePort exists');
$pcases = array(
    'TCP single port'   => array(array('SIP-TCP', 'TCP', '5060', '', '', '', ''), TRUE),
    'TCP TLS port'      => array(array('SIP-TLS', 'TCP', '5061', '', '', '', ''), TRUE),
    'UDP range'         => array(array('RTP', 'UDP', '10000', '20000', '', '', ''), TRUE),
    'ICMP type/code'    => array(array('ping', 'ICMP', '', '', 'echo-request', '0', ''), TRUE),
    'IP proto number'   => array(array('GRE', 'IP', '', '', '', '', '47'), TRUE),
    'port 0'            => array(array('x', 'TCP', '0', '', '', '', ''), FALSE),
    'port 65536'        => array(array('x', 'TCP', '65536', '', '', '', ''), FALSE),
    'reversed range'    => array(array('x', 'UDP', '20000', '10000', '', '', ''), FALSE),
    'port with colon'   => array(array('x', 'TCP', '80:90', '', '', '', ''), FALSE),
    'bad protocol'      => array(array('x', 'SCTP', '80', '', '', '', ''), FALSE),
    'empty name'        => array(array('', 'TCP', '80', '', '', '', ''), FALSE),
    'name with markup'  => array(array('<b>x</b>', 'TCP', '80', '', '', '', ''), FALSE),
    'icmp code 300'     => array(array('x', 'ICMP', '', '', '8', '300', ''), FALSE),
    'icmp type shell'   => array(array('x', 'ICMP', '', '', '8;id', '0', ''), FALSE),
    'ip proto 256'      => array(array('x', 'IP', '', '', '', '', '256'), FALSE),
);
foreach ($pcases as $name => $c) {
    list($n, $p, $p1, $p2, $t, $cd, $pn) = $c[0];
    $err = $pPort->validatePort($n, $p, $p1, $p2, $t, $cd, $pn);
    check(($err === '') === $c[1], "validatePort: $name".($c[1] ? '' : ' is rejected'));
}

finish();
