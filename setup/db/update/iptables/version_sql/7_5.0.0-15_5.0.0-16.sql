-- Tlania PBX
-- Open Source IP Telephony and Unified Communications
-- https://github.com/tlaniapbx
-- Based on Issabel 5
--
-- Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
--
-- This program is free software; you can redistribute it and/or modify
-- it under the terms of the GNU General Public License as published by
-- the Free Software Foundation; either version 2 of the License, or
-- (at your option) any later version.
--
-- This program is distributed in the hope that it will be useful,
-- but WITHOUT ANY WARRANTY; without even the implied warranty of
-- MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
-- GNU General Public License for more details.
--
-- SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
-- SPDX-License-Identifier: GPL-2.0-or-later
/* Envío de correo autenticado (TCP 587, STARTTLS obligatorio; tlania-email
 * habilita el servicio submission de postfix): agrega el puerto y su regla ACCEPT
 * antes del REJECT final de INPUT (se agrega al final cuando no hay ninguno); no
 * cambia nada cuando ya existen. */
CREATE TEMP TABLE IF NOT EXISTS fw_sip_pos (o integer);
-- SUBMISSION (TCP 587)
INSERT INTO port (name, protocol, details, comment)
    SELECT 'SUBMISSION', 'TCP', '587', '587'
    WHERE NOT EXISTS (SELECT 1 FROM port WHERE protocol = 'TCP' AND details = '587');
DELETE FROM fw_sip_pos;
INSERT INTO fw_sip_pos SELECT MIN(rule_order) FROM filter WHERE traffic = 'INPUT' AND protocol = 'ALL' AND target IN ('REJECT', 'DROP') AND activated = 1 AND eth_in IN ('', 'ANY') AND (ip_source IS NULL OR ip_source IN ('', '0.0.0.0/0')) AND (state IS NULL OR state = '');
UPDATE filter SET rule_order = rule_order + 1
    WHERE protocol <> 'GEOIP' AND rule_order >= (SELECT o FROM fw_sip_pos)
    AND NOT EXISTS (SELECT 1 FROM filter f JOIN port p ON CAST(p.id AS TEXT) = f.dport WHERE f.traffic = 'INPUT' AND f.protocol = 'TCP' AND f.target = 'ACCEPT' AND p.protocol = 'TCP' AND p.details = '587');
INSERT INTO filter (traffic, eth_in, eth_out, ip_source, ip_destiny, protocol, sport, dport, icmp_type, number_ip, target, rule_order, activated)
    SELECT 'INPUT', 'ANY', '', '0.0.0.0/0', '0.0.0.0/0', 'TCP', 'ANY', CAST(p.id AS TEXT), '', '', 'ACCEPT',
        COALESCE((SELECT o FROM fw_sip_pos), (SELECT COALESCE(MAX(rule_order), 0) + 1 FROM filter WHERE protocol <> 'GEOIP')), 1
    FROM port p WHERE p.protocol = 'TCP' AND p.details = '587'
    AND NOT EXISTS (SELECT 1 FROM filter f JOIN port p ON CAST(p.id AS TEXT) = f.dport WHERE f.traffic = 'INPUT' AND f.protocol = 'TCP' AND f.target = 'ACCEPT' AND p.protocol = 'TCP' AND p.details = '587')
    ORDER BY p.id LIMIT 1;
DROP TABLE fw_sip_pos;
