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
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only
 */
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
require_once "modules/sec_ports/libs/paloSantoFirewallInput.class.php";
require_once "modules/sec_ports/libs/paloSantoSecurityHelper.class.php";

/**
 * Acciones del mapa GeoIP: solicitudes validadas de bloqueo/whitelist/ninguno de países enviadas
 * a fwconfig como argv, y filtrado de los datos que renderiza la página del mapa
 * (salida del helper y filas de attacks.db) para que solo códigos de país, conteos, horas
 * y direcciones lleguen al navegador.
 */
class tlaniaGeoIPMap
{
    const ACTIONS = array(
        'block'     => '--block_country',
        'unblock'   => '--whitelist_country',
        'noneblock' => '--none_country',
    );

    /**
     * Ejecuta una acción de país. Devuelve array(bool $ok, string $message).
     * Las acciones o códigos inválidos nunca llegan al helper.
     */
    static function countryAction($action, $country)
    {
        $action = (string)$action;
        $country = (string)$country;
        if (!isset(self::ACTIONS[$action])) return array(FALSE, 'invalid action');
        if (!paloSantoFirewallInput::isCountryCode($country)) return array(FALSE, 'invalid country code');
        $output = NULL;
        $ret = paloSantoSecurityHelper::run(array('fwconfig', self::ACTIONS[$action].'='.$country), $output);
        $verb = array('block' => 'blocked', 'unblock' => 'whitelisted', 'noneblock' => 'delisted');
        if ($ret != 0) return array(FALSE, "$country: action failed");
        return array(TRUE, "$country ".$verb[$action]);
    }

    /** TRUE cuando fwconfig informa que los datos GeoIP están instalados. */
    static function geoipAvailable()
    {
        $output = NULL;
        return paloSantoSecurityHelper::run(array('fwconfig', '--isactivegeoip'), $output) == 0;
    }

    /** Primera línea de salida de una opción de solo lectura de fwconfig, '' si falla. */
    static function helperLine($option)
    {
        $output = NULL;
        paloSantoSecurityHelper::run(array('fwconfig', $option), $output);
        return isset($output[0]) ? (string)$output[0] : '';
    }

    /** Lista separada por comas que conserva solo códigos de país válidos. */
    static function filterCountryList($csv)
    {
        $out = array();
        foreach (explode(',', (string)$csv) as $cc) {
            $cc = trim($cc);
            if (paloSantoFirewallInput::isCountryCode($cc)) $out[] = $cc;
        }
        return implode(',', array_unique($out));
    }

    /** Bloqueos de fail2ban por país como objeto JSON {"CC": count}. */
    static function filterF2bJson($json)
    {
        $data = json_decode((string)$json, TRUE);
        $out = array();
        if (is_array($data)) foreach ($data as $cc => $n) {
            if (paloSantoFirewallInput::isCountryCode((string)$cc) && (is_int($n) || (is_string($n) && ctype_digit($n))))
                $out[(string)$cc] = (int)$n;
        }
        return (count($out) == 0) ? '{}' : json_encode($out);
    }

    /** Respuesta "CC,address" de fwconfig --homecountry, filtrada. */
    static function filterHomeCountry($s)
    {
        $parts = explode(',', (string)$s, 2);
        $cc = paloSantoFirewallInput::isCountryCode(trim($parts[0])) ? trim($parts[0]) : 'ZZ';
        $ip = isset($parts[1]) ? trim($parts[1]) : '';
        if (paloSantoFirewallInput::ipFamily($ip) == 0) $ip = '';
        return "$cc,$ip";
    }

    /** Filas de attacks.db reducidas a id entero, código de país y HH:MM:SS. */
    static function filterAttacks($rows)
    {
        $out = array();
        if (is_array($rows)) foreach ($rows as $r) {
            if (!isset($r['source']) || !paloSantoFirewallInput::isCountryCode((string)$r['source'])) continue;
            $hour = isset($r['hour']) ? (string)$r['hour'] : '';
            if (!preg_match('/^[0-9]{2}:[0-9]{2}:[0-9]{2}$/D', $hour)) $hour = '';
            $out[] = array('rowid' => (int)$r['rowid'], 'source' => $r['source'], 'hour' => $hour);
        }
        return $out;
    }

    /** JSON seguro para incrustar dentro de un bloque <script> en línea. */
    static function jsonForScript($value)
    {
        return json_encode($value, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    }
}
?>
