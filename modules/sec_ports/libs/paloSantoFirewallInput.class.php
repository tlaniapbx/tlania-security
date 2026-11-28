<?php
/*
 * Tlania PBX
 * Open Source IP Telephony and Unified Communications
 * https://github.com/tlaniapbx
 * Based on Issabel 5
 *
 * Modifications Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * Modified for Tlania: first modification 2026-11-15, last modification 2026-11-19.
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

/**
 * Validadores de lista de permitidos para todo valor que los módulos de seguridad guardan en
 * iptables.db o pasan al helper fwconfig. Reflejan las comprobaciones que hace
 * el backend (fwconfig) antes de que un valor llegue a un ruleset de nft, de modo que la GUI
 * rechace temprano lo que el backend rechazaría. Todos los patrones están anclados y
 * usan /D para que un salto de línea final nunca pase.
 */
class paloSantoFirewallInput
{
    const TRAFFIC   = array('INPUT', 'OUTPUT', 'FORWARD');
    const PROTOCOLS = array('ALL', 'TCP', 'UDP', 'ICMP', 'IP', 'STATE', 'GEOIP');
    const TARGETS   = array('ACCEPT', 'DROP', 'REJECT');
    const STATES    = array('Established', 'Related', 'Established,Related');
    const PORT_PROTOCOLS = array('TCP', 'UDP', 'ICMP', 'IP');

    private static function inList($v, array $list)
    {
        return is_string($v) && in_array($v, $list, TRUE);
    }

    static function isTraffic($v)  { return self::inList($v, self::TRAFFIC); }
    static function isProtocol($v) { return self::inList($v, self::PROTOCOLS); }
    static function isTarget($v)   { return self::inList($v, self::TARGETS); }
    static function isState($v)    { return self::inList($v, self::STATES); }
    static function isPortProtocol($v) { return self::inList($v, self::PORT_PROTOCOLS); }

    /** Dirección IPv4 simple en formato de cuatro números con puntos (sin ceros a la izquierda, sin prefijo). */
    static function isIPv4($ip)
    {
        return is_string($ip)
            && preg_match('/^[0-9]{1,3}(\.[0-9]{1,3}){3}$/D', $ip)
            && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== FALSE;
    }

    /** Dirección IPv6 simple (sin zone id, sin prefijo). */
    static function isIPv6($ip)
    {
        return is_string($ip)
            && preg_match('/^[0-9A-Fa-f:.]{2,45}$/D', $ip)
            && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== FALSE;
    }

    /** Familia de una dirección simple: 4, 6 o 0 si es inválida. */
    static function ipFamily($ip)
    {
        if (self::isIPv4($ip)) return 4;
        if (self::isIPv6($ip)) return 6;
        return 0;
    }

    /** Longitud de prefijo válida para la familia (0-32 para IPv4, 0-128 para IPv6). */
    static function isPrefix($prefix, $family)
    {
        $prefix = (string)$prefix;
        if (!preg_match('/^[0-9]{1,3}$/D', $prefix)) return FALSE;
        $max = ($family == 6) ? 128 : (($family == 4) ? 32 : -1);
        return (int)$prefix <= $max;
    }

    /**
     * Analiza "dirección" o "dirección/prefijo". Devuelve
     * array('ip' => ..., 'prefix' => int|null, 'family' => 4|6) o NULL.
     */
    static function parseCidr($s)
    {
        if (!is_string($s) || $s === '' || strlen($s) > 49) return NULL;
        $parts = explode('/', $s);
        if (count($parts) > 2) return NULL;
        $family = self::ipFamily($parts[0]);
        if ($family == 0) return NULL;
        $prefix = NULL;
        if (count($parts) == 2) {
            if (!self::isPrefix($parts[1], $family)) return NULL;
            $prefix = (int)$parts[1];
        }
        return array('ip' => $parts[0], 'prefix' => $prefix, 'family' => $family);
    }

    static function isCidr($s)
    {
        return !is_null(self::parseCidr($s));
    }

    /**
     * Dirección de red de ip/prefijo (bits de host borrados), en forma de texto
     * canónica. Devuelve NULL si la entrada es inválida.
     */
    static function networkAddress($ip, $prefix)
    {
        $family = self::ipFamily($ip);
        if ($family == 0 || !self::isPrefix($prefix, $family)) return NULL;
        $bin = inet_pton($ip);
        $prefix = (int)$prefix;
        $out = '';
        for ($i = 0; $i < strlen($bin); $i++) {
            $bits = max(0, min(8, $prefix - 8 * $i));
            $mask = ($bits == 0) ? 0 : ((0xFF << (8 - $bits)) & 0xFF);
            $out .= chr(ord($bin[$i]) & $mask);
        }
        return inet_ntop($out);
    }

    /**
     * "red/prefijo" canónico (o la dirección canónica cuando no se
     * indica prefijo) para una dirección de whitelist o de regla. NULL si es inválida.
     */
    static function normalizeCidr($s)
    {
        $c = self::parseCidr($s);
        if (is_null($c)) return NULL;
        if (is_null($c['prefix'])) return inet_ntop(inet_pton($c['ip']));
        $full = ($c['family'] == 4) ? 32 : 128;
        if ($c['prefix'] == $full) return inet_ntop(inet_pton($c['ip']));
        return self::networkAddress($c['ip'], $c['prefix']).'/'.$c['prefix'];
    }

    /** Un número de puerto 1-65535. */
    static function isPort($p)
    {
        $p = (string)$p;
        return preg_match('/^[0-9]{1,5}$/D', $p) && (int)$p >= 1 && (int)$p <= 65535;
    }

    /** Detalle de puerto como se guarda en port.details: "N" o "N:M" con N < M. */
    static function isPortSpec($s)
    {
        if (!is_string($s) || !preg_match('/^([0-9]{1,5})(:([0-9]{1,5}))?$/D', $s, $m)) return FALSE;
        if (!self::isPort($m[1])) return FALSE;
        if (isset($m[3])) {
            if (!self::isPort($m[3])) return FALSE;
            if ((int)$m[1] >= (int)$m[3]) return FALSE;
        }
        return TRUE;
    }

    /** Nombre de interfaz como lo usa nft iifname/oifname, o la palabra clave ANY. */
    static function isInterface($s)
    {
        return is_string($s) && ($s === 'ANY' || preg_match('/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$/D', $s));
    }

    /** Código de país ISO 3166 de dos letras, en mayúsculas. */
    static function isCountryCode($s)
    {
        return is_string($s) && preg_match('/^[A-Z]{2}$/D', $s);
    }

    /** Código de continente como se guarda en countries.db (AF, AN, AS, EU, NA, OC, SA). */
    static function isContinentCode($s)
    {
        return is_string($s) && preg_match('/^[A-Z]{2}$/D', $s);
    }

    /** Tipo ICMP: número 0-255 o un nombre simbólico como echo-request. */
    static function isIcmpType($s)
    {
        if (!is_string($s)) return FALSE;
        if (preg_match('/^[0-9]{1,3}$/D', $s)) return (int)$s <= 255;
        return (bool)preg_match('/^[A-Za-z][A-Za-z0-9-]{0,31}$/D', $s);
    }

    /** Código ICMP o número de protocolo IP: 0-255. */
    static function isByte($s)
    {
        $s = (string)$s;
        return preg_match('/^[0-9]{1,3}$/D', $s) && (int)$s <= 255;
    }

    /** Referencia a port.id guardada en filter.sport/dport/icmp_type/number_ip, o ANY. */
    static function isPortRef($s)
    {
        $s = (string)$s;
        return $s === 'ANY' || preg_match('/^[1-9][0-9]{0,8}$/D', $s);
    }

    /** Id de fila de la base de datos u orden de regla. */
    static function isId($s)
    {
        return preg_match('/^[0-9]{1,9}$/D', (string)$s) === 1;
    }

    /** Nombre de puerto legible: 1-40 caracteres imprimibles. */
    static function isPortName($s)
    {
        return is_string($s) && preg_match('/^[^\x00-\x1f\x7f<>"\']{1,40}$/uD', $s);
    }
}
?>
