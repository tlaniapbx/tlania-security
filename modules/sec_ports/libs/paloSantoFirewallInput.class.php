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
 * Allowlist validators for every value the security modules store in
 * iptables.db or pass to the fwconfig helper. They mirror the checks done by
 * the backend (fwconfig) before a value reaches an nft ruleset, so the GUI
 * rejects early what the backend would refuse. All patterns are anchored and
 * use /D so a trailing newline never passes.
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

    /** Plain IPv4 address in dotted quad form (no leading zeros, no prefix). */
    static function isIPv4($ip)
    {
        return is_string($ip)
            && preg_match('/^[0-9]{1,3}(\.[0-9]{1,3}){3}$/D', $ip)
            && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== FALSE;
    }

    /** Plain IPv6 address (no zone id, no prefix). */
    static function isIPv6($ip)
    {
        return is_string($ip)
            && preg_match('/^[0-9A-Fa-f:.]{2,45}$/D', $ip)
            && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== FALSE;
    }

    /** Address family of a plain address: 4, 6 or 0 when invalid. */
    static function ipFamily($ip)
    {
        if (self::isIPv4($ip)) return 4;
        if (self::isIPv6($ip)) return 6;
        return 0;
    }

    /** Prefix length valid for the family (0-32 for IPv4, 0-128 for IPv6). */
    static function isPrefix($prefix, $family)
    {
        $prefix = (string)$prefix;
        if (!preg_match('/^[0-9]{1,3}$/D', $prefix)) return FALSE;
        $max = ($family == 6) ? 128 : (($family == 4) ? 32 : -1);
        return (int)$prefix <= $max;
    }

    /**
     * Parse "address" or "address/prefix". Returns
     * array('ip' => ..., 'prefix' => int|null, 'family' => 4|6) or NULL.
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
     * Network address of ip/prefix (host bits cleared), in canonical text
     * form. Returns NULL when the input is invalid.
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
     * Canonical "network/prefix" (or the canonical address when no prefix is
     * given) for a whitelist or rule address. NULL when invalid.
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

    /** One port number 1-65535. */
    static function isPort($p)
    {
        $p = (string)$p;
        return preg_match('/^[0-9]{1,5}$/D', $p) && (int)$p >= 1 && (int)$p <= 65535;
    }

    /** Port detail as stored in port.details: "N" or "N:M" with N < M. */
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

    /** Interface name as used by nft iifname/oifname, or the keyword ANY. */
    static function isInterface($s)
    {
        return is_string($s) && ($s === 'ANY' || preg_match('/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$/D', $s));
    }

    /** Two-letter ISO 3166 country code, upper case. */
    static function isCountryCode($s)
    {
        return is_string($s) && preg_match('/^[A-Z]{2}$/D', $s);
    }

    /** Continent code as stored in countries.db (AF, AN, AS, EU, NA, OC, SA). */
    static function isContinentCode($s)
    {
        return is_string($s) && preg_match('/^[A-Z]{2}$/D', $s);
    }

    /** ICMP type: number 0-255 or a symbolic name such as echo-request. */
    static function isIcmpType($s)
    {
        if (!is_string($s)) return FALSE;
        if (preg_match('/^[0-9]{1,3}$/D', $s)) return (int)$s <= 255;
        return (bool)preg_match('/^[A-Za-z][A-Za-z0-9-]{0,31}$/D', $s);
    }

    /** ICMP code or IP protocol number: 0-255. */
    static function isByte($s)
    {
        $s = (string)$s;
        return preg_match('/^[0-9]{1,3}$/D', $s) && (int)$s <= 255;
    }

    /** Reference to port.id stored in filter.sport/dport/icmp_type/number_ip, or ANY. */
    static function isPortRef($s)
    {
        $s = (string)$s;
        return $s === 'ANY' || preg_match('/^[1-9][0-9]{0,8}$/D', $s);
    }

    /** Database row id or rule order. */
    static function isId($s)
    {
        return preg_match('/^[0-9]{1,9}$/D', (string)$s) === 1;
    }

    /** Human readable port name: 1-40 printable characters. */
    static function isPortName($s)
    {
        return is_string($s) && preg_match('/^[^\x00-\x1f\x7f<>"\']{1,40}$/uD', $s);
    }
}
?>
