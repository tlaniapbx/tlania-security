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
require_once "modules/sec_ports/libs/paloSantoFirewallInput.class.php";
require_once "modules/sec_ports/libs/paloSantoSecurityHelper.class.php";

/**
 * GeoIP map actions: validated country block/whitelist/none requests sent
 * to fwconfig as argv, and filtering of the data the map page renders
 * (helper output and attacks.db rows) so only country codes, counts, times
 * and addresses reach the browser.
 */
class issabelGeoIPMap
{
    const ACTIONS = array(
        'block'     => '--block_country',
        'unblock'   => '--whitelist_country',
        'noneblock' => '--none_country',
    );

    /**
     * Runs a country action. Returns array(bool $ok, string $message).
     * Invalid actions or codes never reach the helper.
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

    /** TRUE when fwconfig reports that GeoIP data is installed. */
    static function geoipAvailable()
    {
        $output = NULL;
        return paloSantoSecurityHelper::run(array('fwconfig', '--isactivegeoip'), $output) == 0;
    }

    /** First output line of a read-only fwconfig option, '' on failure. */
    static function helperLine($option)
    {
        $output = NULL;
        paloSantoSecurityHelper::run(array('fwconfig', $option), $output);
        return isset($output[0]) ? (string)$output[0] : '';
    }

    /** Comma separated list keeping only valid country codes. */
    static function filterCountryList($csv)
    {
        $out = array();
        foreach (explode(',', (string)$csv) as $cc) {
            $cc = trim($cc);
            if (paloSantoFirewallInput::isCountryCode($cc)) $out[] = $cc;
        }
        return implode(',', array_unique($out));
    }

    /** fail2ban blocks per country as JSON object {"CC": count}. */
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

    /** "CC,address" answer of fwconfig --homecountry, filtered. */
    static function filterHomeCountry($s)
    {
        $parts = explode(',', (string)$s, 2);
        $cc = paloSantoFirewallInput::isCountryCode(trim($parts[0])) ? trim($parts[0]) : 'ZZ';
        $ip = isset($parts[1]) ? trim($parts[1]) : '';
        if (paloSantoFirewallInput::ipFamily($ip) == 0) $ip = '';
        return "$cc,$ip";
    }

    /** attacks.db rows reduced to integer id, country code and HH:MM:SS. */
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

    /** JSON safe to embed inside an inline <script> block. */
    static function jsonForScript($value)
    {
        return json_encode($value, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    }
}
?>
