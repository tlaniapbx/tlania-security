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
 * sec_fb_admin TlaniaF2BService: constructor de PHP 8, validación de whitelist y
 * el argv de fb_client enviado mediante tlania-helper cuando se guarda un jail.
 * sec_fb_banned in Spanish: the "Country" column and the unban confirmation that
 * paloSantoGrid::deleteList passes through _tr() must have a Spanish translation.
 *
 * Uso: php tests/fb_banned_spanish_test.php   (estado de salida 1 ante cualquier FAIL)
 */
$LANG_DIR = dirname(__DIR__).'/modules/sec_fb_banned/lang';
$fails = 0;
function check($ok, $msg) { global $fails; echo ($ok ? 'PASS ' : 'FAIL ').$msg."\n"; if (!$ok) $fails++; }

$arrLangModule = array();
include "$LANG_DIR/es.lang";
$es = $arrLangModule;

$index = file_get_contents(dirname(__DIR__).'/modules/sec_fb_banned/index.php');
check(preg_match('/deleteList\("([^"]+)"/', $index, $m) === 1, 'index.php: deleteList has a confirmation message');
$confirm = $m[1] ?? '';

$expected = array(
    'Country' => 'País',
    $confirm  => '¿Seguro que desea desbloquear las direcciones marcadas?',
);
foreach ($expected as $key => $value) {
    check(isset($es[$key]) && $es[$key] === $value, "es.lang: \"$key\" => \"$value\"");
}
exit($fails ? 1 : 0);
