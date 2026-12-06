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
 * Port knocking users (menu=sec_portknock_users), training-guide recapture: the user list of the
 * «Agregar/Quitar puertos» page showed «admin -» because the label was login." - ".name even when the
 * user has no name. paloSantoPortKnockUsers::userLabel() adds « - name» only when there is a name.
 *
 * Uso: php tests/portknock_user_label_test.php   (estado de salida 1 ante cualquier FAIL)
 */
require __DIR__.'/mod_bootstrap.inc.php';
require_once "$ROOT/modules/sec_portknock_users/libs/paloSantoPortKnockUsers.class.php";

check(method_exists('paloSantoPortKnockUsers', 'userLabel'), 'paloSantoPortKnockUsers::userLabel() exists');
if (method_exists('paloSantoPortKnockUsers', 'userLabel')) {
    check(paloSantoPortKnockUsers::userLabel('admin', '') === 'admin', 'empty name: «admin», no dangling dash');
    check(paloSantoPortKnockUsers::userLabel('admin', NULL) === 'admin', 'NULL name: «admin»');
    check(paloSantoPortKnockUsers::userLabel('admin', '   ') === 'admin', 'blank name: «admin»');
    check(paloSantoPortKnockUsers::userLabel('ana', 'Ana Pérez') === 'ana - Ana Pérez',
        'previous behavior: a user with a name keeps «login - name»');
}
$php = (string)file_get_contents("$ROOT/modules/sec_portknock_users/index.php");
check(strpos($php, "\$cbo_users[\$userinfo[0]] = paloSantoPortKnockUsers::userLabel(\$userinfo[1], \$userinfo[2]);") !== FALSE
    && strpos($php, "\$userinfo[1].' - '.\$userinfo[2]") === FALSE,
    'index.php: the user combo uses userLabel()');
finish();
