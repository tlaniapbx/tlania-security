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
 * sec_portknock_users: al autorizar a un usuario que todavía no tiene clave de knock
 * (acl_user.md5_password vacío), la lista de usuarios autorizados muestra un aviso que pide
 * que ese usuario vuelva a iniciar sesión (o cambie su contraseña) antes de tocar.
 * paloACL::_storePassword() solo guarda md5(password) al iniciar sesión o al cambiar la clave
 * de un usuario ya autorizado; autorizar no conoce la clave y no puede calcularla.
 * Ejecutar: php tests/portknock_authorize_notice_test.php   (salida 1 ante cualquier fallo)
 */
require __DIR__.'/mod_bootstrap.inc.php';

$NOTICE_KEY = 'These users are authorized but cannot knock yet: %s. Ask each of them to log in to Tlania again (or change their password) before knocking; until then the server rejects their knocks.';

/* --- catálogos de idioma --------------------------------------------------- */
foreach (array('es', 'en') as $lc) {
    $arrLangModule = NULL;
    include "$ROOT/modules/sec_portknock_users/lang/$lc.lang";
    $t = is_array($arrLangModule) && isset($arrLangModule[$NOTICE_KEY]) ? $arrLangModule[$NOTICE_KEY] : '';
    check($t !== '' && substr_count($t, '%s') === 1, "$lc.lang: notice string present with one %s");
    if ($lc === 'es') {
        check(strpos($t, 'inicie sesión') !== FALSE && strpos($t, 'Pida') !== FALSE,
            'es.lang: notice tells the reader (usted) to have the user log in again');
    }
}

/* --- stubs del framework que index.php incluye ----------------------------- */
$PK_TMP = rtrim(sys_get_temp_dir(), '/').'/tlania-pk-notice-'.getmypid();
@mkdir("$PK_TMP/libs", 0700, TRUE);
$stubs = array(
    'paloSantoGrid.class.php' => <<<'PHP'
<?php
class paloSantoGrid {
    static $last;
    var $data = array();
    function __construct($smarty) { self::$last = $this; }
    function setData($d) { $this->data = $d; }
    function fetchGrid() { return 'GRID'; }
    function __call($m, $a) { return NULL; }
}
PHP
    , 'paloSantoForm.class.php' => "<?php\n",
    'paloSantoDB.class.php' => "<?php\n",
    'paloSantoACL.class.php' => <<<'PHP'
<?php
class paloACL {
    static $db;
    var $_DB;
    function __construct($dsn) { $this->_DB = self::$db; }
    function getUsers($id = NULL)
    {
        return $this->_DB->fetchTable('SELECT id, name, description, extension FROM acl_user WHERE id = ?', FALSE, array($id));
    }
}
PHP
);
foreach ($stubs as $f => $src) file_put_contents("$PK_TMP/libs/$f", $src);
set_include_path($PK_TMP.PATH_SEPARATOR.get_include_path());
register_shutdown_function(function () use ($PK_TMP, $stubs) {
    foreach (array_keys($stubs) as $f) @unlink("$PK_TMP/libs/$f");
    @rmdir("$PK_TMP/libs");
    @rmdir($PK_TMP);
});

class PkSmarty {
    var $vars = array();
    function assign($k, $v = NULL) { $this->vars[$k] = $v; }
    function get_template_vars($k = NULL) { return isset($this->vars[$k]) ? $this->vars[$k] : NULL; }
}

require_once "$ROOT/modules/sec_portknock_users/index.php";
require_once "$ROOT/modules/sec_portknock_users/libs/paloSantoPortKnockUsers.class.php";

/* Base de datos en arreglos con la interfaz de paloDB (fetchTable/getFirstRowQuery): la prueba
   corre también donde PHP no tiene pdo_sqlite. Responde a SELECT <columnas> FROM <tabla>
   [WHERE id = ?] y a la unión portknock_user_auth/port de listAuthorizedUsers(). */
class PkArrayDB
{
    public $tables = array();
    public $errMsg = '';
    public $connStatus = FALSE;

    function fetchTable($query, $assoc = FALSE, $param = NULL)
    {
        $rows = array();
        if (strpos($query, 'FROM portknock_user_auth, port') !== FALSE) {
            foreach ($this->tables['portknock_user_auth'] as $a) {
                foreach ($this->tables['port'] as $p) {
                    if ($p['id'] == $a['id_port']) {
                        $rows[] = array('id' => $a['id'], 'id_user' => $a['id_user'], 'id_port' => $a['id_port'],
                            'name' => $p['name'], 'protocol' => $p['protocol'], 'details' => $p['details']);
                    }
                }
            }
        } elseif (preg_match('/^SELECT (.+?) FROM (\w+)( WHERE id = \?)?$/', $query, $m)) {
            $cols = array_map('trim', explode(',', $m[1]));
            foreach ($this->tables[$m[2]] as $r) {
                if (!empty($m[3]) && $r['id'] != $param[0]) continue;
                $row = array();
                foreach ($cols as $c) $row[$c] = $r[$c];
                $rows[] = $row;
            }
        } else {
            $this->errMsg = "unexpected query: $query";
            return FALSE;
        }
        return $assoc ? $rows : array_map('array_values', $rows);
    }

    function getFirstRowQuery($query, $assoc = FALSE, $param = NULL)
    {
        $r = $this->fetchTable($query, $assoc, $param);
        if ($r === FALSE) return FALSE;
        return count($r) > 0 ? $r[0] : array();
    }
}

$ipt = new PkArrayDB();
$ipt->tables['port'] = array(array('id' => 1, 'name' => 'HTTPS', 'protocol' => 'TCP', 'details' => '443'));
$ipt->tables['portknock_user_auth'] = array();
$acl = new PkArrayDB();
function acl_user($id, $name, $md5)
{
    return array('id' => $id, 'name' => $name, 'description' => '', 'md5_password' => $md5,
        'password_hash' => 'h', 'extension' => '');
}
$acl->tables['acl_user'] = array(acl_user(1, 'admin', ''), acl_user(2, 'ana<b>', ''), acl_user(3, 'luis', md5('secreto')));
paloACL::$db = $acl;
$arrConf = array('tlania_dsn' => array('acl' => 'unused'));

function run_list($smarty)
{
    global $ipt, $arrConf;
    $_POST = array(); $_GET = array();
    return listPortKnockUsers($smarty, 'sec_portknock_users', '', $ipt, $arrConf);
}

/* --- regla de detección ------------------------------------------------- */
check(is_callable(array('paloSantoPortKnockUsers', 'listUsersWithoutKnockKey')),
    'paloSantoPortKnockUsers::listUsersWithoutKnockKey exists');
if (is_callable(array('paloSantoPortKnockUsers', 'listUsersWithoutKnockKey'))) {
    $missing = paloSantoPortKnockUsers::listUsersWithoutKnockKey($acl, array(1, 2, 3));
    check($missing === array(1 => 'admin', 2 => 'ana<b>'),
        'users with an empty md5_password are reported; a user with a stored hash is not');
    check(paloSantoPortKnockUsers::listUsersWithoutKnockKey($acl, array()) === array(), 'no ids: nothing to report');
}

/* --- vista: admin recién autorizado, sin clave -> aviso -------------------- */
$ipt->tables['portknock_user_auth'][] = array('id' => 1, 'id_user' => 1, 'id_port' => 1);
$sm = new PkSmarty();
$out = run_list($sm);
$msg = (string)$sm->get_template_vars('mb_message');
check($out === 'GRID', 'list view still renders the grid');
check(strpos($msg, sprintf($NOTICE_KEY, 'admin')) !== FALSE, 'authorized user without knock key: notice naming admin is shown');
check($sm->get_template_vars('mb_title') === 'Message', 'notice uses the "Message" title');

/* --- nombres escapados y solo los usuarios sin clave ------------------------ */
$ipt->tables['portknock_user_auth'][] = array('id' => 2, 'id_user' => 2, 'id_port' => 1);
$ipt->tables['portknock_user_auth'][] = array('id' => 3, 'id_user' => 3, 'id_port' => 1);
$sm = new PkSmarty();
run_list($sm);
$msg = (string)$sm->get_template_vars('mb_message');
check(strpos($msg, 'ana&lt;b&gt;') !== FALSE && strpos($msg, 'ana<b>') === FALSE, 'user names in the notice are HTML-escaped');
check(strpos($msg, 'luis') === FALSE, 'a user with a stored knock key is not listed');

/* --- un mensaje previo (p. ej. error CSRF) se conserva ---------------------- */
$sm = new PkSmarty();
$sm->assign('mb_title', 'ERROR');
$sm->assign('mb_message', 'PREVIOUS');
run_list($sm);
$msg = (string)$sm->get_template_vars('mb_message');
check(strpos($msg, 'PREVIOUS') === 0 && strpos($msg, 'admin') !== FALSE, 'an earlier message is kept and the notice is appended');
check($sm->get_template_vars('mb_title') === 'ERROR', 'an earlier title is kept');

/* --- todos con clave -> sin aviso ------------------------------------------ */
foreach ($acl->tables['acl_user'] as &$u) $u['md5_password'] = md5('x');
unset($u);
$sm = new PkSmarty();
run_list($sm);
check($sm->get_template_vars('mb_message') === NULL, 'every authorized user has a knock key: no notice');

finish();
