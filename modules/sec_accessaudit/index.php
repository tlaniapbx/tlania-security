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
 * SPDX-FileCopyrightText: Copyright (c) 2006 Palosanto Solutions S. A.
 * SPDX-FileCopyrightText: The Initial Developer of the Original Code is PaloSanto Solutions
 * SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-only
 */
  /* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | Issabel version 4.0.3                                                |
  | http://www.issabel.org                                               |
  +----------------------------------------------------------------------+
  | Copyright (c) 2006 Palosanto Solutions S. A.                         |
  +----------------------------------------------------------------------+
  | The contents of this file are subject to the General Public License  |
  | (GPL) Version 2 (the "License"); you may not use this file except in |
  | compliance with the License. You may obtain a copy of the License at |
  | http://www.opensource.org/licenses/gpl-license.php                   |
  |                                                                      |
  | Software distributed under the License is distributed on an "AS IS"  |
  | basis, WITHOUT WARRANTY OF ANY KIND, either express or implied. See  |
  | the License for the specific language governing rights and           |
  | limitations under the License.                                       |
  +----------------------------------------------------------------------+
  | The Initial Developer of the Original Code is PaloSanto Solutions    |
  +----------------------------------------------------------------------+
  $Id: index.php,v 1.1 2010-12-18 05:12:06 Bruno Macias bmacias@palosanto.com Exp $ */
function _moduleContent(&$smarty, $module_name)
{
    //incluir el framework de tlania
    include_once "libs/paloSantoGrid.class.php";
    include_once "libs/paloSantoForm.class.php";

    //incluir archivos del módulo
    include_once "modules/$module_name/configs/default.conf.php";
    include_once "modules/$module_name/libs/paloSantoAccessAudit.class.php";

    load_language_module($module_name);

    //variables globales
    global $arrConf;
    global $arrConfModule;
    $arrConf = array_merge($arrConf,$arrConfModule);

    //ruta de las plantillas personalizadas
    $base_dir=dirname($_SERVER['SCRIPT_FILENAME']);
    $templates_dir=(isset($arrConf['templates_dir']))?$arrConf['templates_dir']:'themes';
    $local_templates_dir="$base_dir/modules/$module_name/".$templates_dir.'/'.$arrConf['theme'];

    $accion = getAction();
    $content = "";

    switch($accion)
    {
        default:
            $content = report_AccessAudit($smarty, $module_name, $local_templates_dir);
            break;
    }
    return $content;
}

function report_AccessAudit($smarty, $module_name, $local_templates_dir)
{
    $pAccessLogs   = new paloSantoAccessaudit();
    if (!$pAccessLogs->isAvailable()) {
        $smarty->assign("mb_title", _tr("Error"));
        $smarty->assign("mb_message", htmlspecialchars($pAccessLogs->errMsg));
        return '<div class="alert alert-warning" style="margin:10px;">'.htmlspecialchars($pAccessLogs->errMsg).'</div>';
    }
    $listaFechas     = $pAccessLogs->listarFechas();
    $ultimaFecha     = (count($listaFechas) > 0) ? $listaFechas[count($listaFechas) - 1] : date('Y-m-d');
    $arrFormElements = createFieldFilter($listaFechas);
    $field_pattern   = (string)getParameter("filter");
    $busqueda        = getParameter('busqueda');
    $sUltimaBusqueda = getParameter('ultima_busqueda');
    $iUltimoOffset   = (string)getParameter('ultimo_offset');

    if (!is_string($busqueda) || trim($busqueda) == '') $busqueda = '';
    if ($busqueda != '') $_POST['busqueda'] = $busqueda;

    /* Última búsqueda, si existe */
    if (is_null($sUltimaBusqueda) || $sUltimaBusqueda == '' ||
        is_null($iUltimoOffset) || !preg_match('/^[[:digit:]]+$/', $iUltimoOffset)) {
        $sUltimaBusqueda = NULL;
        $iUltimoOffset   = NULL;
    }

    if (!preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/D', $field_pattern))
        $field_pattern = $ultimaFecha;

    $_POST['filter']   = $field_pattern;
    $oFilterForm = new paloForm($smarty, $arrFormElements);

    $oGrid  = new paloSantoGrid($smarty);
    $oGrid->setTitle(_tr("Audit"));
    $oGrid->setIcon("modules/$module_name/images/security_audit.png");
    $oGrid->pagingShow(true); // mostrar la sección de paginación.
    $oGrid->enableExport();   // habilitar la exportación.
    $oGrid->setNameFile_Export(_tr("Access audit"));
    $isExport = $oGrid->isExportAction();

    $total_datos = $pAccessLogs->ObtainNumAccessLogs($field_pattern);
    $totalBytes  = $total_datos[0];
    $iNumLineasPorPagina  = 30;
    $iEstimadoBytesPagina = $iNumLineasPorPagina * 128;

    $iOffsetVerdadero = (string)getParameter('offset');
    if (!preg_match('/^[[:digit:]]+$/D', $iOffsetVerdadero))
        $iOffsetVerdadero = 0;

    if ($iOffsetVerdadero >= $totalBytes) $iOffsetVerdadero = 0;

    if (isset($_GET['filter']) && isset($_POST['filter']) && $_GET['filter'] != $_POST['filter'])
        $iOffsetVerdadero = 0;

    /* Para ubicarse en la página, se obtiene la región 5 páginas estimadas hacia delante y
       5 páginas estimadas hacia atrás desde el offset indicado.
     */
    $inicioRango = $iOffsetVerdadero - 5 * $iEstimadoBytesPagina;
    if ($inicioRango < 0) $inicioRango = 0;
    if($isExport)
        $arrResult =$pAccessLogs->ObtainAccessLogs($totalBytes, 0, $field_pattern);
    else
        $arrResult =$pAccessLogs->ObtainAccessLogs(10 * $iEstimadoBytesPagina, $inicioRango, $field_pattern);

    /* Localizar la línea del offset verdadero, así como los offsets de las páginas previa y siguiente */
    for ($iPos = 0; $iPos < count($arrResult); $iPos++) {
        if ($arrResult[$iPos]['offset'] >= $iOffsetVerdadero) break;
    }
    $iPosPrevio    = $iPos - $iNumLineasPorPagina;
    $iPosSiguiente = $iPos + $iNumLineasPorPagina;

    if ($iPosPrevio < 0) $iPosPrevio = 0;
    if ($iPosSiguiente > count($arrResult) - 1) $iPosSiguiente = count($arrResult) - 1;
    $iOffsetPrevio    = isset($arrResult[$iPosPrevio]) ? $arrResult[$iPosPrevio]['offset'] : 0;
    $iOffsetSiguiente = isset($arrResult[$iPosSiguiente]) ? $arrResult[$iPosSiguiente]['offset'] : 0;

    $limit=30;
    $total=(int)($totalBytes / 128);
    $offset = $iOffsetVerdadero;
    $nav = getParameter('nav');
    if ($nav) switch ($nav) {
    case 'start':
        $offset = 0;
        break;
    case 'end':
        /* Caso especial: se debe tomar la última sección del log */
        $inicioRango = $totalBytes - 5 * $iEstimadoBytesPagina;
        if ($inicioRango < 0) $inicioRango = 0;
        if($isExport)
            $arrResult =$pAccessLogs->ObtainAccessLogs($totalBytes, 0, $field_pattern);
        else
            $arrResult =$pAccessLogs->ObtainAccessLogs(10 * $iEstimadoBytesPagina, $inicioRango, $field_pattern);
        if (count($arrResult) == 0)
            $offset = 0;
        else if (count($arrResult) <= $iNumLineasPorPagina)
            $offset = $arrResult[0]['offset'];
        else $offset = $arrResult[count($arrResult) - $iNumLineasPorPagina]['offset'];
        break;
    case 'next':
        $offset = $iOffsetSiguiente;
        break;
    case 'previous':
        $offset = $iOffsetPrevio;
        break;
        case 'bypage':
        $numPage = ($limit==0)?0:ceil($total / $limit);

        $page  = (string)getParameter("page");
        if(preg_match('/^[0-9]+$/D',$page)==0)// no es un número
            $page = 1;

        if( $page > $numPage) // se está solicitando una pagina mayor a las que existen
            $page = $numPage;

        $start = ( ( ($page - 1) * $limit ) + 1 ) - $limit;

        //$accion = "next";
        if($start + $limit <= 1){
            break;
        }

        $inicioBusqueda = ($page * $iEstimadoBytesPagina) - ($iEstimadoBytesPagina);
        $arrResult =$pAccessLogs->ObtainAccessLogs(10 * $iEstimadoBytesPagina, $inicioBusqueda, $field_pattern);
        $offset = isset($arrResult[0]) ? $arrResult[0]['offset'] : 0;

        $oGrid->setOffsetValue($offset);
        break;
    }

    // Buscar la cadena de texto indicada, y modificar offset si se encuentra
    $smarty->assign("SEARCHNEXT", _tr('Search'));
    if (isset($_POST['searchnext'])  && $busqueda != '') {
        $pAccessLogs->astLog->posicionarMensaje($field_pattern, $offset);
        $posBusqueda = $pAccessLogs->astLog->buscarTextoMensaje($busqueda);
        if (!is_null($posBusqueda)) {
            $offset = $posBusqueda[1];
            $smarty->assign('SEARCHNEXT', _tr('Search next'));
            $_POST['ultima_busqueda'] = $busqueda;
            $_POST['ultimo_offset']   = $offset;

            // Si el offset anterior indicado es idéntico al offset recién encontrado
            // y la cadena de búsqueda es también idéntica, se asume que se ha
            // pedido una búsqueda de la siguiente ocurrencia.
            if (!is_null($sUltimaBusqueda) && !is_null($iUltimoOffset) &&
                $offset == $iUltimoOffset && $sUltimaBusqueda == $busqueda) {
                $pAccessLogs->astLog->posicionarMensaje($field_pattern, $offset);
                $pAccessLogs->astLog->siguienteMensaje(); // Sólo para ignorar primera ocurrencia
                $posBusqueda = $pAccessLogs->astLog->buscarTextoMensaje($busqueda);
                if (!is_null($posBusqueda)) {
                    $offset = $posBusqueda[1];
                    $_POST['ultimo_offset'] = $offset;
                }
            }
        } else {
        }
    }

    $url = array(
        'menu'              =>  $module_name,
        'filter'            =>  $field_pattern,
        'offset'            =>  $offset,
        'busqueda'          =>  $busqueda,
        'ultima_busqueda'   =>  (isset($_POST['ultima_busqueda']) ? $_POST['ultima_busqueda'] : ''),
        'ultimo_offset'     =>  (isset($_POST['ultimo_offset']) ? $_POST['ultimo_offset'] : ''),
    );
    $oGrid->setURL($url);
    //Fin Paginacion

    if($isExport)
        $arrResult =$pAccessLogs->ObtainAccessLogs($totalBytes, 0, $field_pattern);
    else
        $arrResult =$pAccessLogs->ObtainAccessLogs(10 * $iEstimadoBytesPagina, $offset, $field_pattern);
    if(!$isExport)
        $arrResult = array_slice($arrResult, 0, $iNumLineasPorPagina);

    $arrData = null;
    if(is_array($arrResult) && $totalBytes>0){
        foreach($arrResult as $key => $value){
            $arrTmp = array();
            $sFecha = translateAuditDate($value['fecha']);
            $arrTmp[0] = $isExport ? $sFecha : htmlspecialchars((string)$sFecha);
            list($sTipo, $sLinea) = translateAuditEntry($value['tipo'], $value['linea']);
            $arrTmp[1] = $isExport ? $sTipo : htmlspecialchars((string)$sTipo);
            $arrTmp[2] = $isExport ? $value['origen'] : htmlspecialchars((string)$value['origen']);
            $arrTmp[3] = $isExport ? $sLinea : formatLogEntry($sLinea, (($busqueda != '') ? $busqueda : NULL));
            $arrData[] = $arrTmp;
        }
    }

    $arrColumns = array(_tr("Date"),_tr("Type"),_tr("User"),_tr("Message"));
    $oGrid->setColumns($arrColumns);
    $oGrid->setData($arrData);
    $oGrid->setStart(($totalBytes==0) ? 0 : 1 + (int)($offset / 128));

    $t = (int)($totalBytes / 128);
    $e = (int)($offset / 128) + $iNumLineasPorPagina;
    $e = ($t <= $e)?$t:$e;
    $oGrid->setEnd($e+1);
    $oGrid->setTotal($t+1);
    $oGrid->setLimit(30);

    $_POST['offset'] = $offset;

    $smarty->assign("SHOW", _tr("Show"));

    $oGrid->addFilterControl(_tr("Filter applied: ")._tr("Date")." = ".htmlspecialchars($_POST['filter']), $_POST, array('filter' => $ultimaFecha),true);
    $oGrid->addFilterControl(_tr("Filter applied: ")._tr('Search string')." = ".htmlspecialchars($busqueda), $_POST, array('busqueda' => ""));

    $htmlFilter = $oFilterForm->fetchForm("$local_templates_dir/filter.tpl", "", $_POST);
    $oGrid->showFilter(trim($htmlFilter));
    return $oGrid->fetchGrid();
}

/*
 * Traduce al mostrar el tipo y el mensaje de una entrada de audit.log. El archivo conserva el
 * texto en inglés que escriben el framework, la consola de Asterisk y la PBX (fail2ban lo lee);
 * aquí cada mensaje conocido se reconoce por su formato y se vuelve a armar con la cadena
 * traducida de lang/<idioma>.lang. Los tipos o mensajes desconocidos se devuelven sin cambios.
 * Devuelve array(tipo, mensaje).
 */
function translateAuditEntry($sTipo, $sLinea)
{
    // Formatos por tipo, tal como se escriben en audit.log
    static $formatos = array(
        'LOGIN' => array(
            'Web Interface login successful. Accepted password for %s from %s using two factor authentication.',
            'Web Interface login successful. Accepted password for %s from %s.',
            'Authentication Failure to Web Interface login. Failed two factore code for %s from %s.',
            'Authentication Failure to Web Interface login. Invalid user %s from %s.',
            'Authentication Failure to Web Interface login. Failed password for %s from %s.',
        ),
        'LOGOUT' => array(
            'Web Interface logout successful. Accepted logout for %s from %s.',
        ),
        'NAVIGATION' => array(
            'User %s visited "%s" from %s.',
        ),
        'PBX' => array(
            'User %s performed an action [%s] from %s.',
            'User %s applied changes from %s.',
        ),
        'ASTCLI' => array(
            '%s from %s.',
        ),
    );
    static $tipos = array(
        'LOGIN'      => 'Audit type LOGIN',
        'LOGOUT'     => 'Audit type LOGOUT',
        'NAVIGATION' => 'Audit type NAVIGATION',
        'PBX'        => 'Audit type PBX',
        'ASTCLI'     => 'Audit type ASTCLI',
    );

    $sTipo = (string)$sTipo;
    $sLinea = (string)$sLinea;
    if (!isset($formatos[$sTipo])) return array($sTipo, $sLinea);

    $sMensaje = $sLinea;
    foreach ($formatos[$sTipo] as $sFormato) {
        $regex = '/^'.str_replace('%s', '(.+?)', preg_quote($sFormato, '/')).'$/su';
        if (preg_match($regex, $sLinea, $regs)) {
            array_shift($regs);
            $sMensaje = vsprintf(_tr($sFormato), $regs);
            break;
        }
    }
    $sEtiqueta = _tr($tipos[$sTipo]);
    return array(($sEtiqueta === $tipos[$sTipo]) ? $sTipo : $sEtiqueta, $sMensaje);
}

/*
 * Muestra la fecha de una entrada de audit.log («Dec 04 10:23:45») con la abreviatura
 * del mes en el idioma activo («dic 04 10:23:45»). El archivo no cambia. La abreviatura son las
 * tres primeras letras, en minúsculas, del nombre del mes del catálogo general, la misma regla
 * que el campo de fecha del framework («04 dic 2026»). Si el idioma no traduce los meses
 * (inglés) o la fecha no empieza con un mes, se devuelve sin cambios.
 */
function translateAuditDate($sFecha)
{
    static $posted = array('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
        'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec');
    static $names = array('January', 'February', 'March', 'April', 'May (month name)', 'June',
        'July', 'August', 'September', 'October', 'November', 'December');

    $sFecha = (string)$sFecha;
    if (!preg_match('/^([A-Za-z]{3})(\s.*)$/s', $sFecha, $regs)) return $sFecha;
    $i = array_search(ucfirst(strtolower($regs[1])), $posted, TRUE);
    if ($i === FALSE) return $sFecha;

    // «May» es nombre y abreviatura en inglés; el nombre completo tiene su propia clave
    $shown = array();
    foreach ($names as $sClave) {
        $sNombre = _tr($sClave);
        if ($sNombre === $sClave && $sClave === 'May (month name)') $sNombre = _tr('May');
        $shown[] = mb_strtolower(preg_match('/^.{1,3}/u', $sNombre, $m) ? $m[0] : $sNombre, 'UTF-8');
    }
    if ($shown === array_map('strtolower', $posted) || $shown[$i] === '') return $sFecha;
    return $shown[$i].$regs[2];
}

function formatLogEntry($s, $sCadenaHighlight)
{
    $s = htmlentities((string)$s, ENT_COMPAT, 'UTF-8');
    if (!is_null($sCadenaHighlight) && trim($sCadenaHighlight) != '') {
        $h = htmlentities($sCadenaHighlight, ENT_COMPAT, 'UTF-8');
        $s = str_replace($h, "<span style=\"background:#ffff00;\">$h</span>", $s);
    }
    // Ajustar las líneas largas dentro de la celda: sin esto la columna Mensaje ensancha la tabla
    // más allá de su tarjeta y el texto se corta a la derecha.
    $s = '<pre style="white-space:pre-wrap; word-break:normal; overflow-wrap:anywhere;">'.$s.'</pre>';
    return $s;
}

function createFieldFilter($listaFechas)
{
    $comboFechas = array();
    foreach ($listaFechas as $f) $comboFechas[$f] = $f;

    $arrFormElements = array(
            "filter"            => array(   "LABEL"                  => _tr("Date"),
                                            "REQUIRED"               => "no",
                                            "INPUT_TYPE"             => "SELECT",
                                            "INPUT_EXTRA_PARAM"      => $comboFechas,
                                            "VALIDATION_TYPE"        => "ereg",
                                            "VALIDATION_EXTRA_PARAM" => '^[[:digit:]]{4}-[[:digit:]]{2}-[[:digit:]]{2}$'),

            "busqueda"          => array(
                                            "LABEL"                  => _tr('Search string'),
                                            "REQUIRED"               => "no",
                                            "INPUT_TYPE"             => "TEXT",
                                            'VALIDATION_TYPE'           =>  'text',
                                            'INPUT_EXTRA_PARAM'         =>  '',
                                            'VALIDATION_EXTRA_PARAM'    =>  '',
            ),
            "offset"            => array(   "LABEL"                  => _tr("offset"),
                                            "REQUIRED"               => "no",
                                            "INPUT_TYPE"             => "HIDDEN",
                                            "INPUT_EXTRA_PARAM"      => NULL,
                                            "VALIDATION_TYPE"        => "ereg",
                                            "VALIDATION_EXTRA_PARAM" => '^[[:digit:]]+$'),

            /* Variables requeridas para seguir la pista de la última búsqueda */
            "ultima_busqueda"          => array(
                                            "LABEL"                  => _tr('Search string'),
                                            "REQUIRED"               => "no",
                                            "INPUT_TYPE"             => "HIDDEN",
                                            'VALIDATION_TYPE'           =>  'text',
                                            'INPUT_EXTRA_PARAM'         =>  '',
                                            'VALIDATION_EXTRA_PARAM'    =>  '',),
            "ultimo_offset"            => array(   "LABEL"                  => _tr("offset"),
                                            "REQUIRED"               => "no",
                                            "INPUT_TYPE"             => "HIDDEN",
                                            "INPUT_EXTRA_PARAM"      => NULL,
                                            "VALIDATION_TYPE"        => "ereg",
                                            "VALIDATION_EXTRA_PARAM" => '^[[:digit:]]+$'),
                                );
    return $arrFormElements;
}

function getAction()
{
    return "report";
}
?>
