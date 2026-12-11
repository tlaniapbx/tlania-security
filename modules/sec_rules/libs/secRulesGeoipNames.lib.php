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

/*
 * Listas de continentes y países del protocolo GeoIP (Cortafuegos › Nueva regla).
 * countries.db guarda los nombres en inglés; aquí solo cambia el texto que se muestra: cada nombre
 * pasa por el catálogo del módulo (lang/es.lang) y los países se ordenan por el nombre traducido
 * dentro de su continente. Los valores de las opciones siguen siendo los códigos de dos letras que
 * se guardan en las reglas.
 */

/* Clave de orden sin acentos ni mayúsculas, para no depender de la extensión intl. */
function secRulesGeoipSortKey($s)
{
    $s = strtr((string)$s, array(
        'Á' => 'A', 'À' => 'A', 'Â' => 'A', 'Ä' => 'A', 'Å' => 'A', 'á' => 'a', 'à' => 'a', 'â' => 'a', 'ä' => 'a', 'å' => 'a',
        'É' => 'E', 'È' => 'E', 'Ê' => 'E', 'Ë' => 'E', 'é' => 'e', 'è' => 'e', 'ê' => 'e', 'ë' => 'e',
        'Í' => 'I', 'Ì' => 'I', 'Î' => 'I', 'Ï' => 'I', 'í' => 'i', 'ì' => 'i', 'î' => 'i', 'ï' => 'i',
        'Ó' => 'O', 'Ò' => 'O', 'Ô' => 'O', 'Ö' => 'O', 'ó' => 'o', 'ò' => 'o', 'ô' => 'o', 'ö' => 'o',
        'Ú' => 'U', 'Ù' => 'U', 'Û' => 'U', 'Ü' => 'U', 'ú' => 'u', 'ù' => 'u', 'û' => 'u', 'ü' => 'u',
        'Ñ' => 'N~', 'ñ' => 'n~', 'Ç' => 'C', 'ç' => 'c',
    ));
    return strtolower($s);
}

/**
 * Opciones de los selectores de continentes y países.
 *
 * @param array    $countries  filas (continent, code, country) ordenadas por continente
 * @param array    $continents filas (code, name)
 * @param callable $tr         traductor de textos (_tr en la interfaz)
 * @return array   array($paises, $continentes): $paises[continente][código] = país y
 *                 $continentes[código] = continente, con los nombres traducidos
 */
function secRulesGeoipOptions(array $countries, array $continents, $tr)
{
    $paises = array();
    foreach ($countries as $row) {
        $paises[call_user_func($tr, (string)$row['continent'])][$row['code']] = call_user_func($tr, (string)$row['country']);
    }
    foreach ($paises as $k => $lista) {
        uasort($lista, function ($a, $b) { return strcmp(secRulesGeoipSortKey($a), secRulesGeoipSortKey($b)); });
        $paises[$k] = $lista;
    }
    $continentes = array();
    foreach ($continents as $row) {
        $continentes[$row['code']] = call_user_func($tr, (string)$row['name']);
    }
    return array($paises, $continentes);
}
