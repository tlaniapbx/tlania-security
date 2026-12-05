# Copyright and authorship: tlania-security

Este documento no constituye asesoría legal ni una certificación de cumplimiento legal. Los datos
provienen de las cabeceras de los archivos, de `NOTICE`, de `THIRD_PARTY.md` y del historial de git;
los valores desconocidos se escriben `NOASSERTION`.

Tlania PBX es un proyecto independiente de código abierto basado en Issabel 5. Los avisos de
copyright originales se conservan sin cambios en cada archivo (el origen de este repositorio está
descrito en `docs/legal/PROVENANCE.md`). El titular del crédito de Tlania es Evert Daniel Romero
Garrido <tlaniapbx@gmail.com>; se registra solo para modificaciones propias verificadas o para
archivos originales, nunca para código de origen externo (*upstream*).

## Titulares por componente

| Componente | Titular | Base |
|---|---|---|
| Código original de los módulos y archivos de instalación (`modules/`, `setup/`) | Palosanto Solutions S.A. (herencia de Elastix); Issabel Foundation and contributors | Avisos originales conservados sin cambios en las cabeceras de los archivos: 2006 (Palosanto Solutions S.A.), de 2017 a 2021 (Issabel Foundation) |
| Modificaciones de Tlania | Evert Daniel Romero Garrido <tlaniapbx@gmail.com> | Líneas `Modifications Copyright (C) 2026`, añadidas solo a los 47 archivos con cambios verificados de Tlania (los módulos `sec_*`) |
| Empaquetado de Debian, CI, pruebas y documentación (`debian/`, `.github/`, `tests/`, `docs/`) | Evert Daniel Romero Garrido <tlaniapbx@gmail.com> | Escritos para Tlania (historial de git); licencia pendiente de decisión del propietario |
| Imágenes de la interfaz y capturas de la ayuda | Issabel Foundation and contributors (herencia); origen por archivo sin verificar | `media-inventory.csv` en tlania-distro; NOASSERTION |

## Original y trabajo de Tlania

- Los archivos con encabezado de Elastix/Issabel lo conservan sin cambios. 129 archivos llevan el aviso «subject to the General Public License (GPL) Version 2» (sin cláusula de versión posterior); el texto de ese aviso determina el identificador (`GPL-2.0-only`).
- Los archivos modificados para Tlania llevan además el bloque de modificación de Tlania y las etiquetas SPDX añadidas por `tools/license-audit`.
- `LICENSE` es el texto de la GPL versión 3 (29 de junio de 2007).
- Los avisos de copyright, los autores, los titulares y los avisos de licencia originales se conservan sin cambios; no se quitó ni se reemplazó ninguno.
- El crédito de Tlania se añade solo para modificaciones verificadas o archivos originales, nunca para código heredado.
- El texto de la cabecera de cada archivo determina su licencia; las etiquetas de `LICENSE`, `NOTICE`, `README.md` y `debian/copyright` no la sustituyen.
- Los componentes de terceros conservan sus propios titulares y licencias (ver `THIRD_PARTY.md`).

## Componentes de terceros incluidos

Cada uno conserva su propio copyright y licencia (ver `THIRD_PARTY.md`).

| Componente | Titular | Licencia | Ruta |
|---|---|---|---|
| jsVectorMap 1.7.0 (con mapa del mundo) | Mustafa Omar | MIT | `modules/sec_geoip_map/themes/default/vendor/jsvectormap/` |
| DataTables 1.10.21, Buttons 1.6.2, RowReorder 1.2.7, Select (CSS) | SpryMedia Ltd. | MIT | `modules/sec_rules/themes/default/` |
| Chosen 1.1.0 | Harvest | MIT (aviso propio) | `modules/sec_rules/themes/default/{js/chosen.jquery.js,css/chosen.css}` |
| toastr 2.1.3 | John Papa, Tim Ferrell, Hans Fjallemark | MIT | `modules/sec_rules/themes/default/{js/toastr.min.js,css/toastr.css}` |

## Archivos sin licencia determinada

Los archivos sin cabecera de licencia se asignan en `REUSE.toml` a `LicenseRef-Tlania-Unresolved`:
la licencia no está determinada y ese marcador no concede ninguna licencia. El registro de casos
pendientes está en `reports/license-audit/unresolved-licenses.csv`, en el repositorio
[tlania-distro](https://github.com/tlaniapbx/tlania-distro). Desde la decisión E-1 del propietario
(2026-12-04) ningún archivo de este repositorio queda asignado a ese marcador.

El logotipo y el arte de `docs/images/` no tienen licencia ni autor documentados: el titular
declarado es Evert Daniel Romero Garrido y la licencia no está determinada.

- Archivos sin cabecera, incluidos los escritos por Tlania: la licencia la decidirá el propietario (no es posible elegir GPL-3.0-or-later dentro de una obra combinada GPL-2.0-only).
- El texto no estándar del encabezado («subject to the General Public License (GPL) Version 2») necesita revisión legal para confirmar que significa GPL-2.0-only.
- Imágenes: el origen y la licencia por archivo no están verificados.

La distribución Tlania deriva de Issabel (Issabel Foundation and contributors), que a su vez deriva
de Elastix (PaloSanto Solutions S.A.); issabelPBX deriva de FreePBX 2.x. El linaje se conserva en
`NOTICE`. El nombre y el logotipo de Tlania, como marca, no están licenciados por la concesión de
derechos de autor.
