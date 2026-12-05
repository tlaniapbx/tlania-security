# Componentes de terceros

Código escrito por otros e incluido (vendorizado) en este repositorio. Cada componente conserva su
propia licencia; la autoridad es el archivo de licencia o la cabecera que se nombra aquí. Las
versiones y las licencias se leen de los propios archivos; «not stated» significa que el archivo
incluido no la declara.

| Componente | Versión | Licencia | Path |
|---|---|---|---|
| jsVectorMap (Mustafa Omar), con su mapa `world` | 1.7.0 | MIT (`modules/sec_geoip_map/themes/default/vendor/jsvectormap/LICENSE`) | `modules/sec_geoip_map/themes/default/vendor/jsvectormap/` |
| DataTables | 1.10.21 (parche de Issabel) | MIT (cabecera del JS); los archivos CSS no llevan texto de licencia, MIT según el proyecto original | `modules/sec_rules/themes/default/js/dataTables.1.min.js`, `modules/sec_rules/themes/default/css/datatables.min.css`, `modules/sec_rules/themes/default/css/dataTables.bootstrap.min.css` |
| DataTables Buttons | 1.6.2 (parche de Issabel) | MIT (original; la cabecera incluida solo remite a datatables.net/license) | `modules/sec_rules/themes/default/js/dataTables.buttons.min.js`, `modules/sec_rules/themes/default/css/buttons.dataTables.min.css` |
| DataTables RowReorder | 1.2.7 | MIT (cabecera del JS; el CSS no lleva texto de licencia) | `modules/sec_rules/themes/default/js/dataTables.rowReorder.min.js`, `modules/sec_rules/themes/default/css/dataTables.rowReorder.min.css` |
| DataTables Select (CSS, SpryMedia) | not stated | MIT (`License.txt` original; `select.dataTables.LICENSE.txt` junto al archivo) | `modules/sec_rules/themes/default/css/select.dataTables.min.css` |
| Chosen (Harvest) | 1.1.0 (parche de Issabel); `chosen-sprite.png` es idéntico byte a byte al de las etiquetas v0.9.4 y v0.9.5 | MIT (cabecera del JS; `LICENSE.md` del origen para `chosen-sprite.png`; `chosen.css` no lleva aviso) | `modules/sec_rules/themes/default/js/chosen.jquery.js`, `modules/sec_rules/themes/default/css/chosen.css`, `modules/sec_rules/themes/default/css/chosen-sprite.png` |
| Sprite de banderas de msDropdown (Marghoob Suleman; banderas de famfamfam.com) | 4.0.0 (idéntico byte a byte) | MIT o GPL v2 (`MIT-LICENSE.txt` y `GPL-LICENSE.txt` del origen); `flags.css` es una versión modificada de `dist/css/flags.css` y lleva la misma licencia (decisión E-1) | `modules/sec_fb_banned/themes/default/images/flagssprite_small.png`, `modules/sec_fb_banned/themes/default/css/flags.css` |
| toastr | 2.1.3 (parche de Issabel) | MIT (`package.json` de la etiqueta 2.1.3; `LICENSE` original en `js/toastr.LICENSE.txt`) | `modules/sec_rules/themes/default/js/toastr.min.js`, `modules/sec_rules/themes/default/css/toastr.css` |

## Notas

- **amCharts 4** (4.10.17, licencia gratuita «linkware» con cláusula de no venta, no OSI) se eliminó antes de la primera versión pública. El mapa de GeoIP usa ahora jsVectorMap 1.7.0 (MIT, del paquete npm `jsvectormap`); su mapa `world` viene dentro del mismo paquete MIT. Los nombres de los países los da el navegador (`Intl.DisplayNames`), por lo que no se incluyen datos geográficos traducidos.
- **Licencias originales confirmadas:** toastr 2.1.3 es MIT (su `package.json`; el texto del `LICENSE` original se incluye junto al script) y DataTables Select es MIT (`License.txt` original, incluido junto al CSS).
- **Mapa del mundo de jsVectorMap:** `maps/world.js` es idéntico byte a byte a `dist/maps/world.js` del paquete npm jsvectormap 1.7.0, cuyo `LICENSE` y `package.json` dicen MIT; `REUSE.toml` lo registra como MIT (UL-058, `AUDIT-REPORT.md` 13.8 de tlania-distro). El paquete no documenta aparte el origen de la geometría.
- **Imágenes:** los iconos de la interfaz y las capturas de la ayuda son material heredado de Issabel/Elastix sin aviso por archivo; su licencia es NOASSERTION (`media-inventory.csv` en tlania-distro) y `REUSE.toml` las asigna a `LicenseRef-Tlania-Unresolved`.

## Verificación cruzada

Cada archivo `LICENSE*` del repositorio, salvo el `LICENSE` de la raíz, corresponde a una entrada de
arriba: `vendor/jsvectormap/LICENSE` es jsVectorMap, `js/toastr.LICENSE.txt` es toastr y
`css/select.dataTables.LICENSE.txt` es DataTables Select.
