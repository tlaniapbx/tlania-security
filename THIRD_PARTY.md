# Third-party components

Code written by others and bundled (vendored) in this repository. Each component keeps its own
license; the license file or header named here is the authority. Versions and licenses are read
from the files themselves; "not stated" means the bundled file does not say it.

| Component | Version | License | Path |
|---|---|---|---|
| jsVectorMap (Mustafa Omar), with its `world` map | 1.7.0 | MIT (`modules/sec_geoip_map/themes/default/vendor/jsvectormap/LICENSE`) | `modules/sec_geoip_map/themes/default/vendor/jsvectormap/` |
| DataTables | 1.10.21 (Issabel patch) | MIT (JS header); the CSS files carry no license text, MIT per the upstream project | `modules/sec_rules/themes/default/js/dataTables.1.min.js`, `modules/sec_rules/themes/default/css/datatables.min.css`, `modules/sec_rules/themes/default/css/dataTables.bootstrap.min.css` |
| DataTables Buttons | 1.6.2 (Issabel patch) | MIT (upstream; the bundled header only points to datatables.net/license) | `modules/sec_rules/themes/default/js/dataTables.buttons.min.js`, `modules/sec_rules/themes/default/css/buttons.dataTables.min.css` |
| DataTables RowReorder | 1.2.7 | MIT (JS header; the CSS carries no license text) | `modules/sec_rules/themes/default/js/dataTables.rowReorder.min.js`, `modules/sec_rules/themes/default/css/dataTables.rowReorder.min.css` |
| DataTables Select (CSS, SpryMedia) | not stated | MIT (upstream `License.txt`; `select.dataTables.LICENSE.txt` next to it) | `modules/sec_rules/themes/default/css/select.dataTables.min.css` |
| Chosen (Harvest) | 1.1.0 (Issabel patch) | MIT (JS header; `chosen.css` and `chosen-sprite.png` carry no notice) | `modules/sec_rules/themes/default/js/chosen.jquery.js`, `modules/sec_rules/themes/default/css/chosen.css` |
| toastr | 2.1.3 (Issabel patch) | MIT (`package.json` of tag 2.1.3; upstream `LICENSE` in `js/toastr.LICENSE.txt`) | `modules/sec_rules/themes/default/js/toastr.min.js`, `modules/sec_rules/themes/default/css/toastr.css` |

## Notes for review

- **amCharts 4** (4.10.17, free "linkware" license with a no-sale clause, not OSI) was removed in T6.11. The GeoIP map now uses jsVectorMap 1.7.0 (MIT, from the npm package `jsvectormap`); its `world` map ships inside the same MIT package. Country names come from the browser (`Intl.DisplayNames`), so no translated geodata is vendored.
- **Upstream licenses confirmed (T6.11):** toastr 2.1.3 is MIT (its `package.json`; the upstream `LICENSE` text ships next to the script) and DataTables Select is MIT (upstream `License.txt`, shipped next to the CSS).

- **jsVectorMap world map:** the license of the map geometry inside `maps/world.js` is not stated by the package; origin NOASSERTION (mapped to `LicenseRef-Tlania-Unresolved` in `REUSE.toml`).
- **Images:** the UI icons and help screenshots are inherited Issabel/Elastix material with no per-file notice; their license is NOASSERTION (`media-inventory.csv` in tlania-distro) and `REUSE.toml` maps them to `LicenseRef-Tlania-Unresolved`.

## Cross-check

Every `LICENSE*` file of the repository, except the root `LICENSE`, maps to an entry above:
`vendor/jsvectormap/LICENSE` is jsVectorMap, `js/toastr.LICENSE.txt` is toastr and
`css/select.dataTables.LICENSE.txt` is DataTables Select.
