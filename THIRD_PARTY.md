# Third-party components

Code written by others and bundled (vendored) in this repository. Each component keeps its own
license; the license file or header named here is the authority. Versions and licenses are read
from the files themselves; "not stated" means the bundled file does not say it.

| Component | Version | License | Path |
|---|---|---|---|
| amCharts 4 (core, maps, geodata, animated theme) | 4.10.17 | not stated (geodata: amCharts copyright header) | `modules/sec_geoip_map/themes/default/vendor/amcharts/` |
| DataTables | 1.10.21 (Issabel patch) | MIT (header) | `modules/sec_rules/themes/default/js/dataTables.1.min.js`, `modules/sec_rules/themes/default/css/datatables.min.css`, `modules/sec_rules/themes/default/css/dataTables.bootstrap.min.css` |
| DataTables Buttons | 1.6.2 (Issabel patch) | MIT (header) | `modules/sec_rules/themes/default/js/dataTables.buttons.min.js`, `modules/sec_rules/themes/default/css/buttons.dataTables.min.css` |
| DataTables RowReorder | 1.2.7 | MIT (header) | `modules/sec_rules/themes/default/js/dataTables.rowReorder.min.js`, `modules/sec_rules/themes/default/css/dataTables.rowReorder.min.css` |
| DataTables Select (CSS) | not stated | not stated | `modules/sec_rules/themes/default/css/select.dataTables.min.css` |
| Chosen (Harvest) | 1.1.0 (Issabel patch) | MIT (header) | `modules/sec_rules/themes/default/js/chosen.jquery.js`, `modules/sec_rules/themes/default/css/chosen.css` |
| toastr | 2.1.3 (Issabel patch) | not stated | `modules/sec_rules/themes/default/js/toastr.min.js`, `modules/sec_rules/themes/default/css/toastr.css` |

## Notes for review

- **amCharts 4** is distributed upstream under the amCharts free license, which requires the amCharts attribution link and is not an OSI license. Confirm the terms before a release.
- **Not stated:** toastr (MIT upstream) and the DataTables Select CSS carry no license in the bundled file.

## Cross-check

The repository has no `LICENSE*` or `COPYING*` file other than the root `LICENSE`.
