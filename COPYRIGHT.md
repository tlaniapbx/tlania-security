# Copyright and authorship: tlania-security

This file records who holds the copyright in this repository. It is factual and short; it is not
legal advice and it is not a certification of legal compliance. Rules: `docs/legal/COPYRIGHT-POLICY.md`
in tlania-distro. Original notices are never removed or replaced.

## Holders per component

| Component | Holder | Basis |
|---|---|---|
| Original module code and setup files (`modules/`, `setup/`) | Palosanto Solutions S.A. (Elastix heritage); Issabel Foundation and contributors | Original notices kept verbatim in the file headers: 2006 (Palosanto Solutions S.A.), 2017 to 2021 (Issabel Foundation) |
| Tlania modifications | Evert Daniel Romero Garrido <tlaniapbx@gmail.com> | `Modifications Copyright (C) 2026` lines, added only to the 47 files with verified Tlania changes (the `sec_*` modules) |
| Debian packaging, CI, tests, documentation (`debian/`, `.github/`, `tests/`, `docs/`) | Evert Daniel Romero Garrido <tlaniapbx@gmail.com> | Written for Tlania (git history); license pending owner decision |
| UI images and help screenshots | Issabel Foundation and contributors (heritage); per-file origin unverified | `media-inventory.csv` in tlania-distro; NOASSERTION |

## Vendored third-party components

Each keeps its own copyright and license (see `THIRD_PARTY.md`).

| Component | Holder | License | Path |
|---|---|---|---|
| jsVectorMap 1.7.0 (with world map) | Mustafa Omar | MIT | `modules/sec_geoip_map/themes/default/vendor/jsvectormap/` |
| DataTables 1.10.21, Buttons 1.6.2, RowReorder 1.2.7, Select (CSS) | SpryMedia Ltd. | MIT | `modules/sec_rules/themes/default/` |
| Chosen 1.1.0 | Harvest | MIT (own notice) | `modules/sec_rules/themes/default/{js/chosen.jquery.js,css/chosen.css}` |
| toastr 2.1.3 | John Papa, Tim Ferrell, Hans Fjallemark | MIT | `modules/sec_rules/themes/default/{js/toastr.min.js,css/toastr.css}` |

## Original and modified code

- Files that carry an Elastix/Issabel header keep it verbatim. 129 files carry the notice "subject to the General Public License (GPL) Version 2" (no later-version clause); per decision S19 that text decides the identifier (`GPL-2.0-only`).
- Files that were modified for Tlania additionally carry the Tlania modification block and SPDX tags added by `tools/license-audit`.
- Files without any license statement are mapped in `REUSE.toml` to `LicenseRef-Tlania-Unresolved`; no license is assigned to them by this file.
- `LICENSE` is the text of the GPL version 3 (29 June 2007).

## Pending (see tlania-distro `reports/license-audit/unresolved-licenses.csv`)

- Files without a header, including Tlania-written files: license to be decided by the owner (a GPL-3.0-or-later choice is not available inside a GPL-2.0-only combined work).
- Non-standard header wording ("subject to the General Public License (GPL) Version 2") needs legal review to confirm it means GPL-2.0-only.
- Images: origin and license per file unverified.
