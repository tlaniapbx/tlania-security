#!/bin/bash
# Tlania PBX
# Open Source IP Telephony and Unified Communications
# https://github.com/tlaniapbx
# Based on Issabel 5
#
# Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-2.0-or-later
# TEM-002: los botones de zoom del mapa (.jvm-zoom-btn) deben forzar texto blanco; el tema
# aplica ".main-content div{color:inherit}" y los dejaba con contraste 1.08-1.19:1.
set -u
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
CSS=$REPO/modules/sec_geoip_map/themes/default/css/geo.css
fails=0
if tr -d "\n" < "$CSS" | grep -Eq "#chartdiv \.jvm-zoom-btn *\{[^}]*color: *#fff;"; then echo "PASS: zoom buttons force white text"; else echo "FAIL: zoom buttons force white text"; fails=1; fi
if grep -q "tlania-home-btn" "$CSS" && grep -q "tlania-map-legend" "$CSS"; then echo "PASS: existing rules kept"; else echo "FAIL: existing rules kept"; fails=1; fi
exit $fails
