#!/usr/bin/env python3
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
#
# Servidor acme-dns falso para las pruebas de acme_config (tests/acme_config_test.php).
# Escucha HTTPS en 127.0.0.1 (puerto libre, que escribe en PORTFILE) y contesta
# POST /register como acme-dns. Cada solicitud se anota en LOGFILE (método, ruta, cuerpo).
# La cuenta es un dato de prueba evidente, no una credencial.
#
# Uso: fake_acmedns_server.py CERT KEY PORTFILE LOGFILE MODE
#   MODE: ok (cuenta válida), badjson (respuesta que no es JSON), badkeys (JSON sin password),
#         error (HTTP 500)
import http.server
import json
import os
import ssl
import sys

CERT, KEY, PORTFILE, LOGFILE, MODE = sys.argv[1:6]

ACCOUNT = {
    "username": "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
    "password": "example_fake_password_0123456789abcdef",
    "fulldomain": "c36f50e8-4632-44f0-83fe-e070fef28a10.auth.example.org",
    "subdomain": "c36f50e8-4632-44f0-83fe-e070fef28a10",
    "allowfrom": [],
}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        with open(LOGFILE, "a", encoding="utf-8") as log:
            log.write(json.dumps({"method": "POST", "path": self.path, "body": body}) + "\n")
        if self.path != "/register":
            self.reply(404, b'{"error":"not found"}')
        elif MODE == "error":
            self.reply(500, b'{"error":"boom"}')
        elif MODE == "badjson":
            self.reply(201, b"<html>not json</html>")
        elif MODE == "badkeys":
            bad = dict(ACCOUNT)
            del bad["password"]
            self.reply(201, json.dumps(bad).encode())
        else:
            self.reply(201, json.dumps(ACCOUNT).encode())

    def reply(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
with open(PORTFILE + ".tmp", "w", encoding="utf-8") as f:
    f.write(str(server.server_address[1]))
os.rename(PORTFILE + ".tmp", PORTFILE)
server.serve_forever()
