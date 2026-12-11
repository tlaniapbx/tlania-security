#!/bin/sh
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-2.0-or-later
# shellcheck disable=SC2015  # pass/fail never fail
# sec_rules (SG-1): al elegir TCP o UDP en «Nueva Regla», los selectores Puerto Origen y Destino se rellenan con la
# respuesta de getPorts, un objeto JSON {"ANY": …, "1": "HTTP", …}. JavaScript recorre primero las claves numéricas
# de un objeto, así que «CUALQUIERA» quedaba al final y el navegador elegía HTTP: una regla guardada sin tocar el
# puerto de origen salía como «tcp sport 80» y nunca coincidía. La opción ANY debe ir primero y quedar elegida.
# Con node se ejecuta la función real de javascript.js; sin node (la CI) solo corren las comprobaciones de texto.
JS="${JS:-modules/sec_rules/themes/default/js/javascript.js}"
fails=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; fails=$((fails + 1)); }
[ -r "$JS" ] || { echo "FAIL: $JS not readable"; exit 1; }

grep -qE "function portOptionsHtml\(" "$JS" && pass "javascript.js: defines portOptionsHtml()" \
    || fail "javascript.js: defines portOptionsHtml()"
n=$(grep -cE "\.html\(portOptionsHtml\(arrData\)\)" "$JS")
[ "${n:-0}" -ge 2 ] && pass "javascript.js: the protocol change handler fills both port selects with portOptionsHtml()" \
    || fail "javascript.js: the protocol change handler fills both port selects with portOptionsHtml() (found $n)"

NODE=$(command -v node || command -v nodejs || true)
if [ -z "$NODE" ]; then
    echo "SKIP: node not installed; behavioural checks of portOptionsHtml() not run"
else
    out=$("$NODE" - "$JS" <<'JSEOF' 2>&1
const fs = require('fs'), vm = require('vm');
// jQuery y el DOM no hacen falta: cualquier llamada devuelve el mismo objeto sin efecto.
const any = new Proxy(function () {}, { get: () => any, apply: () => any });
const ctx = { $: any, jQuery: any, document: any, window: any, console: console };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
// Mismo orden de claves que deja JSON.parse con la respuesta real de getPorts.
const data = JSON.parse('{"ANY":"CUALQUIERA","1":"HTTP","2":"HTTPS","25":"RS-puerto"}');
const html = ctx.portOptionsHtml(data);
const opts = [...html.matchAll(/<option value="([^"]*)"([^>]*)>([^<]*)<\/option>/g)].map(m => [m[1], m[2], m[3]]);
const res = [];
res.push((opts.length && opts[0][0] === 'ANY' ? 'PASS' : 'FAIL') + ': the first port option is ANY (got ' + (opts[0] || []).join('|') + ')');
res.push((opts.length && / selected/.test(opts[0][1]) && opts.filter(o => / selected/.test(o[1])).length === 1 ? 'PASS' : 'FAIL') + ': ANY is the only selected port option');
const want = [['ANY', 'CUALQUIERA'], ['1', 'HTTP'], ['2', 'HTTPS'], ['25', 'RS-puerto']];
const got = opts.map(o => [o[0], o[2]]);
const same = want.length === got.length && want.every(w => got.some(g => g[0] === w[0] && g[1] === w[1]));
res.push((same ? 'PASS' : 'FAIL') + ': every port from getPorts keeps its id and name (got ' + JSON.stringify(got) + ')');
console.log(res.join('\n'));
JSEOF
)
    echo "$out"
    n=$(echo "$out" | grep -cE '^FAIL|Error')
    fails=$((fails + n))
fi
[ "$fails" = 0 ] && echo "all checks passed" || echo "$fails check(s) failed"
[ "$fails" = 0 ]
