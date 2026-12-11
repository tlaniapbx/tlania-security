#!/bin/sh
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-2.0-or-later
# shellcheck disable=SC2015  # pass/fail never fail
# sec_rules (SG-A): los nombres de los puertos de Seguridad › Definición de puertos llegan a javascript.js por getPorts
# y se insertaban sin escapar en el HTML del selector Puerto Origen/Destino (portOptionsHtml) y en la columna
# «Detalles» de la tabla de reglas. Un nombre con <img src=x onerror=…> guardado en iptables.db (por ejemplo, desde
# un respaldo antiguo; la web ya rechaza < > " ') ejecutaba código en la sesión del administrador. Los nombres deben
# salir como texto. Además, portOptionsHtml(null) (getPorts sin «message») lanzaba un TypeError y dejaba los puertos
# del protocolo anterior; debe dejar solo «CUALQUIERA».
# Con node se ejecuta el código real de javascript.js; sin node (la CI) solo corren las comprobaciones de texto.
JS="${JS:-modules/sec_rules/themes/default/js/javascript.js}"
fails=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; fails=$((fails + 1)); }
[ -r "$JS" ] || { echo "FAIL: $JS not readable"; exit 1; }

grep -qE "function escapeHtml\(" "$JS" && pass "javascript.js: defines escapeHtml()" \
    || fail "javascript.js: defines escapeHtml()"
grep -qE "\+arrData\[key\]\+" "$JS" && fail "javascript.js: portOptionsHtml() concatenates raw port names" \
    || pass "javascript.js: portOptionsHtml() does not concatenate raw port names"
grep -qE "port\[row\.(s|d)port\]:row\.(s|d)port" "$JS" && fail "javascript.js: the rules table concatenates raw port names" \
    || pass "javascript.js: the rules table does not concatenate raw port names"

NODE=$(command -v node || command -v nodejs || true)
if [ -z "$NODE" ]; then
    echo "SKIP: node not installed; behavioural checks of the port names not run"
else
    out=$("$NODE" - "$JS" <<'JSEOF' 2>&1
const fs = require('fs'), vm = require('vm');
// jQuery y el DOM no hacen falta: cualquier llamada devuelve el mismo objeto sin efecto.
const any = new Proxy(function () {}, { get: () => any, apply: () => any });
const ctx = { $: any, jQuery: any, document: any, window: any, console: console, lang: { ANY: 'CUALQUIERA' } };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
const evil = '<b>RS-x</b><img src=x onerror="window.__rs=1">';
const res = [];
const check = (cond, msg) => res.push((cond ? 'PASS' : 'FAIL') + ': ' + msg);

const data = JSON.parse(JSON.stringify({ ANY: 'CUALQUIERA', 1: 'HTTP', 25: 'A&B', 9901: evil }));
const html = ctx.portOptionsHtml(data);
check(!/<b>|<img/i.test(html), 'portOptionsHtml() emits no markup from a port name (got ' + html + ')');
check(html.includes('>&lt;b&gt;RS-x&lt;/b&gt;&lt;img src=x onerror=&quot;window.__rs=1&quot;&gt;</option>'),
    'portOptionsHtml() shows the port name as escaped text');
check(html.includes('<option value="25">A&amp;B</option>'), 'portOptionsHtml() escapes & in a port name');
check(html.startsWith('<option value="ANY" selected>CUALQUIERA</option><option value="1">HTTP</option>'),
    'portOptionsHtml() keeps ANY first and selected, and plain names unchanged');

let nul;
try { nul = ctx.portOptionsHtml(null); } catch (e) { nul = 'THROWS ' + e.message; }
check(nul === '<option value="ANY" selected>CUALQUIERA</option>',
    'portOptionsHtml(null) leaves only ANY selected (got ' + nul + ')');

ctx.port[9901] = evil; ctx.port[1] = 'HTTP';
check(typeof ctx.portLabel === 'function', 'javascript.js defines portLabel() for the rules table');
if (typeof ctx.portLabel === 'function') {
    check(ctx.portLabel('9901') === '&lt;b&gt;RS-x&lt;/b&gt;&lt;img src=x onerror=&quot;window.__rs=1&quot;&gt;',
        'portLabel() escapes a port name for the rules table (got ' + ctx.portLabel('9901') + ')');
    check(ctx.portLabel('1') === 'HTTP' && ctx.portLabel('ANY') === 'ANY' && ctx.portLabel('') === '',
        'portLabel() keeps known names, unknown ids and empty values');
    check(ctx.portLabel('<i>') === '&lt;i&gt;', 'portLabel() escapes an unknown raw value');
}
console.log(res.join('\n'));
JSEOF
)
    echo "$out"
    n=$(echo "$out" | grep -cE '^FAIL|Error')
    fails=$((fails + n))
fi
[ "$fails" = 0 ] && echo "all checks passed" || echo "$fails check(s) failed"
[ "$fails" = 0 ]
