#!/bin/sh
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-2.0-or-later
# shellcheck disable=SC2015  # pass/fail never fail
# sec_rules: las tablas «Reglas» y «GeoIP» de Seguridad › Cortafuegos insertan como HTML los campos de cada regla
# que llegan por getRules/getRulesGEOIP (interfaces, IP de origen y destino, protocolo, estado, tipo ICMP,
# continentes, países e id). La validación al guardar impide marcado por la web, pero un valor guardado
# directamente en iptables.db (respaldo antiguo, edición a mano) ejecutaba código en la sesión del administrador.
# Todo dato de la regla debe salir como texto, y escapeHtml() debe escapar también «'», porque los atributos
# title de los iconos van entre comillas simples.
# Con node se ejecutan las funciones render reales de javascript.js; sin node (la CI) solo corren las
# comprobaciones de texto.
JS="${JS:-modules/sec_rules/themes/default/js/javascript.js}"
fails=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; fails=$((fails + 1)); }
[ -r "$JS" ] || { echo "FAIL: $JS not readable"; exit 1; }

grep -qE "replace\(/'/g" "$JS" && pass "javascript.js: escapeHtml() escapes single quotes" \
    || fail "javascript.js: escapeHtml() escapes single quotes"
grep -qE "\+ *row\.(eth_in|eth_out|countries|continents|state) *;" "$JS" \
    && fail "javascript.js: the rules tables concatenate raw rule fields" \
    || pass "javascript.js: the rules tables do not concatenate raw rule fields"
grep -qE "\{ *data: *'ip_(source|destiny)' *\}" "$JS" \
    && fail "javascript.js: the source/destination IP columns are rendered without escaping" \
    || pass "javascript.js: the source/destination IP columns are escaped"

NODE=$(command -v node || command -v nodejs || true)
if [ -z "$NODE" ]; then
    echo "SKIP: node not installed; behavioural checks of the rules tables not run"
else
    out=$("$NODE" - "$JS" <<'JSEOF' 2>&1
const fs = require('fs'), vm = require('vm');
// jQuery y el DOM no hacen falta: cualquier llamada devuelve el mismo objeto sin efecto, salvo DataTable(),
// que guarda la configuración de cada tabla para ejecutar sus funciones render.
const tables = [];
const any = new Proxy(function () {}, {
    get: (t, k) => k === 'DataTable' ? (cfg) => { tables.push(cfg); return any; } : any,
    apply: () => any,
});
const ctx = { $: any, jQuery: any, document: any, window: any, console: console, lang: {} };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
const res = [];
const check = (cond, msg) => res.push((cond ? 'PASS' : 'FAIL') + ': ' + msg);

check(ctx.escapeHtml(`a&b<c>"d"'e'`) === 'a&amp;b&lt;c&gt;&quot;d&quot;&#39;e&#39;',
    'escapeHtml() escapes & < > " and \' (got ' + ctx.escapeHtml(`a&b<c>"d"'e'`) + ')');

ctx.dt();
check(tables.length === 2, 'dt() builds the Rules and GeoIP tables (got ' + tables.length + ')');

const evil = (f) => `RP-${f}'"><img src=x onerror=alert(1)>`;
const fields = ['id', 'traffic', 'target', 'eth_in', 'eth_out', 'ip_source', 'ip_destiny', 'protocol',
    'sport', 'dport', 'icmp_type', 'state', 'countries', 'continents', 'activated', 'rule_order'];
// Una fila por variante de las ramas de render (protocolo, sentido, acción, activada)
const variants = [
    { protocol: 'ICMP', traffic: 'INPUT', target: 'ACCEPT', activated: '1' },
    { protocol: 'GEOIP', traffic: 'OUTPUT', target: 'DROP', activated: '0' },
    { protocol: 'STATE' }, { protocol: 'TCP' }, { protocol: 'ALL' }, {},
];
// Marcado inyectado: el <img del valor o una comilla o < del valor sin escapar justo después de «RP-<campo>»
const injected = (html) => /<img src=x/i.test(html) || /RP-\w+['"<]/.test(html);
let bad = [];
tables.forEach((cfg, ti) => cfg.columns.forEach((col, ci) => variants.forEach((v) => {
    const row = {};
    fields.forEach((f) => { row[f] = evil(f); });
    Object.assign(row, v);
    const data = row[col.data];
    const html = String(col.render ? col.render(data, 'display', row, {}) : data);
    if (injected(html)) bad.push(`table ${ti} column ${ci} (${col.data}, ${JSON.stringify(v)}): ${html}`);
})));
check(bad.length === 0, 'the rules tables render every stored rule field as text' +
    (bad.length ? ' (' + bad.length + ' cells with markup, first: ' + bad[0] + ')' : ''));

// Valores normales: se muestran igual que antes
const row = { id: '7', traffic: 'INPUT', target: 'ACCEPT', eth_in: 'eth0', eth_out: '', ip_source: '10.0.0.0/8',
    ip_destiny: '0.0.0.0/0', protocol: 'TCP', sport: 'ANY', dport: '1', icmp_type: '', state: '',
    countries: '', continents: '', activated: '1', rule_order: '3' };
ctx.port[1] = 'HTTP';
const cols = tables[0].columns;
const cell = (name) => { const c = cols.find((x) => x.data === name && x.render); return c ? c.render(row[name], 'display', row, {}) : row[name]; };
check(cell('eth_in') === 'INPUT: eth0', 'interfaces column unchanged for plain values (got ' + cell('eth_in') + ')');
check(cell('ip_source') === '10.0.0.0/8' && cell('ip_destiny') === '0.0.0.0/0', 'IP columns unchanged for plain values');
check(cell('protocol') === 'TCP', 'protocol column unchanged for plain values');
check(cell('dport') === 'Port Source: ANY<br>Port Destine: HTTP', 'details column unchanged for plain values (got ' + cell('dport') + ')');
check(String(cols[0].render('7', 'display', row, {})).includes('value="7"'), 'checkbox keeps the rule id');
const geo = Object.assign({}, row, { protocol: 'GEOIP', continents: 'EU', countries: 'MX,US' });
const g = tables[1].columns.find((x) => x.data === 'dport').render('', 'display', geo, {});
check(g === 'Continents: EU<br>Countries: MX,US', 'GeoIP details unchanged for plain values (got ' + g + ')');
console.log(res.join('\n'));
JSEOF
)
    echo "$out"
    n=$(echo "$out" | grep -cE '^FAIL|Error')
    fails=$((fails + n))
fi
[ "$fails" = 0 ] && echo "all checks passed" || echo "$fails check(s) failed"
[ "$fails" = 0 ]
