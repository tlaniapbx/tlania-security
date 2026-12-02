<?php
/* Depuración de licencias: el mapa GeoIP ya no incluye amCharts 4 (linkware
 * con cláusula de no venta, no OSI); dibuja los países con jsVectorMap (MIT) y conserva
 * su comportamiento: el clic recorre un país entre bloquear / permitir / ninguno con POST, los bloqueos de fail2ban
 * se muestran como círculos, la marca de origen proviene del país informado y la animación del ataque.
 * Los archivos incluidos cuya licencia "no estaba indicada" llevan el texto de su licencia original.
 * Ejecutar: php tests/mod_geoip_map_licensing_test.php  (GEO_ROOT=<otra copia> para probar otro árbol) */
error_reporting(E_ALL);
$root = getenv('GEO_ROOT') ? getenv('GEO_ROOT') : dirname(__DIR__);
$fails = 0;
function check($cond, $msg) {
    global $fails;
    echo ($cond ? 'PASS' : 'FAIL').": $msg\n";
    if (!$cond) $fails++;
}
function read($path) { return is_file($path) ? (string)file_get_contents($path) : ''; }

$theme = "$root/modules/sec_geoip_map/themes/default";
check(!file_exists("$theme/vendor/amcharts"), 'sec_geoip_map: the amCharts vendor directory is gone');

$vendor = "$theme/vendor/jsvectormap";
check(strpos(read("$vendor/LICENSE"), 'MIT License') !== FALSE && strpos(read("$vendor/LICENSE"), 'Mustafa Omar') !== FALSE,
    'jsVectorMap ships with its MIT license text');
check(strpos(read("$vendor/jsvectormap.min.js"), 'jsVectorMap') !== FALSE, 'jsvectormap.min.js is vendored');
check(strpos(read("$vendor/maps/world.js"), 'jsVectorMap.addMap("world"') !== FALSE, 'the world map is vendored');
check(read("$vendor/jsvectormap.min.css") !== '', 'jsvectormap.min.css is vendored');

$tpl = read("$theme/map.tpl");
$js  = read("$theme/js/javascript.js");
foreach (array('map.tpl' => $tpl, 'javascript.js' => $js) as $name => $text) {
    check($text !== '' && !preg_match('/am4core|am4maps|am4geodata|amcharts/i', $text), "$name: no amCharts API or file left");
}
check(strpos($tpl, 'vendor/jsvectormap/jsvectormap.min.js') !== FALSE && strpos($tpl, 'vendor/jsvectormap/maps/world.js') !== FALSE
    && strpos($tpl, 'vendor/jsvectormap/jsvectormap.min.css') !== FALSE, 'map.tpl loads jsVectorMap, its CSS and the world map from the module');
check(strpos($tpl, 'new jsVectorMap({') !== FALSE && strpos($tpl, 'selector: "#chartdiv"') !== FALSE, 'map.tpl draws the map into #chartdiv');
check(strpos($tpl, 'onRegionClick: function(event, iso2)') !== FALSE, 'map.tpl: a click on a country changes its state');
check(preg_match_all('/\$\.post\( "index\.php", \{ menu: "sec_geoip_map", rawmode: "yes", (noneblock|unblock|block): iso2 \}/', $tpl) == 3,
    'map.tpl: block, allow and delist go out as POST');
check(strpos($tpl, 'rawmode=yes&f2b=1') !== FALSE && strpos($tpl, 'chart.addMarkers(markers)') !== FALSE, 'map.tpl: fail2ban counts become map markers');
check(strpos($tpl, 'rawmode=yes&blocked=1') !== FALSE && strpos($tpl, 'rawmode=yes&pass=1') !== FALSE, 'map.tpl: blocked and allowed countries are coloured');
check(strpos($tpl, 'gota-tlania.png') !== FALSE && strpos($tpl, 'addHomeFromCountry();') !== FALSE, 'map.tpl: home mark from the reported country');
check(strpos($tpl, "if (name == 'world') worldMap = data;") !== FALSE, 'map.tpl keeps the world map data through jsVectorMap.addMap');
check(strpos($tpl, 'Object.keys(chart.regions).forEach(function(iso) { blockState[iso] = -1; });') !== FALSE
    && strpos($tpl, 'Object.keys(chart.regions)') < strpos($tpl, 'rawmode=yes&blocked=1'),
    'map.tpl: every country starts "none" before the blocked/allowed answers arrive (no reset race)');

check(strpos($js, 'function countryCenter(iso)') !== FALSE && strpos($js, 'Math.atan(Math.exp(-0.8 * y / R))') !== FALSE,
    'javascript.js: country centres invert the Miller projection of the world map');
check(strpos($js, 'Intl.DisplayNames') !== FALSE, 'javascript.js: country names in the user language come from the browser');
check(strpos($js, "attr('src', \"modules/sec_geoip_map/images/misil.svg\")") !== FALSE && strpos($js, 'function logAttack(') !== FALSE,
    'javascript.js: the attack animation and log need no chart library');
check(strpos($js, "attacklog.text(latestAttacks.join(") !== FALSE, 'javascript.js: the attack log is set as text, not HTML');

// Los tres efectos de sonido de ataque (fast_rocket, mehackit_7, ricochet) no tenían origen
// ni licencia registrados (ricochet.mp3 estaba etiquetado "SoundEffectsFactory"): se eliminaron y el mapa
// se anima en silencio.
check(!file_exists("$root/modules/sec_geoip_map/sounds"), 'sec_geoip_map: the unlicensed sounds directory is gone (FX-99)');
check($js !== '' && !preg_match('/\.mp3|new Audio\(|Sound\.(play|init)|sec_geoip_map\/sounds/', $js),
    'javascript.js: no sound file is loaded or played (FX-99)');
check(strpos($js, 'function atacar(') !== FALSE && strpos($js, 'Sound.') === FALSE && strpos($js, 'endBomb();') !== FALSE,
    'javascript.js: the attack animation still runs without sound (FX-99)');

$css = read("$theme/css/geo.css");
check(strpos($css, '#chartdiv.chart {') !== FALSE, 'geo.css keeps the map over the star field (jsvectormap.css makes it relative)');

// Textos de licencia originales junto a las copias incluidas cuyo archivo empaquetado no indica ninguna.
check(strpos(read("$root/modules/sec_rules/themes/default/js/toastr.LICENSE.txt"), 'Permission is hereby granted') !== FALSE,
    'toastr ships its MIT license text');
check(strpos(read("$root/modules/sec_rules/themes/default/css/select.dataTables.LICENSE.txt"), 'MIT license') !== FALSE,
    'DataTables Select ships its MIT license text');
$tp = read("$root/THIRD_PARTY.md");
check($tp !== '' && preg_match('/\|\s*not stated\s*\|\s*`/', $tp) === 0, 'THIRD_PARTY.md: no component left with a "not stated" license');

exit($fails > 0 ? 1 : 0);
