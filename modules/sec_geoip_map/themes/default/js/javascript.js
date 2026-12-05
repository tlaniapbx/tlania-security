var home;
var homeLatitude;
var homeLongitude;
var attacklog;
var blockState       = {};
var latestAttacks    = [];
var f2b              = {};
var blocked_color    = "rgb(211,93,110)";
var unblocked_color  = "rgb(90,164,105)";
var none_color       = "rgb(164,164,165)";
var f2b_color        = "rgb(255,255,0)";
var enableAnimations = 0;
var chart;
var worldMap = null;   // datos del mapa mundial de jsVectorMap, conservados por map.tpl

// Redimensiona el mapa cuando cambia el tamaño de la ventana del navegador
// El contenedor div.tlania-geomap toma el alto que queda en la ventana; el fondo y #chartdiv lo ocupan completo
function resize() {
    var box = $('.tlania-geomap');
    var wh = $(window).height() - (box.length ? box.offset().top : 120) - 24;
    if (wh < 400) wh = 400;
    box.height(wh);
    $('#chartdiv').height(wh);
    if (chart) chart.updateSize();
}

$( window  ).on('resize', function() {
    resize();
});

// Nombre del país en el idioma del usuario (el navegador los conoce); si no, el nombre en inglés del mapa
function countryName(iso) {
    try {
        if (typeof Intl !== 'undefined' && Intl.DisplayNames) {
            var name = new Intl.DisplayNames([mapLanguage, 'en'], { type: 'region' }).of(iso);
            if (name && name != iso) return name;
        }
    } catch (e) { }
    var paths = worldMap ? worldMap.paths : {};
    return (paths[iso] && paths[iso].name) ? paths[iso].name : String(iso);
}

function setCountryColor(iso, color) {
    if (chart && chart.regions[iso]) chart.regions[iso].element.setStyle('fill', color);
}

// Centro (latitud, longitud) del contorno más grande de un país, o null. El mapa mundial
// usa la proyección de Miller; esto invierte la transformación que jsVectorMap aplica a los marcadores.
function countryCenter(iso) {
    if (!chart || !worldMap || !chart.regions[iso]) return null;
    var map = worldMap;
    var svgns = 'http://www.w3.org/2000/svg';
    var node = chart.regions[iso].element.shape.node;
    var best = null;
    map.paths[iso].path.split(/(?=M)/).forEach(function(d) {
        var probe = document.createElementNS(svgns, 'path');
        probe.setAttribute('d', d);
        node.parentNode.appendChild(probe);
        var b = probe.getBBox();
        node.parentNode.removeChild(probe);
        if (best === null || b.width * b.height > best.width * best.height) best = b;
    });
    if (best === null) return null;
    var inset = map.insets[0];
    var px = best.x + best.width / 2, py = best.y + best.height / 2;
    var x = (px - inset.left) / inset.width * (inset.bbox[1].x - inset.bbox[0].x) + inset.bbox[0].x;
    var y = (py - inset.top) / inset.height * (inset.bbox[1].y - inset.bbox[0].y) + inset.bbox[0].y;
    var R = 6381372, c = map.projection.centralMeridian;
    return {
        lat: (2.5 * Math.atan(Math.exp(-0.8 * y / R)) - 5 * Math.PI / 8) * 180 / Math.PI,
        lng: c + x / R * 180 / Math.PI
    };
}

// Posición en píxeles del centro de un país dentro de #chartdiv, o null
function countryPoint(lat, lng) {
    var p = chart.coordsToPoint(lat, lng);
    return p === false ? null : p;
}

// Botón de inicio bajo los botones de zoom: centra el mapa en el país del servidor
function addHomeButton() {
    var button = $("<div class='jvm-zoom-btn tlania-home-btn' role='button'>&#8962;</div>");
    button.attr('title', lang["My Tlania"]);
    button.on('click', function() {
        if (home == '' || typeof(home) == 'undefined' || !chart.regions[home]) return;
        chart.setFocus({ region: home, animate: true });
    });
    $('#chartdiv').append(button);
}

function addMapLegend(cls, text) {
    var legend = $("<div class='tlania-map-legend'></div>").addClass(cls).text(text);
    $('#chartdiv').append(legend);
    return legend;
}

// Konami Easter Egg Code

var pattern = ['ArrowUp', 'ArrowUp', 'ArrowDown', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'ArrowLeft', 'ArrowRight', 'b', 'a'];
var current = 0;

var keyHandler = function (event) {

    // Si la tecla no está en el patrón, o no es la tecla actual del patrón, se reinicia
    if (pattern.indexOf(event.key) < 0 || event.key !== pattern[current]) {
        current = 0;
        return;
    }

    // Actualiza cuánto del patrón se ha completado
    current++;

    if (pattern.length === current) {

        current = 0;
        enableAnimations=1;
        showAttackLegend();
    }
}

function showAttackLegend() {
    addMapLegend("attack-legend", "\uD83D\uDE80  " + lang.attackLegend);
    attacklog = addMapLegend("attack-log", "");
}

function atacar(origen,destino,hora,nombre) {
    if(origen=='IP Address not found') {
        return
    }

    if(enableAnimations==0) return;

    // Sin una ubicación de origen conocida, el ataque solo se registra
    if(origen==destino || typeof(homeLatitude) == 'undefined' || !chart.regions[origen]) {
        logAttack(hora, nombre);
        return
    }

    // El misil vuela sobre el mapa desde el país atacante hasta la marca de origen
    var origin = countryCenter(origen);
    var from = origin === null ? null : countryPoint(origin.lat, origin.lng);
    var to = countryPoint(homeLatitude, homeLongitude);
    if (from === null || to === null) {
        logAttack(hora, nombre);
        return;
    }
    var dx = to.x - from.x, dy = to.y - from.y;
    var animduration = Math.min(4000, Math.max(800, Math.sqrt(dx * dx + dy * dy) * 4));
    var angle = Math.atan2(dy, dx) * 180 / Math.PI + 45;  // el icono apunta hacia la parte superior derecha

    var bomb = $("<img class='tlania-missile' alt=''>").attr('src', "modules/sec_geoip_map/images/misil.svg");
    bomb.css({ left: from.x + 'px', top: from.y + 'px', transform: 'translate(-50%,-50%) rotate(' + angle + 'deg)' });
    $('#chartdiv').append(bomb);
    var start = Date.now();
    function fly() {
        var t = Math.min(1, (Date.now() - start) / animduration);
        var e = 0.5 - Math.cos(Math.PI * t) / 2;  // seno de entrada y salida
        bomb.css({ left: (from.x + dx * 0.9 * e) + 'px', top: (from.y + dy * 0.9 * e) + 'px' });
        if (t < 1) {
            setTimeout(fly, 20);
        } else {
            endBomb();
        }
    }
    fly();

    function endBomb() {
        bomb.attr('src', "modules/sec_geoip_map/images/explosion.png").css('transform', 'translate(-50%,-50%)');
        setTimeout(function() { bomb.remove(); }, 1000);
        logAttack(hora, nombre);
    }
}

function logAttack(hora, nombre) {
    latestAttacks.push(lang["{0}: Stopped attack from {1}"].format(hora,nombre));
    if(latestAttacks.length>5) {
        latestAttacks.shift();
    }
    if (attacklog) attacklog.text(latestAttacks.join("\n"));
}

if (!String.prototype.format) {
    String.prototype.format = function() {
        var args = arguments;
        return this.replace(/{(\d+)}/g, function(match, number) {
            return typeof args[number] != 'undefined'
                ? args[number]
                : match
                ;
        });
    };
}
// Escucha los eventos keydown
document.addEventListener('keydown', keyHandler, false);
