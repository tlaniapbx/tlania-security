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
var worldMap = null;   // jsVectorMap world map data, kept by map.tpl

// Resize map on browser viewport resize
function resize() {
    wh = $(window).height();
    wh = wh - 120;
    $('#chartdiv').height(wh);
    if (chart) chart.updateSize();
}

$( window  ).on('resize', function() {
    resize();
});

// Country name in the user's language (the browser knows them), else the map's English name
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

// Centre (latitude, longitude) of the largest outline of a country, or null. The world map
// uses the Miller projection; this inverts the transform jsVectorMap applies to markers.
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

// Pixel position of a country centre inside #chartdiv, or null
function countryPoint(lat, lng) {
    var p = chart.coordsToPoint(lat, lng);
    return p === false ? null : p;
}

// Home button under the zoom buttons: centres the map on the server's country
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

    // If the key isn't in the pattern, or isn't the current key in the pattern, reset
    if (pattern.indexOf(event.key) < 0 || event.key !== pattern[current]) {
        current = 0;
        return;
    }

    // Update how much of the pattern is complete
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

function Channel(audio_uri) {
    this.audio_uri = audio_uri;
    this.resource = new Audio(audio_uri);
}

Channel.prototype.play = function() {
    // Try refreshing the resource altogether
    this.resource.play();
}

function Switcher(audio_uri, num) {
    this.channels = [];
    this.num = num;
    this.index = 0;

    for (var i = 0; i < num; i++) {
        this.channels.push(new Channel(audio_uri));
    }
}

Switcher.prototype.play = function() {
    this.channels[this.index++].play();
    this.index = this.index < this.num ? this.index : 0;
}

Sound = (function() {
    var self = {};

    self.playFire = function() {
        sfx_switcher_fire.play();
    }

    self.playPew = function() {
        sfx_switcher_pew.play();
    }

    self.playRico = function() {
        sfx_switcher_rico.play();
    }

    self.init = function() {
        sfx_switcher_fire   = new Switcher('modules/sec_geoip_map/sounds/fast_rocket.mp3', 10);
        sfx_switcher_pew    = new Switcher('modules/sec_geoip_map/sounds/mehackit_7.mp3', 10);
        sfx_switcher_rico   = new Switcher('modules/sec_geoip_map/sounds/ricochet.mp3', 10);
    }

    return self;
}());

function atacar(origen,destino,hora,nombre) {
    if(origen=='IP Address not found') {
        return
    }

    if(enableAnimations==0) return;

    // Without a known home location the attack is only logged
    if(origen==destino || typeof(homeLatitude) == 'undefined' || !chart.regions[origen]) {
        Sound.playRico();
        logAttack(hora, nombre);
        return
    }

    Sound.playFire();

    // The missile flies over the map from the attacking country to the home mark
    var origin = countryCenter(origen);
    var from = origin === null ? null : countryPoint(origin.lat, origin.lng);
    var to = countryPoint(homeLatitude, homeLongitude);
    if (from === null || to === null) {
        logAttack(hora, nombre);
        return;
    }
    var dx = to.x - from.x, dy = to.y - from.y;
    var animduration = Math.min(4000, Math.max(800, Math.sqrt(dx * dx + dy * dy) * 4));
    var angle = Math.atan2(dy, dx) * 180 / Math.PI + 45;  // the icon points to the upper right

    var bomb = $("<img class='tlania-missile' alt=''>").attr('src', "modules/sec_geoip_map/images/misil.svg");
    bomb.css({ left: from.x + 'px', top: from.y + 'px', transform: 'translate(-50%,-50%) rotate(' + angle + 'deg)' });
    $('#chartdiv').append(bomb);
    var start = Date.now();
    function fly() {
        var t = Math.min(1, (Date.now() - start) / animduration);
        var e = 0.5 - Math.cos(Math.PI * t) / 2;  // sine in-out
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
        Sound.playPew();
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
// Listen for keydown events
document.addEventListener('keydown', keyHandler, false);

Sound.init();

