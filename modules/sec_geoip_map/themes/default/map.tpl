<link rel="stylesheet" href="modules/sec_geoip_map/themes/default/vendor/jsvectormap/jsvectormap.min.css">
<script src="modules/sec_geoip_map/themes/default/vendor/jsvectormap/jsvectormap.min.js"></script>
<script>
// conserva los datos del mapa mundial (contornos, nombres, proyección) para los centros y los nombres
(function(addMap) {
    jsVectorMap.addMap = function(name, data) {
        if (name == 'world') worldMap = data;
        return addMap.call(jsVectorMap, name, data);
    };
})(jsVectorMap.addMap);
</script>
<script src="modules/sec_geoip_map/themes/default/vendor/jsvectormap/maps/world.js"></script>

<script>

var lang={$LANG_JSON};
var mapLanguage='{$lang|lower}';

{literal}

$(function() {

    resize();

    // Mapa mundial (jsVectorMap, MIT): una región por cada código ISO 3166-1 alfa-2
    chart = new jsVectorMap({
        selector: "#chartdiv",
        map: "world",
        backgroundColor: "transparent",
        zoomButtons: true,
        zoomOnScroll: true,
        markers: [],
        regionStyle: {
            initial: { fill: none_color, stroke: "#e2c9b0", strokeWidth: 0.5, fillOpacity: 1 },
            hover:   { fillOpacity: 0.8, cursor: "pointer" }
        },
        markerStyle: {
            initial: { r: 5, fill: f2b_color, fillOpacity: 0.75, stroke: "none", strokeWidth: 0 },
            hover:   { fill: f2b_color, cursor: "default" }
        },
        onRegionTooltipShow: function(event, tooltip, code) {
            var text = countryName(code);
            if (f2b.hasOwnProperty(code)) text += ": " + f2b[code];
            tooltip.text(text);
        },
        // Clic
        onRegionClick: function(event, iso2) {
            if(blockState[iso2]==1) {
                setCountryColor(iso2, none_color);
                blockState[iso2]=-1;
                $.post( "index.php", { menu: "sec_geoip_map", rawmode: "yes", noneblock: iso2 }, function( data  ) {
                    console.log(data);
                });
            } else
            if(blockState[iso2]==-1) {
                setCountryColor(iso2, unblocked_color);
                blockState[iso2]=0;
                $.post( "index.php", { menu: "sec_geoip_map", rawmode: "yes", unblock: iso2 }, function( data  ) {
                    console.log(data);
                });
            } else {
                blockState[iso2]=1;
                setCountryColor(iso2, blocked_color);
                $.post( "index.php", { menu: "sec_geoip_map", rawmode: "yes", block: iso2 }, function( data  ) {
                    console.log(data);
                });
            }
        }
    });

    // Cada país comienza sin bloquear ni permitir; las listas de abajo lo ajustan
    Object.keys(chart.regions).forEach(function(iso) { blockState[iso] = -1; });

    addHomeButton();
    addMapLegend("blocked-legend", "🟡  " + lang.blockedLegend);

    $.get( "index.php?menu=sec_geoip_map&rawmode=yes&f2b=1", function( data ) {
        f2b = JSON.parse(data);
        var markers = [];
        Object.keys(f2b).forEach(function(iso) {
            var center = countryCenter(iso);
            if (center === null) return;
            var value = parseInt(f2b[iso], 10);
            markers.push({
                name:   countryName(iso) + ": " + value,
                coords: [center.lat, center.lng],
                style:  { initial: { r: Math.max(3, 3 * Math.log(Math.max(value, 1)) * Math.LN10 / 2) } }
            });
        });
        chart.addMarkers(markers);
    });

    $.get( "index.php?menu=sec_geoip_map&rawmode=yes&blocked=1", function( data ) {
        countries = data.split(",");
        for(var i=0; i < countries.length; i++) {
            if(/^[A-Z]{2}$/.test(countries[i])) {
                setCountryColor(countries[i], blocked_color);
                blockState[countries[i]]=1;
            }
        }
    });

    $.get( "index.php?menu=sec_geoip_map&rawmode=yes&pass=1", function( data ) {
        countries = data.split(",");
        for(var i=0; i < countries.length; i++) {
            if(/^[A-Z]{2}$/.test(countries[i])) {
                setCountryColor(countries[i], unblocked_color);
                blockState[countries[i]]=0;
            }
        }
    });

    $.when(
        $.ajax( "index.php?menu=sec_geoip_map&rawmode=yes&homecountry=1" ),
    ).done(function(data) {
        // fwconfig --homecountry responde "CC,IP" a partir de los datos locales de GeoIP; "ZZ" significa desconocido.
        // La marca de origen se coloca en el país: el navegador no hace consultas a terceros.
        ret = String(data).split(",");
        home     = /^[A-Z]{2}$/.test(ret[0]) && ret[0] != 'ZZ' ? ret[0] : '';

        function addHome(lat, lon) {
            if (isNaN(lat) || isNaN(lon)) return;
            homeLatitude  = lat;
            homeLongitude = lon;
            // ligeramente desplazado del centro del país: un marcador en el mismo punto que un círculo de fail2ban
            // se tomaría por un duplicado y se descartaría
            chart.addMarkers([{
                name:   lang["My Tlania"],
                coords: [lat + 0.001, lon],
                style:  { initial: { image: { url: "modules/sec_geoip_map/images/gota-tlania.png", offset: [0, -11] } } }
            }]);
        }
        function addHomeFromCountry() {
            if (home == '') return;
            var center = countryCenter(home);
            if (center === null) return;
            addHome(center.lat, center.lng);
        }

        addHomeFromCountry();
    });

    // consulta de ataques
    const interval = setInterval(function() {
        // método que se ejecuta;
        if (enableAnimations == 1) {
            $.get("index.php?menu=sec_geoip_map&rawmode=yes&getattacks=1",function(data) {
                if(data.length>0) {
                    for(i=0;i<data.length;i++) {
                       attack = data[i];
                       var countryname = countryName(attack.source);
                       atacar(attack.source,home,attack.hour,countryname);
                    }
                }
            });
        }
    }, 5000);

}); // end $(function)

{/literal}
</script>
{if $GEOIP_UNAVAILABLE ne ''}
<div class='geoip-unavailable' style='position:relative;z-index:2;margin:10px;padding:8px 12px;background:#fff3cd;color:#664d03;border:1px solid #ffecb5;border-radius:4px;'>{$GEOIP_UNAVAILABLE|escape:'html'}<br>{$GEOIP_KEY_HINT|escape:'html'} <a href="index.php?menu=sec_geoip_key" style='color:#664d03;font-weight:600;text-decoration:underline;'>{$GEOIP_KEY_LINK|escape:'html'}</a></div>
{/if}
<!-- El mapa y su fondo van dentro de un bloque en flujo con altura propia: la tarjeta del módulo
     (div.neo-module-content) es relativa y oculta lo que desborda, así que sin él medía 0 px (NUEVA-1) -->
<div class='tlania-geomap'>
<div class='stars'></div>
<div class='twinkling'></div>
<div id="chartdiv" class='chart' style='z-index:1;'></div>
</div><!-- tlania-geomap -->
