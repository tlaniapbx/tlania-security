```
  ___               _          _ 
 |_ _|___ ___  __ _| |__   ___| |
  | |/ __/ __|/ _` | '_ \ / _ \ |
  | |\__ \__ \ (_| | |_) |  __/ |
 |___|___/___/\__,_|_.__/ \___|_|
```

Tlania es una distribución y una interfaz gráfica de código abierto para sistemas de comunicaciones unificadas, basada en [Issabel](https://www.issabel.org/ "Sitio de Issabel").

Usa como núcleo el software de PBX de código abierto [Asterisk©](http://www.asterisk.org/ "Página de Asterisk").

Security
----

Módulos de seguridad de Tlania: cortafuegos (reglas, puertos, lista blanca y filtrado por
país), fail2ban, auditoría de accesos, claves débiles, port knocking y certificados de
Let's Encrypt.

Modernización (rama `modernization`)
----

Este fork porta el módulo a **AlmaLinux 10 + PHP 8.5 (Remi) + MariaDB 11.8 + Asterisk 24**,
junto con los forks `framework`, `firstboot`, `config_helpers`, `tlaniaPBX`, `pbx`, `system`,
`my_extension`, `reports`, `portknock` y `packetbl`.

- **Cortafuegos nftables:** el modelo de reglas de `iptables.db` se conserva; solo cambia el
  backend. `fwconfig --load` genera la tabla `inet tlania` (IPv4 e IPv6) y la carga de forma
  atómica con `nft -f`; `tlania-firewall.service` la restaura al arrancar. No se usan
  `iptables-services`, `nftables.service` ni firewalld; si firewalld está activo solo se carga
  la ruta de bloqueo de fail2ban y se avisa. Orden de entrada: lista blanca, bloqueos de
  fail2ban (cortan también los flujos ya establecidos), conexiones establecidas, geoip y las
  reglas del usuario.
- **Empaquetado:** sin `iptables-services`, `ipset-service`, `xtables-addons`, chkconfig/SysV
  ni copias en `/tmp` como root; el RPM solo es dueño de sus archivos y al desinstalarse borra
  la tabla `inet tlania`. Requiere `tlania-reports`. `certbot` y `python3-certbot-apache` son
  opcionales (Recommends): en AlmaLinux 10.2 el certbot de EPEL no se puede instalar y la
  página de Let's Encrypt avisa que no está instalado. `tlania-portknock` también es opcional.
- **GeoIP:** `xt_geoip` no existe en EL10; los países se cargan como conjuntos nft desde el CSV
  GeoLite2-Country en `/usr/share/GeoIP/GeoLite2-Country-CSV`. Sin esos datos las reglas por
  país se omiten con un aviso y el resto del cortafuegos carga.
- **fail2ban:** acción propia `nftables-tlania` que agrega las direcciones a los conjuntos
  `f2b_v4`/`f2b_v6` con tiempo de expiración; los bloqueos sobreviven a una recarga del
  cortafuegos. `jail.d` queda en manos de root y la interfaz escribe las jaulas a través del
  ayudante `fb_client` con valores validados.
- **PHP 8.5:** todas las páginas y ayudantes corren sin avisos con E_ALL (orden de argumentos
  de `implode`, constructores PHP4, interpolación `${}`).
- **Asterisk 24 / PJSIP:** la auditoría de claves débiles incluye dispositivos PJSIP, los
  puertos por omisión incluyen SIP TCP/TLS de PJSIP, la jaula `asterisk` reconoce el log de
  seguridad de Asterisk 24 y la opción de SIP anónimo (solo chan_sip) aparece como "no
  aplicable" en sistemas solo PJSIP.
- **Seguridad:** los ayudantes root aceptan solo argumentos validados, sin cadenas de shell y
  con SQL preparado; el usuario `asterisk` ya no puede hacer que fail2ban, certbot, el vhost SSL de
  Apache o `jail.d` ejecuten comandos o lean archivos de root, y las entradas web no llegan sin
  escapar a un shell. `tlania-portknock-validate` rechaza a un usuario cuyo `md5_password`
  está vacío o no es un MD5 hexadecimal (el framework lo guarda solo para usuarios de port
  knocking; los demás usan `password_hash` con sal).
- **CSRF:** toda acción que cambia estado en los módulos `sec_*` (reglas, activar/desactivar
  el cortafuegos, puertos, lista blanca, bloqueo por país, fail2ban, claves, port knocking,
  ajustes avanzados y Let's Encrypt) exige un POST con el token de la sesión, en el campo
  `sec_csrf` o en la cabecera `X-CSRF-Token`; sin él responde 403 y no cambia nada. El
  ayudante común es `modules/sec_ports/libs/paloSantoSecurityCsrf.lib.php`: agrega el campo a
  los formularios POST de cada página y la cabecera a sus peticiones AJAX de jQuery.

**Pruebas:** `php tests/<nombre>_test.php` (por ejemplo `php tests/fw_nft_test.php`) para cada
archivo `tests/*_test.php`, y `bash tests/packaging_test.sh`. La capa de docker
`securitymodule` (con `compose.security.yaml`, que agrega `NET_ADMIN`) instala este RPM y el de
`portknock` sobre la imagen de `reports` para probarlo en vivo.

Paquete Debian (rama `debian13`)
----

En Debian 13 el módulo se publica como el paquete `tlania-security` (`all`, versión `5.0.0.21`,
que continúa la numeración del RPM 5.0.0-20). El directorio `debian/` vive junto al código
(formato `3.0 (native)`).

- **Menús y bases de datos:** el paquete instala `/usr/share/tlania/module_installer/tlania-security/`
  (`menu.xml`, `module.conf`, `setup/db`, `setup/installer.php`) y el activador de dpkg de
  `tlania-framework` hace el resto: menús, bases (`iptables.db`, `countries.db`) e
  `installer.php` como `asterisk` en cada aplicación (`installer=always`). Al quitar el paquete
  se borran los menús; las bases solo se borran con `purge` (también `attacks.db`).
- **Unidades:** `dh_installsystemd` habilita `tlania-firewall.service` y
  `tlania-portknock.service` sin iniciarlas (como el RPM: el cortafuegos se carga en el siguiente
  arranque o cuando el administrador lo activa). `fail2ban.service` lo habilita su propio paquete.
- **fail2ban:** `action.d` y `filter.d` son conffiles; `/etc/fail2ban/jail.d/tlania.conf` lo
  gestiona ucf (lo edita `fb_client`, así que no puede ser un conffile de dpkg). El `postinst`
  deja `jail.d` como root 0755 y pone en cuarentena (`*.quarantine`) toda entrada que no sea de
  root o sea escribible por otros.
- **Actualización y retirada:** una actualización recarga el cortafuegos activo (`fwconfig --load`,
  sin hueco), migra el archivo de jails y reinicia fail2ban; `remove` detiene los listeners de
  port knocking y borra la tabla `inet tlania`; una actualización nunca la borra.
- **cron:** `/etc/cron.d/tlania-portknock` (sin punto en el nombre, cron ignora esos archivos),
  `/etc/cron.daily/renewssl` y `/etc/cron.daily/purgeattacks`.

Construcción e instalación (necesita los paquetes de Tlania de los que depende):

    sudo apt-get build-dep ./
    dpkg-buildpackage -us -uc -b
    sudo apt-get install ../tlania-security_5.0.0.21_all.deb

**Pruebas de empaquetado:** `TLANIA_DEB_DIR=.. bash tests/packaging_test.sh` (campos de control,
contenido, conffiles, plantilla ucf y scripts del mantenedor del `.deb`, más el bloque de
cuarentena de `jail.d` ejecutado sobre un directorio sembrado) y `php tests/spec_setup_modules_test.php`
(lista de módulos del `.deb`). `tests/deb_lifecycle_test.sh` recorre instalación, actualización,
retirada y purga en un contenedor `tlania/base:deb13` con systemd y nftables.

License
----

GPLv2 or Later

>This program is free software; you can redistribute it and/or
>modify it under the terms of the GNU General Public License
>as published by the Free Software Foundation; either version 2
>of the License, or (at your option) any later version.

>This program is distributed in the hope that it will be useful,
>but WITHOUT ANY WARRANTY; without even the implied warranty of
>MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
>GNU General Public License for more details.

>You should have received a copy of the GNU General Public License
>along with this program; if not, write to the Free Software
>Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

### jQuery 3 (noviembre 2026)

Requiere `tlania-framework >= 5.0.0-11` (jQuery 3.7.1, jQuery UI 1.14.2). Se reemplazó jquery.ibutton por un interruptor on/off propio compatible con jQuery 3 y se modernizó el código jQuery de los módulos (Chosen y DataTables de sec_rules parchados). La copia de toastr de sec_rules usa `.on()` en lugar de `.hover()`/`.click()`, sin avisos de jquery-migrate.
- Claves débiles: guardar una clave ya no falla cuando hay troncales PJSIP (el id se compara como texto en MariaDB).
- fail2ban: el helper `tlania-f2b-nft` corre sin el opcache de CLI; con SELinux, PHP moría y ningún baneo llegaba a nftables.
- Firewall: una regla nueva queda antes del rechazo general de su cadena; antes quedaba después y no tenía efecto hasta reordenarla.
- portknock: `tlania-portknock-validate` y `-cleanup` (root) ya no abren `acl.db` ni `iptables.db` (son de `asterisk`): las consultas corren en un proceso hijo como `asterisk`.
- Firewall: al actualizar se agregan los puertos SIP-TCP 5060 y SIP-TLS 5061 con sus reglas de aceptación (antes solo los tenían las instalaciones nuevas).
- Ajustes avanzados: si falla un paso del cambio de contraseña de la base de tlaniaPBX, se deshacen los anteriores (antes MariaDB y los archivos de configuración podían quedar con contraseñas distintas).

Créditos y licencia
----

Tlania está basada en [Issabel](https://www.issabel.org/) y es software de código abierto. Este repositorio conserva las licencias y los avisos de copyright del software original (ver el archivo `LICENSE`, la etiqueta `License` del paquete y las cabeceras de cada archivo).

La modernización de esta versión (AlmaLinux 10, PHP 8.5, Asterisk 24 y MariaDB 11.8) fue realizada por **Evert Daniel Romero Garrido** ([taniapbx@gmail.com](mailto:taniapbx@gmail.com)).
