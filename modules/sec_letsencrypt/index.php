<?php
require_once "libs/paloSantoForm.class.php";

function _moduleContent(&$smarty, $module_name)
{
    //incluir archivos del módulo
    require_once "modules/$module_name/configs/default.conf.php";
    include_once "libs/paloSantoForm.class.php";

    load_language_module($module_name);

    //variables globales
    global $arrConf;
    global $arrConfModule;
    $arrConf = array_merge($arrConf,$arrConfModule);

    //ruta de las plantillas personalizadas
    $base_dir = dirname($_SERVER['SCRIPT_FILENAME']);
    $templates_dir = (isset($arrConf['templates_dir'])) ? $arrConf['templates_dir'] : 'themes';
    $local_templates_dir = "$base_dir/modules/$module_name/".$templates_dir.'/'.$arrConf['theme'];

    include_once "modules/$module_name/libs/letsencrypt.lib.php";
    include_once "modules/sec_ports/libs/paloSantoSecurityCsrf.lib.php";

    $httpHost = isset($_SERVER['HTTP_HOST']) ? $_SERVER['HTTP_HOST'] : '';
    if (isValidIP($httpHost)) {
        $smarty->assign("NO_HOSTNAME_NOTICE", _tr("Please be sure to access the Web UI via a valid name configured in your DNS. That would be the same domain you will pass to Let's Encrypt to validate the SSL certificate. You should not access the site via IP address."));
    } else {
        $smarty->assign("NO_HOSTNAME_NOTICE", "");
    }

    $sHostname = is_readable("/etc/hostname") ? trim(file_get_contents("/etc/hostname")) : '';
    // Un nombre de host corto ("tlania") no sirve para Let's Encrypt: campo vacío
    $smarty->assign("valuedomain", htmlspecialchars(le_prefill_domain($sHostname), ENT_QUOTES, 'UTF-8'));
    $smarty->assign("valueemail", "");

    // Sin ServerName en el vhost SSL: se agrega uno (certbot lo necesita). El
    // helper valida el nombre de host de nuevo.
    $sHostDomain = le_valid_domain($sHostname);
    if (!is_null($sHostDomain) && !le_has_server_name(le_ssl_vhost())) {
        le_run(array(LE_HELPER, 'ssl_certbot', 'insertservername', $sHostDomain));
    }

    // Comprueba si ya existe un certificado de letsencrypt
    $values = le_read_values();
    if ($values['email'] !== '' || $values['domain'] !== '') {
        $smarty->assign("valueemail", htmlspecialchars($values['email'], ENT_QUOTES, 'UTF-8'));
        $smarty->assign("valuedomain", htmlspecialchars($values['domain'], ENT_QUOTES, 'UTF-8'));
    }

    // certbot es solo una dependencia débil del paquete
    $smarty->assign("CERTBOT_NOTICE", le_certbot_installed() ? '' :
        htmlspecialchars(_tr(LE_NO_CERTBOT).'. '._tr("Install the certbot and python3-certbot-apache packages to request certificates."), ENT_QUOTES, 'UTF-8'));
    $smarty->assign("INSTALLNEW", _tr("Install New Certificate from Let's Encrypt"));
    $smarty->assign("INSTALL",    _tr("Install"));
    $smarty->assign("RENEW",      _tr("Renew"));
    $smarty->assign("MSG_INCOMPLETE", _tr("Please complete all fields"));
    $smarty->assign("PH_DOMAIN",  _tr("your.domain.com"));
    $smarty->assign("PH_EMAIL",   _tr("myemail@mycompany.com"));
    $smarty->assign("USAGE",      _tr("Usage"));
    $smarty->assign("RENEWCERT",  _tr("Renew Certificate"));
    $smarty->assign("HASDATA",    _tr("This is your actual account and domain configuration"));
    $smarty->assign("DOMAIN",     _tr("Domain"));
    $smarty->assign("EMAIL",      _tr("Email"));
    $smarty->assign("STAGING",    _tr("Staging Certificate(Use this for testing)"));
    $smarty->assign("STEP1",      _tr("1.- Create a Valid Domain by purchasing it with you preferred Vendor or get one from free DDNS service like No-Ip.org"));
    $smarty->assign("STEP2",      _tr("2.- Be sure that you domain is redirected to your PBX Service."));
    $smarty->assign("STEP3",      _tr("3.- Open the 443 and 80 ports in your firewall and redirect to your PBX."));
    $smarty->assign("STEP4",      _tr("4.- In the field DOMAIN enter the domain to obtain a valid certificate for (one domain)."));
    $smarty->assign("STEP5",      _tr("5.- In the field EMAIL enter your email to register your account."));
    $smarty->assign("STEP6",      _tr("6.- To renew your certificate press the Renew button."));
    $smarty->assign("STEP7",      _tr("7.- For test certificates enable the Staging checkbox."));
    $smarty->assign("STEP8",      _tr("8.- After the process finish, reload your window with the Domain name(make sure the DNS is set internally too)."));
    $smarty->assign("STEP9",      _tr("9.- You can enable the firewall rules again for ports 443 and 80."));
    $smarty->assign("STEP10",     _tr(" Enjoy. ;)"));
    $smarty->assign("STEP11",     _tr("<small>Visit <strong>https://letsencrypt.org</strong> to know more about free certification process their TOS and License Agreement, this is a basic GUI for the APACHE CERTBOT and is provided as is and without warranty.If you have any questions please provide it in the forum.Don't forget to Donate to the Let's Encrypt Project</small>"));

    $contenidoModulo = secCsrfDecorate($smarty->fetch("$local_templates_dir/new.tpl"));

    return $contenidoModulo;
}

/** ¿El encabezado Host es una dirección IP (opcionalmente con puerto)? */
function isValidIP($str) {
    $host = preg_replace('/:\d+$/D', '', (string)$str);
    return filter_var(trim($host, '[]'), FILTER_VALIDATE_IP) !== FALSE;
}
