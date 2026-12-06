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

    le_assign_acme_wizard($smarty);

    $contenidoModulo = secCsrfDecorate($smarty->fetch("$local_templates_dir/new.tpl"));

    return $contenidoModulo;
}

/** ¿El encabezado Host es una dirección IP (opcionalmente con puerto)? */
function isValidIP($str) {
    $host = preg_replace('/:\d+$/D', '', (string)$str);
    return filter_var(trim($host, '[]'), FILTER_VALIDATE_IP) !== FALSE;
}

/*
 * Asistente DNS-01 (acme-dns): 1) registro A del dominio a la IP de esta central, 2) cuenta de
 * acme-dns (alta o importación) y registro CNAME, 3) correo, prueba y Telegram. Solo guarda la
 * configuración en /etc/tlania/acme mediante el helper acme_config; nunca emite certificados.
 * La contraseña de acme-dns y el token de Telegram nunca vuelven al navegador.
 */
function le_assign_acme_wizard($smarty)
{
    $esc = function ($s) { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); };

    // Cada acción cambia el sistema o consulta el DNS: POST con el token de sesión
    $acmeAction = getParameter('le_action');
    $acmeAction = is_string($acmeAction) ? $acmeAction : NULL;
    $notice = NULL;
    $csrfError = secCsrfGuard(!is_null($acmeAction));
    if (!is_null($csrfError)) {
        $notice = array('level' => 'danger', 'text' => $csrfError);
        secCsrfDropRequest();
        $acmeAction = NULL;
    }

    $readStatus = function () {
        list($rc, $lines) = le_run(array(LE_HELPER, 'acme_config', 'status'));
        return le_acme_parse_status(($rc == 0) ? $lines : array());
    };
    $status = $readStatus();
    $pbxIp = isset($_SERVER['SERVER_ADDR']) && filter_var($_SERVER['SERVER_ADDR'], FILTER_VALIDATE_IP) !== FALSE
        ? $_SERVER['SERVER_ADDR'] : '';

    if (!is_null($acmeAction)) {
        $result = le_wizard_action($acmeAction, $_POST, $status, $pbxIp);
        if (!is_null($result)) {
            $messages = array(
                'bad_domain'        => _tr("Enter a valid domain name (for example pbx.yourcompany.com)."),
                'bad_server'        => _tr("Enter the address of the acme-dns server; it must start with https://."),
                'bad_email'         => _tr("Enter a valid email address."),
                'bad_import'        => _tr("The pasted account is not valid: it must be the JSON of the acme-dns registration with username, password, subdomain and fulldomain."),
                'bad_telegram'      => _tr("The Telegram data are not valid: check the bot token and the chat_id."),
                'a_ok'              => _tr("The domain points to this PBX:"),
                'a_other'           => _tr("The domain does not point to the IP of this PBX. It resolves to:"),
                'a_missing'         => _tr("The domain has no A record yet. Create it in your DNS and try again in a few minutes."),
                'registered'        => _tr("The acme-dns account was created. Create the CNAME record shown below."),
                'imported'          => _tr("The acme-dns account was imported. Create the CNAME record shown below."),
                'account_exists'    => _tr("There is already an acme-dns account for this domain. Check \"Replace the existing account\" to change it; the CNAME record will change too."),
                'register_failed'   => _tr("The acme-dns server could not create the account:"),
                'import_failed'     => _tr("The account could not be saved."),
                'no_account'        => _tr("Create or import the acme-dns account first."),
                'cname_ok'          => _tr("The CNAME record points to the acme-dns account."),
                'cname_other'       => _tr("The CNAME record points to another name:"),
                'cname_missing'     => _tr("The CNAME record does not exist yet. Create it in your DNS and try again in a few minutes."),
                'saved'             => _tr("The configuration was saved."),
                'save_failed'       => _tr("The configuration could not be saved:"),
                'tg_ok'             => _tr("The test message was sent to Telegram."),
                'tg_no_client'      => _tr("The test cannot be sent: the tlania-acme-client package (tlania-notify program) is not installed."),
                'tg_not_configured' => _tr("Telegram is not configured: enter the bot token and the chat_id."),
                'tg_failed'         => _tr("Telegram did not accept the message:"),
            );
            $text = $esc($messages[$result['msg']]);
            if ($result['arg'] !== '') $text .= ' <code>'.nl2br($esc($result['arg'])).'</code>';
            $notice = array('level' => $result['level'], 'text' => $text);
            $status = $readStatus();
        }
    }

    // Valores del formulario: lo que se acaba de enviar o lo guardado (nunca los secretos)
    $posted = !is_null($acmeAction);
    $field = function ($key, $saved) use ($posted) {
        return ($posted && isset($_POST[$key]) && is_string($_POST[$key])) ? trim($_POST[$key]) : $saved;
    };
    $domain = $field('acme_domain', $status['domain']);
    $smarty->assign('ACME_NOTICE', is_null($notice) ? '' : $notice['text']);
    $smarty->assign('ACME_NOTICE_LEVEL', is_null($notice) ? 'info' : $notice['level']);
    $smarty->assign('acme_domain', $esc($domain));
    $smarty->assign('acme_server', $esc($field('acme_server', $status['server'])));
    $smarty->assign('acme_email', $esc($field('acme_email', $status['email'])));
    $smarty->assign('acme_staging', $posted ? (isset($_POST['acme_staging']) && $_POST['acme_staging'] !== '') : $status['staging']);
    $smarty->assign('tg_chat', $esc($field('tg_chat', $status['chat_id'])));
    $smarty->assign('ACME_HAS_ACCOUNT', $status['account']);
    $smarty->assign('ACME_TG_CONFIGURED', $status['telegram']);
    $smarty->assign('ACME_PBX_IP', $esc($pbxIp));
    $smarty->assign('ACME_A_RECORD', $esc(le_acme_a_record($domain, $pbxIp)));
    $smarty->assign('ACME_CNAME_RECORD', $esc(le_acme_cname_record($status['domain'], $status['fulldomain'])));
    $smarty->assign('ACME_STATUS', array(
        'domain'     => $esc($status['domain']),
        'server'     => $esc($status['server']),
        'fulldomain' => $esc($status['fulldomain']),
        'email'      => $esc($status['email']),
        'staging'    => $status['staging'] ? _tr("Yes") : _tr("No"),
        'telegram'   => $status['telegram'] ? _tr("configured") : _tr("not configured"),
    ));

    foreach (array(
        'ACME_TITLE'         => _tr("Configure certificate validation by DNS (DNS-01 with acme-dns)"),
        'ACME_INTRO'         => _tr("This wizard only saves the configuration; it does not request certificates. It works even if you reached this page by IP address."),
        'ACME_STEP1'         => _tr("Step 1. Domain and IP"),
        'ACME_STEP2'         => _tr("Step 2. acme-dns and CNAME"),
        'ACME_STEP3'         => _tr("Step 3. Email, test certificate and Telegram"),
        'ACME_PBX_IP_LABEL'  => _tr("IP of this PBX"),
        'ACME_A_HELP'        => _tr("Create this record in the DNS of your domain:"),
        'ACME_CHECK_A'       => _tr("Check A record"),
        'ACME_SERVER_LABEL'  => _tr("acme-dns server"),
        'ACME_REGISTER'      => _tr("Generate CNAME"),
        'ACME_REPLACE'       => _tr("Replace the existing account"),
        'ACME_IMPORT_LABEL'  => _tr("Import existing account"),
        'ACME_IMPORT_HELP'   => _tr("Paste the JSON of the acme-dns registration (username, password, subdomain, fulldomain)."),
        'ACME_IMPORT'        => _tr("Import account"),
        'ACME_CNAME_HELP'    => _tr("Create this record in the DNS of your domain:"),
        'ACME_CHECK_CNAME'   => _tr("Check CNAME"),
        'ACME_STAGING_LABEL' => _tr("Test certificate (staging)"),
        'ACME_TG_BOT_LABEL'      => _tr("Telegram bot token"),
        'ACME_TG_CHAT'       => _tr("Telegram chat_id"),
        'ACME_TG_KEEP'       => _tr("configured; leave it empty to keep it"),
        'ACME_TG_TEST'       => _tr("Test Telegram"),
        'ACME_SAVE'          => _tr("Save configuration"),
        'ACME_STATUS_TITLE'  => _tr("Saved configuration"),
        'ACME_ST_FULLDOMAIN' => _tr("acme-dns account (fulldomain)"),
        'ACME_ST_TELEGRAM'   => _tr("Telegram notices"),
        'ACME_PH_DOMAIN'     => _tr("pbx.yourcompany.com"),
        'ACME_PH_SERVER'     => _tr("https://auth.yourprovider.com"),
    ) as $k => $v) {
        $smarty->assign($k, $esc($v));
    }
}
