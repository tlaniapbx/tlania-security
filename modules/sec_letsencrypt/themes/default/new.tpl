{if $CERTBOT_NOTICE ne ''}
<br/>
<div class="alert alert-danger">
{$CERTBOT_NOTICE}
</div>
{/if}
{if $NO_HOSTNAME_NOTICE ne ''}
<br/>
<div class="alert alert-warning">
{$NO_HOSTNAME_NOTICE}
</div>
{/if}

<div class="box-header well span5">

{if $valueemail eq ''}
    <h3>{$INSTALLNEW}</h3>
{else}
       <div id="varstat" class="alert alert-success" align="center">
           <strong>{$HASDATA}</strong>
       </div>
{/if}

<div class='row'>
<div class='col-md-6'>
    <label for="domain">{$DOMAIN}</label>
</div>
<div class='col-md-6'>
    <input type="text" placeholder="{$PH_DOMAIN|escape:'html'}" id="domain" name="domain" class="text ui-widget-content ui-corner-all form-control col-md-6" value="{$valuedomain}"/>
</div>
</div>
<br/>
<div class='row'>
<div class='col-md-6'>
    <label for="email">{$EMAIL}</label>
</div>
<div class='col-md-6'>
<input type="text" placeholder="{$PH_EMAIL|escape:'html'}" id="email" name="email" class="text ui-widget-content ui-corner-all form-control col-md-6" value="{$valueemail}"/>
</div>
</div>
{if $valueemail eq ''}
<br/>
<div class='row'>
<div class='col-md-6'>
    <label for="staging">{$STAGING}</label>
</div>
<div class='col-md-6'>
<input type="checkbox" name="staging" value="1" id="staging" />
</div>
</div>
{/if}
<br/>

{if $valueemail eq ''}
    <input name="btninstall" type="submit" id="btninstall" value="{$INSTALL}" class="btn btn-primary" />
{/if}

</div>

<div id="loading1"></div>
<div id="output"></div>

{if $valueemail ne ''}
    <div class="box-header well span5" data-original-title>
        <h3>{$RENEWCERT}</h3>
        <input name="btnrenew" id="btnrenew" type="submit" value="{$RENEW}" class="btn btn-primary" />
    </div>
{/if}

{* Asistente DNS-01 (acme-dns): solo guarda la configuración; no emite certificados *}
<div class="box-header well span5" id="acme-wizard-box">
<h3>{$ACME_TITLE}</h3>
<p>{$ACME_INTRO}</p>
{if $ACME_NOTICE ne ''}
<div class="alert alert-{$ACME_NOTICE_LEVEL}" id="acme-notice">{$ACME_NOTICE}</div>
{/if}

<div class="alert alert-info" id="acme-status">
    <strong>{$ACME_STATUS_TITLE}</strong>
    <ul>
        <li>{$DOMAIN}: {$ACME_STATUS.domain}</li>
        <li>{$ACME_SERVER_LABEL}: {$ACME_STATUS.server}</li>
        <li>{$ACME_ST_FULLDOMAIN}: {$ACME_STATUS.fulldomain}</li>
        <li>{$EMAIL}: {$ACME_STATUS.email}</li>
        <li>{$ACME_STAGING_LABEL}: {$ACME_STATUS.staging}</li>
        <li>{$ACME_ST_TELEGRAM}: {$ACME_STATUS.telegram}</li>
    </ul>
</div>

<form method="post" id="acme-wizard" action="?menu=sec_letsencrypt" autocomplete="off">
<h4>{$ACME_STEP1}</h4>
<div class='row'>
<div class='col-md-6'><label for="acme_domain">{$DOMAIN}</label></div>
<div class='col-md-6'><input type="text" id="acme_domain" name="acme_domain" class="form-control" placeholder="{$ACME_PH_DOMAIN}" value="{$acme_domain}"/></div>
</div>
<div class='row'>
<div class='col-md-6'>{$ACME_PBX_IP_LABEL}</div>
<div class='col-md-6'><code>{$ACME_PBX_IP}</code></div>
</div>
{if $ACME_A_RECORD ne ''}
<p>{$ACME_A_HELP} <code id="acme-a-record">{$ACME_A_RECORD}</code></p>
{/if}
<button type="submit" name="le_action" value="check_a" class="btn btn-default">{$ACME_CHECK_A}</button>

<h4>{$ACME_STEP2}</h4>
<div class='row'>
<div class='col-md-6'><label for="acme_server">{$ACME_SERVER_LABEL}</label></div>
<div class='col-md-6'><input type="text" id="acme_server" name="acme_server" class="form-control" placeholder="{$ACME_PH_SERVER}" value="{$acme_server}"/></div>
</div>
<div class='row'>
<div class='col-md-6'><label for="acme_replace">{$ACME_REPLACE}</label></div>
<div class='col-md-6'><input type="checkbox" id="acme_replace" name="acme_replace" value="1"/></div>
</div>
<button type="submit" name="le_action" value="register" class="btn btn-primary">{$ACME_REGISTER}</button>
<br/><br/>
<label for="acme_import">{$ACME_IMPORT_LABEL}</label>
<p><small>{$ACME_IMPORT_HELP}</small></p>
<textarea id="acme_import" name="acme_import" rows="4" class="form-control"></textarea>
<button type="submit" name="le_action" value="import" class="btn btn-default">{$ACME_IMPORT}</button>
{if $ACME_CNAME_RECORD ne ''}
<p>{$ACME_CNAME_HELP} <code id="acme-cname-record">{$ACME_CNAME_RECORD}</code></p>
{/if}
<button type="submit" name="le_action" value="check_cname" class="btn btn-default">{$ACME_CHECK_CNAME}</button>

<h4>{$ACME_STEP3}</h4>
<div class='row'>
<div class='col-md-6'><label for="acme_email">{$EMAIL}</label></div>
<div class='col-md-6'><input type="text" id="acme_email" name="acme_email" class="form-control" placeholder="{$PH_EMAIL|escape:'html'}" value="{$acme_email}"/></div>
</div>
<div class='row'>
<div class='col-md-6'><label for="acme_staging">{$ACME_STAGING_LABEL}</label></div>
<div class='col-md-6'><input type="checkbox" id="acme_staging" name="acme_staging" value="1"{if $acme_staging} checked="checked"{/if}/></div>
</div>
<div class='row'>
<div class='col-md-6'><label for="tg_token">{$ACME_TG_BOT_LABEL}</label></div>
<div class='col-md-6'><input type="password" id="tg_token" name="tg_token" class="form-control" autocomplete="new-password"{if $ACME_TG_CONFIGURED} placeholder="{$ACME_TG_KEEP}"{/if}/></div>
</div>
<div class='row'>
<div class='col-md-6'><label for="tg_chat">{$ACME_TG_CHAT}</label></div>
<div class='col-md-6'><input type="text" id="tg_chat" name="tg_chat" class="form-control" value="{$tg_chat}"/></div>
</div>
<br/>
<button type="submit" name="le_action" value="tg_test" class="btn btn-default">{$ACME_TG_TEST}</button>
<button type="submit" name="le_action" value="save" class="btn btn-primary">{$ACME_SAVE}</button>
</form>
</div>

<div class="box-header well span5" data-original-title>
    <h3>{$USAGE}:</h3>
        <ul class="list-group">
            <li class="list-group-item list-group-item-danger">{$STEP1}</li>
            <li class="list-group-item list-group-item-danger">{$STEP2}</li>
            <li class="list-group-item list-group-item-danger">{$STEP3}</li>
            <li class="list-group-item list-group-item-danger">{$STEP4}</li>
            <li class="list-group-item list-group-item-danger">{$STEP5}</li>
            <li class="list-group-item list-group-item-success">{$STEP6}</li>
            <li class="list-group-item list-group-item-warning">{$STEP7}</li>
            <li class="list-group-item list-group-item-success">{$STEP8}</li>
            <li class="list-group-item list-group-item-success">{$STEP9}</li>
            <li class="list-group-item list-group-item-success">{$STEP10}</li>
            <li class="list-group-item list-group-item-warning">{$STEP11}</li>
        </ul>
</div>
<span id="le-msg-incomplete" style="display:none">{$MSG_INCOMPLETE|escape:'html'}</span>
