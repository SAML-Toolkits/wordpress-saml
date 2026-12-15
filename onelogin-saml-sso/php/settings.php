<?php

// Make sure we don't expose any info if called directly
if (!function_exists('add_action')) {
    echo 'Hi there!  I\'m just a plugin, not much I can do when called directly.';
    exit;
}

require_once "_toolkit_loader.php";
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Utils;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$posible_nameidformat_values = array(
    'unspecified' => Constants::NAMEID_UNSPECIFIED,
    'emailAddress' => Constants::NAMEID_EMAIL_ADDRESS,
    'transient' => Constants::NAMEID_TRANSIENT,
    'persistent' => Constants::NAMEID_PERSISTENT,
    'entity' => Constants::NAMEID_ENTITY,
    'encrypted' => Constants::NAMEID_ENCRYPTED,
    'kerberos' => Constants::NAMEID_KERBEROS,
    'x509subjecname' => Constants::NAMEID_X509_SUBJECT_NAME,
    'windowsdomainqualifiedname' => Constants::NAMEID_WINDOWS_DOMAIN_QUALIFIED_NAME
);
$posible_requestedauthncontext_values = array(
    'unspecified' => Constants::AC_UNSPECIFIED,
    'password' => Constants::AC_PASSWORD,
    'passwordprotectedtransport' => "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
    'x509' => Constants::AC_X509,
    'smartcard' => Constants::AC_SMARTCARD,
    'kerberos' => Constants::AC_KERBEROS,
);


$opt['strict'] = get_option('onelogin_saml_advanced_settings_strict_mode', 'on');
$opt['debug'] = get_option('onelogin_saml_advanced_settings_debug', '');
$opt['sp_entity_id'] = get_option('onelogin_saml_advanced_settings_sp_entity_id', 'php-saml');

$opt['nameIdEncrypted'] = get_option('onelogin_saml_advanced_settings_nameid_encrypted', false);
$opt['authnRequestsSigned'] = get_option('onelogin_saml_advanced_settings_authn_request_signed', false);
$opt['logoutRequestSigned'] = get_option('onelogin_saml_advanced_settings_logout_request_signed', false);
$opt['logoutResponseSigned'] = get_option('onelogin_saml_advanced_settings_logout_response_signed', false);
$opt['wantMessagesSigned'] = get_option('onelogin_saml_advanced_settings_want_message_signed', false);
$opt['wantAssertionsSigned'] = get_option('onelogin_saml_advanced_settings_want_assertion_signed', false);
$opt['wantAssertionsEncrypted'] = get_option('onelogin_saml_advanced_settings_want_assertion_encrypted', false);
$opt['allowRepeatAttributeName'] = get_option('onelogin_saml_advanced_settings_allow_duplicated_attribute', false);
$opt['lowercaseUrlencoding'] = get_option('onelogin_saml_advanced_idp_lowercase_url_encoding', false);

$nameIDformat = get_option('onelogin_saml_advanced_nameidformat', 'unspecified');
$opt['NameIDFormat'] = $posible_nameidformat_values[$nameIDformat];


$requested_authncontext_values = get_option('onelogin_saml_advanced_requestedauthncontext', array());
if ((is_array($requested_authncontext_values) && empty(array_filter($requested_authncontext_values))) || empty($requested_authncontext_values)) {
    $opt['requestedAuthnContext'] = false;
} else {
    $opt['requestedAuthnContext'] = array();
    foreach ($requested_authncontext_values as $value) {
        if (isset($posible_requestedauthncontext_values[$value])) {
            $opt['requestedAuthnContext'][] = $posible_requestedauthncontext_values[$value];
        }
    }
}

$acs_endpoint = get_option('onelogin_saml_alternative_acs', false)
    ? plugins_url('alternative_acs.php', dirname(__FILE__))
    : add_query_arg([ 'saml_acs' => '' ], wp_login_url());

$settings = array(

    'strict' => $opt['strict'] == 'on' ? true : false,
    'debug' => $opt['debug'] == 'on' ? true : false,

    'sp' => array(
        'entityId' => (!empty($opt['sp_entity_id']) ? $opt['sp_entity_id'] : 'php-saml'),
        'assertionConsumerService' => array(
            'url' => $acs_endpoint
        ),
        'singleLogoutService' => array(
            'url' => add_query_arg([ 'saml_sls' => '' ], wp_login_url())
        ),
        'NameIDFormat' => $opt['NameIDFormat'],
        'x509cert' => get_option('onelogin_saml_advanced_settings_sp_x509cert'),
        'privateKey' => get_option('onelogin_saml_advanced_settings_sp_privatekey'),
    ),

    'idp' => array(
        'entityId' => get_option('onelogin_saml_idp_entityid'),
        'singleSignOnService' => array(
            'url' => get_option('onelogin_saml_idp_sso'),
        ),
        'singleLogoutService' => array(
            'url' => get_option('onelogin_saml_idp_slo'),
        ),
        'x509cert' => get_option('onelogin_saml_idp_x509cert'),
    ),

    'security' => array(
        'signMetadata' => false,
        'nameIdEncrypted' => $opt['nameIdEncrypted'] == 'on' ? true : false,
        'authnRequestsSigned' => $opt['authnRequestsSigned'] == 'on' ? true : false,
        'logoutRequestSigned' => $opt['logoutRequestSigned'] == 'on' ? true : false,
        'logoutResponseSigned' => $opt['logoutResponseSigned'] == 'on' ? true : false,
        'wantMessagesSigned' => $opt['wantMessagesSigned'] == 'on' ? true : false,
        'wantAssertionsSigned' => $opt['wantAssertionsSigned'] == 'on' ? true : false,
        'wantAssertionsEncrypted' => $opt['wantAssertionsEncrypted'] == 'on' ? true : false,
        'wantNameId' => false,
        'requestedAuthnContext' => $opt['requestedAuthnContext'],
        'relaxDestinationValidation' => true,
        'allowRepeatAttributeName' => $opt['allowRepeatAttributeName'] == 'on' ? true : false,
        'lowercaseUrlencoding' => $opt['lowercaseUrlencoding'] == 'on' ? true : false,
        // SHA-256 unless the administrator chose another algorithm.
        'signatureAlgorithm' => get_option('onelogin_saml_advanced_signaturealgorithm', XMLSecurityKey::RSA_SHA256) ?: XMLSecurityKey::RSA_SHA256,
        'digestAlgorithm' => get_option('onelogin_saml_advanced_digestalgorithm', XMLSecurityDSig::SHA256) ?: XMLSecurityDSig::SHA256,
        'rejectUnsolicitedResponsesWithInResponseTo' => (bool) get_option('onelogin_saml_advanced_reject_unsolicited', false),
        // php-saml 4.6 refuses RSA 1.5 key transport by default. The plugin keeps RSA 1.5
        // and AES-CBC/3DES accepted, as in 3.7.1, until the administrator turns them off.
        'allowRSA15KeyTransport' => (bool) get_option('onelogin_saml_advanced_accept_rsa15_key_transport', 'on'),
        'allowCBCEncryption' => (bool) get_option('onelogin_saml_advanced_accept_cbc_encryption', 'on'),
    )
);

$use_proxy_vars = get_option('onelogin_saml_advanced_settings_use_proxy_vars', false);
if ($use_proxy_vars) {
    Utils::setProxyVars(true);
}

$set_base_url = get_option('onelogin_saml_advanced_settings_set_baseurl');
if (!empty($set_base_url)) {
    Utils::setBaseURL($set_base_url);
}

if (empty($set_base_url)) {
    // Use the site URL for the Destination and Recipient checks (static values set here
    // take precedence in Utils::getRawHost(), getSelfProtocol() and getSelfPort()).
    $login_url_parts = wp_parse_url(wp_login_url());
    if (!empty($login_url_parts['host'])) {
        $scheme = isset($login_url_parts['scheme']) ? $login_url_parts['scheme'] : (is_ssl() ? 'https' : 'http');
        Utils::setSelfProtocol($scheme);
        Utils::setSelfHost($login_url_parts['host']);
        Utils::setSelfPort(isset($login_url_parts['port']) ? $login_url_parts['port'] : ($scheme === 'https' ? 443 : 80));
    }
}
