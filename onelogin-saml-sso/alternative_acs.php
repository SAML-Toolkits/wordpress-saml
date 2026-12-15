<?php
// Locate wp-load.php upwards from the plugin folder, so custom WP_CONTENT_DIR layouts work.
$onelogin_saml_dir = __DIR__;
$onelogin_saml_wp_load = null;
for ($i = 0; $i < 8; $i++) {
    $onelogin_saml_dir = dirname($onelogin_saml_dir);
    if (file_exists($onelogin_saml_dir . '/wp-load.php')) {
        $onelogin_saml_wp_load = $onelogin_saml_dir . '/wp-load.php';
        break;
    }
}
if ($onelogin_saml_wp_load === null) {
    http_response_code(500);
    exit('WordPress not found');
}

require_once $onelogin_saml_wp_load;
if (!function_exists('saml_checker')) {
    // WordPress did not load the plugin (not active on this site, nor loaded as a must-use plugin).
    wp_safe_redirect(home_url());
    exit();
}
require_once plugin_dir_path(__FILE__) . 'php/functions.php';
require_once plugin_dir_path(__FILE__) . 'php/configuration.php';

if (saml_acs() === true) {
    // SAML is disabled for this request (CLI, cron, AJAX or the onelogin_disable_saml_sso filter).
    wp_safe_redirect(home_url());
    exit();
}
