<?php
/*
Plugin Name: IAM Digital Services SAML SSO (old OneLogin)
Plugin URI: https://github.com/SAML-Toolkits/wordpress-saml
Description: SAML 2.0 single sign-on for WordPress and multisite. Users sign in with their identity provider account (Microsoft Entra ID, Okta, Google Workspace, AD FS, Keycloak or any other SAML 2.0 IdP), with its multi-factor authentication or passkeys. Accounts and roles are created and updated from the attributes the IdP sends, and Single Logout ends both sessions.
Author: IAM Digital Services SL & OneLogin, Inc.
Author URI: https://iamdigitalservices.com
Version: 3.8.0
Requires at least: 5.6
Requires PHP: 8.0
Text Domain: onelogin-saml-sso
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html
*/

// Make sure we don't expose any info if called directly
if ( !function_exists( 'add_action' ) ) {
	echo 'Hi there!  I\'m just a plugin, not much I can do when called directly.';
	exit;
}

// The bundled php-saml 4.6 and xmlseclibs 4 need PHP 8.0 or later.
if (version_compare(PHP_VERSION, '8.0.0', '<')) {
	add_action('admin_notices', function () {
		if (current_user_can('activate_plugins')) {
			echo '<div class="notice notice-error"><p>' . esc_html__('OneLogin SAML SSO needs PHP 8.0 or later. SAML single sign-on is disabled until PHP is upgraded.', 'onelogin-saml-sso') . '</p></div>';
		}
	});
	return;
}

// Allow cookie name overriding by defining following constants prior this point. Eg.: in wp-config.php.
if (false === defined('SAML_LOGIN_COOKIE' )) {
	define( 'SAML_LOGIN_COOKIE', 'saml_login');
}
if (false === defined('SAML_NAMEID_COOKIE')) {
	define( 'SAML_NAMEID_COOKIE', 'saml_nameid');
}
if (false === defined('SAML_SESSIONINDEX_COOKIE')) {
	define( 'SAML_SESSIONINDEX_COOKIE', 'saml_sessionindex');
}
if (false === defined('SAML_NAMEID_FORMAT_COOKIE')) {
	define( 'SAML_NAMEID_FORMAT_COOKIE', 'saml_nameid_format');
}
if (false === defined('SAML_NAMEID_NAME_QUALIFIER_COOKIE')) {
	define( 'SAML_NAMEID_NAME_QUALIFIER_COOKIE', 'saml_nameid_name_qualifier');
}
if (false === defined('SAML_NAMEID_SP_NAME_QUALIFIER_COOKIE')) {
	define( 'SAML_NAMEID_SP_NAME_QUALIFIER_COOKIE', 'saml_nameid_name_sp_qualifier');
}
if (false === defined('SAML_REQUEST_ID_COOKIE')) {
	define( 'SAML_REQUEST_ID_COOKIE', 'saml_request_id');
}

require_once plugin_dir_path(__FILE__)."php/functions.php";
require_once plugin_dir_path(__FILE__)."php/configuration.php";

// Table of processed assertion IDs (replay protection) and its hourly clean-up.
register_activation_hook(__FILE__, 'saml_activate');
register_deactivation_hook(__FILE__, 'saml_deactivate');
add_action('admin_init', 'saml_maybe_install');
add_action('admin_init', 'saml_schedule_assertion_purge');
add_action('onelogin_saml_purge_assertions', 'saml_purge_assertion_ids');

// Localization
add_action( 'init', 'saml_load_translations');

// add menu option for configuration
add_action('admin_menu', 'onelogin_saml_configuration');
add_action('admin_notices', 'onelogin_saml_security_notices');
add_action('admin_init', 'onelogin_saml_default_entity_id');

// Check if exists SAML Messages
add_action('init', 'saml_checker', 1);

// add menu option for multisite configuration
if (is_multisite()) {
	add_action('network_admin_menu', 'onelogin_saml_configuration_multisite');
	add_action('network_admin_edit_network_saml_global_settings', 'onelogin_saml_global_configuration_multisite_save');
	add_action('network_admin_edit_network_saml_settings', 'onelogin_saml_configuration_multisite_save');
	add_action('network_admin_edit_network_saml_injection', 'onelogin_saml_configuration_multisite_injection');
	add_action('network_admin_edit_network_saml_enabler', 'onelogin_saml_configuration_multisite_enabler');
}

// Sessions created before this time may still keep their logout data in cookies.
if (false === get_option('onelogin_saml_slo_data_since')) {
	add_option('onelogin_saml_slo_data_since', time());
}

if (!is_saml_enabled()) {
	return;
}

// Optionally refuse registrations through the WordPress form.
if (get_option('onelogin_saml_block_local_registration', false)) {
	add_filter('registration_errors', function ($errors) {
		$errors->add('onelogin_saml_registration_disabled', __('Registration is handled by single sign-on.', 'onelogin-saml-sso'));
		return $errors;
	});
	// Multisite signup form (wp-signup.php).
	add_filter('wpmu_validate_user_signup', function ($result) {
		$result['errors']->add('user_name', __('Registration is handled by single sign-on.', 'onelogin-saml-sso'));
		return $result;
	});
}

// "Prevent local login" refuses every password login, not only the wp-login.php form.
if (get_option('onelogin_saml_customize_action_prevent_local_login', false)) {
	add_filter('authenticate', 'saml_refuse_password_authentication', 100, 3);
	add_filter('wp_is_application_passwords_available', '__return_false');
}

$prevent_reset_password = get_option('onelogin_saml_customize_action_prevent_reset_password', false);
if ($prevent_reset_password) {
	add_filter ('allow_password_reset', 'disable_password_reset' );
	function disable_password_reset() { return false; }
} else {
	add_action('lost_password', 'saml_lostpassword', 1);
	add_action('retrieve_password', 'saml_lostpassword' , 1);
	add_action('password_reset', 'saml_lostpassword', 1);
}

$action = sanitize_key(isset($_REQUEST['action']) ? $_REQUEST['action'] : 'login');

// Handle SLO
if (isset($_COOKIE[SAML_LOGIN_COOKIE]) && get_option('onelogin_saml_slo')) {
	add_action('init', 'saml_slo', 1);
}

// Handle SSO
if (isset($_GET['saml_sso'])) {
	add_action('init', 'saml_sso', 1);
} else {
	$execute_sso = false;
	$is_wp_login_script = (strpos($_SERVER['SCRIPT_NAME'], 'wp-login.php') !== FALSE);
	$saml_actions = isset($_GET['saml_metadata']) || (strpos($_SERVER['SCRIPT_NAME'], 'alternative_acs.php') !== FALSE);

	// "loggedout", "normal" and the password-reset actions only mean something on wp-login.php.
	$logged_out_page = $is_wp_login_script && isset($_GET['loggedout']);
	$wp_login_page = $is_wp_login_script && $action == 'login' && !$logged_out_page;

	$want_to_local_login = $is_wp_login_script && (isset($_GET['normal']) || (isset($_POST['log']) && isset($_POST['pwd'])));
	$want_to_reset = $is_wp_login_script && ($action == 'lostpassword' || $action == 'rp' || $action == 'resetpass' || (isset($_GET['checkemail']) && $_GET['checkemail'] == 'confirm'));

	$local_wp_actions = $want_to_local_login || $want_to_reset;

	// plugin hooks into authenticator system
	if (!$local_wp_actions) {
		if ($wp_login_page) {
			$execute_sso = True;
		} else if (!$saml_actions && !$logged_out_page) {
			if (get_option('onelogin_saml_forcelogin')) {
				add_action('init', 'saml_sso', 1);
			}
		}
	} else if ($local_wp_actions) {
		$prevent_local_login = get_option('onelogin_saml_customize_action_prevent_local_login', false);

		if (($want_to_local_login && $prevent_local_login) || ($want_to_reset && $prevent_reset_password)) {		
			$execute_sso = True;
		}
	}


	$keep_local_login_form = get_option('onelogin_saml_keep_local_login', false);
	if ($execute_sso && !$keep_local_login_form) {
		add_action('init', 'saml_sso', 1);
	} else {
		add_filter('login_message', 'saml_custom_login_footer');
	}
}

if (get_option('onelogin_saml_forcelogin')) {
	add_action('admin_init', 'saml_block_anonymous_ajax', 1);
}

add_action('register_form', 'saml_user_register', 1);


function onelogin_enqueue_script() {
	wp_enqueue_script( 'onelogin-hide-login-form', plugins_url( 'assets/js/hide-login-form.js', __FILE__ ), array('jquery'), null, true );
}

if ((strpos($_SERVER['SCRIPT_NAME'], 'wp-login.php') !== FALSE) && $action == 'login' && !isset($_GET['normal'])) {
	if (!get_option('onelogin_saml_keep_local_login', false)) {
		add_action( 'login_enqueue_scripts', 'onelogin_enqueue_script', 10 );
	}
}
