<?php

// Make sure we don't expose any info if called directly
if ( !function_exists( 'add_action' ) ) {
	echo 'Hi there!  I\'m just a plugin, not much I can do when called directly.';
	exit;
}

use OneLogin\Saml2\Auth;
use OneLogin\Saml2\Settings;

require_once "compatibility.php";

function saml_checker() {
	if (isset($_GET['saml_acs'])) {
		if (empty($_POST['SAMLResponse'])) {
			echo "That ACS endpoint expects a SAMLResponse value sent using HTTP-POST binding. Nothing was found";
			exit();
		}
		saml_acs();
	} else if (isset($_GET['saml_sls'])) {
		if (empty($_GET['SAMLRequest']) && empty($_GET['SAMLResponse'])) {
			/* processSLO() throws an uncaught OneLogin\Saml2\Error when neither message is present. */
			status_header(400);
			echo "That SLS endpoint expects a SAMLRequest or SAMLResponse value sent using HTTP-Redirect binding. Nothing was found";
			exit();
		}
		saml_sls();
	} else if (isset($_GET['saml_metadata'])) {
		saml_metadata();
	} else if (isset($_GET['saml_validate_config'])) {
		saml_validate_config();
	}
}

function may_disable_saml() {
	if ((defined('WP_CLI') && WP_CLI) ||
	    (function_exists('wp_doing_cron') && wp_doing_cron()) ||
            (function_exists('wp_doing_ajax') && wp_doing_ajax())
	) {
		return true;
	}
	if (apply_filters('onelogin_disable_saml_sso', false)) {
		return true;
	}

	return false;
}

/**
 * With "Force SAML login" on, anonymous admin-ajax requests are refused
 * unless their action is allow-listed with the onelogin_saml_public_ajax_actions filter.
 */
function saml_block_anonymous_ajax() {
	if (!wp_doing_ajax() || is_user_logged_in()) {
		return;
	}
	if (apply_filters('onelogin_disable_saml_sso', false)) {
		return;
	}
	$action = isset($_REQUEST['action']) && is_string($_REQUEST['action']) ? sanitize_key(wp_unslash($_REQUEST['action'])) : '';
	if ($action === '' && isset($_GET['wc-ajax']) && is_string($_GET['wc-ajax'])) {
		$action = sanitize_key(wp_unslash($_GET['wc-ajax']));
	}
	$allowed = (array) apply_filters('onelogin_saml_public_ajax_actions', array());
	if (in_array($action, $allowed, true)) {
		return;
	}
	wp_send_json_error(array('message' => __('Authentication required.', 'onelogin-saml-sso')), 401);
}

/**
 * The URL a RelayState points to. A wp-login.php URL carrying redirect_to yields that
 * parameter (decoded once, by parse_str); without a usable one, the home page.
 */
function saml_relaystate_target($relayState)
{
	if (strpos($relayState, 'redirect_to') === false) {
		return $relayState;
	}
	$query = wp_parse_url($relayState, PHP_URL_QUERY);
	$parameters = array();
	if (is_string($query)) {
		parse_str($query, $parameters); // parse_str already URL-decodes
	}
	return (!empty($parameters['redirect_to']) && is_string($parameters['redirect_to'])) ? $parameters['redirect_to'] : home_url();
}

function redirect_to_relaystate_if_trusted($url) {
	$trusted = false;
	$trustedDomainsOpt = get_option('onelogin_saml_trusted_url_domains', "");
	$trustedDomains = array_filter(array_map('strtolower', preg_split('/[\s,]+/', (string) $trustedDomainsOpt)), 'strlen');
	$trusted = !empty($trustedDomains) && checkIsExternalURLAllowed($url, $trustedDomains);

	if (!$trusted) {
		$url = wp_validate_redirect($url, home_url());
	}

	wp_redirect($url);
	exit();
}

function checkIsExternalURLAllowed($url, $trustedSites = [])
{
	if (!is_string($url) || $url === '') {
		return false;
	}

	// If seems Relative URL, convert into absolute and validate it
	if ($url[0] === '/') {
		$url = WP_Http::make_absolute_url($url, home_url());
	}

	if (!wp_http_validate_url($url)) {
		return false;
	}

	$components = parse_url($url);
	$hostname = strtolower($components['host']);

	// check for userinfo
	if ((isset($components['user'])
		&& strpos($components['user'], '\\') !== false)
		|| (isset($components['pass'])
		&& strpos($components['pass'], '\\') !== false)
	) {
		return false;
	}

	// allow URLs with standard ports specified (non-standard ports must then be allowed explicitly)
	if (
		isset($components['port'])
		&& (($components['scheme'] === 'http'
		&& $components['port'] !== 80)
		|| ($components['scheme'] === 'https'
		&& $components['port'] !== 443))
	) {
		return in_array($hostname.':'.$components['port'], $trustedSites, true);
	}

	if (in_array($hostname, $trustedSites, true)) {
		return true;
	}

	return false;
}

function saml_custom_login_footer() {
	if (!function_exists('is_plugin_active')) {
		include_once ABSPATH . 'wp-admin/includes/plugin.php';
	}
	
	$saml_login_message = get_option('onelogin_saml_customize_links_saml_login');
	if (empty($saml_login_message)) {
		$saml_login_message = "SAML Login";
	}

	$login_page = 'wp-login.php';
	if (is_plugin_active('wps-hide-login/wps-hide-login.php')) {
		$login_page = str_replace( 'wp-login.php', get_site_option( 'whl_page', 'login' ), $login_page ) . '/';
	}
	
	$redirect_to = (isset($_GET['redirect_to']) && is_string($_GET['redirect_to'])) ? '&redirect_to='.rawurlencode(wp_unslash($_GET['redirect_to'])) : '';
	echo '<div style="font-size: 110%;padding:8px;background: #fff;text-align: center;"><a href="'.esc_url( get_site_url().'/'.$login_page.'?saml_sso'.$redirect_to) .'">'.esc_html($saml_login_message).'</a></div>';
}

function saml_load_translations() {
	$domain = 'onelogin-saml-sso';
	$mo_file = plugin_dir_path(dirname(__FILE__)) . 'lang/'.get_locale() . '/' . $domain  . '.mo';

	load_textdomain($domain, $mo_file ); 
	load_plugin_textdomain($domain, false, dirname( plugin_basename( __FILE__ ) ) . '/lang/'. get_locale() . '/' );
}

function saml_lostpassword() {
	$target = get_option('onelogin_saml_customize_links_lost_password');
	if (!empty($target)) {
		wp_redirect($target);
		exit;
	}
}

function saml_user_register() {
	$target = get_option('onelogin_saml_customize_links_user_registration');
	if (!empty($target)) {
		wp_redirect($target);
		exit;
	}
}

function saml_sso() {
	// AJAX endpoints outside admin-ajax.php (for example ?wc-ajax=) under force login.
	if (get_option('onelogin_saml_forcelogin') && function_exists('wp_doing_ajax') && wp_doing_ajax() && !is_user_logged_in()) {
		saml_block_anonymous_ajax();
	}
	if (may_disable_saml()) {
		return true;
	}

	if (is_user_logged_in()) {
		$target = $_GET["target"] ?? $_GET['redirect_to'] ?? '';
		// Only the SSO endpoint and the login page redirect a signed-in user; other requests, logout included, go on.
		$login_request = isset($_GET['saml_sso']) || (strpos($_SERVER['SCRIPT_NAME'], 'wp-login.php') !== false && (!isset($_REQUEST['action']) || $_REQUEST['action'] === 'login'));
		if (!empty($target) && is_string($target) && $login_request) {
			redirect_to_relaystate_if_trusted($target);
		}
		return true;
	}
	$auth = initialize_saml();
	if ($auth == false) {
		wp_redirect(home_url());
		exit();
	}

	$return_to = null;
	if (isset($_GET['target']) && is_string($_GET['target'])) {
		$return_to = $_GET['target'];
	} else if (isset($_GET['redirect_to']) && is_string($_GET['redirect_to'])) {
		$return_to = $_GET['redirect_to'];
	} else if (isset($_SERVER['REQUEST_URI']) && !isset($_GET['saml_sso'])) {
		$return_to = sanitize_text_field($_SERVER['REQUEST_URI']);
	}

	// Remember the AuthnRequest ID in this browser so the ACS can check InResponseTo.
	$sso_url = $auth->login($return_to, array(), false, false, true);
	saml_set_request_id_cookie($auth->getLastRequestID(), time() + 10 * MINUTE_IN_SECONDS);
	wp_redirect($sso_url);
	exit();
}

function saml_set_request_id_cookie($value, $expires)
{
	$secure = is_ssl();
	setcookie(SAML_REQUEST_ID_COOKIE, (string) $value, array(
		'expires' => $expires,
		'path' => SITECOOKIEPATH,
		'domain' => COOKIE_DOMAIN,
		'secure' => $secure,
		'httponly' => true,
		// The IdP posts the response cross-site; SameSite=None requires Secure.
		'samesite' => $secure ? 'None' : 'Lax',
	));
}

function saml_slo() {
	if (may_disable_saml()) {
		return true;
	}

	$slo = get_option('onelogin_saml_slo');

	if (isset($_GET['action']) && $_GET['action']  == 'logout') {
		// Only start SAML SLO for wp-login.php logouts that carry WordPress's nonce.
		// Without it, return and let wp-login.php ask the user to confirm.
		if (strpos($_SERVER['SCRIPT_NAME'], 'wp-login.php') === false) {
			return false;
		}
		$nonce = isset($_REQUEST['_wpnonce']) ? sanitize_text_field(wp_unslash($_REQUEST['_wpnonce'])) : '';
		if (!wp_verify_nonce($nonce, 'log-out')) {
			return false;
		}

		if (!$slo) {
			wp_logout();
			return false;
		} else {
			$nameId = null;
			$sessionIndex = null;
			$nameIdFormat = null;
			$nameIdNameQualifier = null;
			$nameIdSPNameQualifier = null;

			$slo_data = saml_get_session_slo_data();
			if (!empty($slo_data)) {
				$nameId = $slo_data['nameId'];
				$sessionIndex = $slo_data['sessionIndex'];
				$nameIdFormat = $slo_data['nameIdFormat'];
				$nameIdNameQualifier = $slo_data['nameIdNameQualifier'];
				$nameIdSPNameQualifier = $slo_data['nameIdSPNameQualifier'];
			} else if (saml_session_predates_slo_data()) {
				// Sessions created before 3.8.0 kept these in cookies. Remove in 3.9.
				if (isset($_COOKIE[SAML_NAMEID_COOKIE])) {
					$nameId = sanitize_text_field($_COOKIE[SAML_NAMEID_COOKIE]);
				}
				if (isset($_COOKIE[SAML_SESSIONINDEX_COOKIE])) {
					$sessionIndex = sanitize_text_field($_COOKIE[SAML_SESSIONINDEX_COOKIE]);
				}
				if (isset($_COOKIE[SAML_NAMEID_FORMAT_COOKIE])) {
					$nameIdFormat = sanitize_text_field($_COOKIE[SAML_NAMEID_FORMAT_COOKIE]);
				}
				if (isset($_COOKIE[SAML_NAMEID_NAME_QUALIFIER_COOKIE])) {
					$nameIdNameQualifier = sanitize_text_field($_COOKIE[SAML_NAMEID_NAME_QUALIFIER_COOKIE]);
				}
				if (isset($_COOKIE[SAML_NAMEID_SP_NAME_QUALIFIER_COOKIE])) {
					$nameIdSPNameQualifier = sanitize_text_field($_COOKIE[SAML_NAMEID_SP_NAME_QUALIFIER_COOKIE]);
				}
			}

			$auth = initialize_saml();
			if ($auth == false) {
				wp_redirect(home_url());
				exit();
			}
			
			// End the WordPress session now: it must not depend on the IdP answering.
			$slo_url = $auth->logout(home_url(), array(), $nameId, $sessionIndex, true, $nameIdFormat, $nameIdNameQualifier, $nameIdSPNameQualifier);
			saml_local_logout();
			wp_redirect($slo_url);
			exit();
		}
	}
}

function saml_role_order_get($role) {
	static $role_defaults = array(
		'administrator' => 1,
		'editor'        => 2,
		'author'        => 3,
		'contributor'   => 4,
		'subscriber'    => 5);
	$rv = get_option(sanitize_key('onelogin_saml_role_order_'.$role));
	if (empty($rv))
		if (isset($role_defaults[$role])) {
			return $role_defaults[$role];
		} else {
			return PHP_INT_MAX;
		}
	else {
		return (int)$rv;
	}
}

function saml_role_order_compare($role1, $role2) {
	$r1 = saml_role_order_get($role1);
	$r2 = saml_role_order_get($role2);
	if ($r1 > $r2)
		return 1;
	else if ($r1 < $r2)
		return -1;
	else return 0;
}

/**
 * With "Prevent local login" on, refuse every password login: wp-login.php,
 * XML-RPC, application passwords and third-party login forms.
 * Break-glass: define('ONELOGIN_SAML_ALLOW_LOCAL_LOGIN', true); in wp-config.php.
 */
function saml_refuse_password_authentication($user, $username, $password)
{
	if (defined('ONELOGIN_SAML_ALLOW_LOCAL_LOGIN') && ONELOGIN_SAML_ALLOW_LOCAL_LOGIN) {
		return $user;
	}
	if ($password === '' || $password === null) {
		return $user;
	}
	if (apply_filters('onelogin_saml_allow_local_login', false, $user, $username)) {
		return $user;
	}
	return new WP_Error('onelogin_saml_local_login_disabled', __('Local login is disabled. Use SAML single sign-on.', 'onelogin-saml-sso'));
}

/** The SAML logout data stored with the current WordPress session at login. */
function saml_get_session_slo_data()
{
	if (!is_user_logged_in()) {
		return array();
	}
	$token = wp_get_session_token();
	$session = $token ? WP_Session_Tokens::get_instance(get_current_user_id())->get($token) : null;
	return (is_array($session) && isset($session['onelogin_saml'])) ? $session['onelogin_saml'] : array();
}

/** Whether the current session was created before the logout data moved to the server. */
function saml_session_predates_slo_data()
{
	$since = (int) get_option('onelogin_saml_slo_data_since', 0);
	$token = is_user_logged_in() ? wp_get_session_token() : '';
	$session = $token ? WP_Session_Tokens::get_instance(get_current_user_id())->get($token) : null;
	return $since > 0 && is_array($session) && isset($session['login']) && (int) $session['login'] < $since;
}

function saml_log_exception($context, $e)
{
	if (defined('WP_DEBUG_LOG') && WP_DEBUG_LOG) {
		error_log('[onelogin-saml-sso] '.$context.': '.get_class($e).': '.$e->getMessage());
	}
}

/**
 * Prints the same page, with HTTP 200, for every rejected SAML Response.
 */
function saml_render_acs_error($errors)
{
	echo '<br>'.esc_html__('There was at least one error processing the SAML Response', 'onelogin-saml-sso').': ';
	foreach ($errors as $error) {
		echo esc_html($error).'<br>';
	}
	echo esc_html__('Contact the administrator', 'onelogin-saml-sso');
	exit();
}

// Lower-cases A-Z only, so every other character must match exactly.
function saml_ascii_lower($value) {
	return strtr((string) $value, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
}

/** scheme://host[:port]/path of a URL, lower-cased scheme and host, default port and query dropped. */
function saml_endpoint_key($url)
{
	$p = wp_parse_url((string) $url);
	if (empty($p['host'])) {
		return '';
	}
	$scheme = isset($p['scheme']) ? strtolower($p['scheme']) : 'https';
	$port = (isset($p['port']) && !(($scheme === 'https' && (int) $p['port'] === 443) || ($scheme === 'http' && (int) $p['port'] === 80))) ? ':' . $p['port'] : '';
	return $scheme . '://' . strtolower($p['host']) . $port . untrailingslashit(isset($p['path']) ? $p['path'] : '');
}

/** Whether the Destination and a Recipient of the last SAML Response are this site's ACS URL. */
function saml_response_addressed_to_acs($auth)
{
	$sp = $auth->getSettings()->getSPData();
	$acs = saml_endpoint_key($sp['assertionConsumerService']['url']);
	$dom = new DOMDocument();
	$xml = $auth->getLastResponseXML();
	if ($acs === '' || !is_string($xml) || !@$dom->loadXML($xml, LIBXML_NONET)) {
		return false;
	}
	if ($dom->documentElement->hasAttribute('Destination') && saml_endpoint_key($dom->documentElement->getAttribute('Destination')) !== $acs) {
		return false;
	}
	$recipients = array();
	foreach ($dom->getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:assertion', 'SubjectConfirmationData') as $data) {
		if ($data->hasAttribute('Recipient')) {
			$recipients[] = saml_endpoint_key($data->getAttribute('Recipient'));
		}
	}
	return empty($recipients) || in_array($acs, $recipients, true);
}

if (!defined('ONELOGIN_SAML_DB_VERSION')) {
	define('ONELOGIN_SAML_DB_VERSION', '1');
}

/** The table of processed assertion IDs, one for the whole network. */
function saml_assertion_table()
{
	global $wpdb;
	return $wpdb->base_prefix . 'onelogin_saml_assertions';
}

/**
 * Creates the plugin's table when it is missing or older. Runs on activation, on admin pages
 * (plugin updates do not activate) and before a replay check. Returns whether it exists.
 */
function saml_maybe_install()
{
	global $wpdb;
	if (get_site_option('onelogin_saml_db_version') === ONELOGIN_SAML_DB_VERSION) {
		return true;
	}
	if (!function_exists('dbDelta')) {
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
	}
	$table = saml_assertion_table();
	dbDelta("CREATE TABLE {$table} (
  id_hash char(64) NOT NULL,
  stored_at bigint(20) unsigned NOT NULL,
  expires_at bigint(20) unsigned NOT NULL,
  PRIMARY KEY  (id_hash),
  KEY expires_at (expires_at)
) " . $wpdb->get_charset_collate() . ";");
	if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table))) !== $table) {
		return false;
	}
	update_site_option('onelogin_saml_db_version', ONELOGIN_SAML_DB_VERSION);
	return true;
}

/** Schedules the hourly clean-up of the table (on the main site: the table is shared). */
function saml_schedule_assertion_purge()
{
	if (is_main_site() && !wp_next_scheduled('onelogin_saml_purge_assertions')) {
		wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', 'onelogin_saml_purge_assertions');
	}
}

function saml_activate()
{
	saml_maybe_install();
	saml_schedule_assertion_purge();
}

function saml_deactivate()
{
	wp_clear_scheduled_hook('onelogin_saml_purge_assertions');
}

/**
 * Records a processed assertion ID. Returns false when the ID is already recorded, or when it
 * cannot be recorded. The primary key makes the insert atomic, so parallel posts of one response
 * cannot all pass. A record is kept one hour, or until $valid_until when that is later.
 */
function saml_record_assertion_id($assertion_id, $valid_until = 0)
{
	global $wpdb;
	if (!saml_maybe_install()) {
		error_log('OneLogin SAML SSO: the table of processed assertions is missing and could not be created.');
		return false;
	}
	$now = time();
	$sql = $wpdb->prepare('INSERT IGNORE INTO ' . saml_assertion_table() . ' (id_hash, stored_at, expires_at) VALUES (%s, %d, %d)',
		hash('sha256', (string) $assertion_id), $now, max($now + HOUR_IN_SECONDS, (int) $valid_until));
	$suppress = $wpdb->suppress_errors(); // never on the login page
	$inserted = $wpdb->query($sql);
	if ($inserted === false) {
		// The table may have been removed since it was installed: create it again and retry once.
		delete_site_option('onelogin_saml_db_version');
		$inserted = saml_maybe_install() ? $wpdb->query($sql) : false;
	}
	$wpdb->suppress_errors($suppress);
	if ($inserted === false) {
		error_log('OneLogin SAML SSO: the assertion ID could not be recorded: ' . $wpdb->last_error);
	}
	// The hourly WP-Cron task does the clean-up; a login does it only when that has not run for a day.
	if ((int) get_site_option('onelogin_saml_assertions_purged', 0) < time() - DAY_IN_SECONDS) {
		saml_purge_assertion_ids();
	}
	return $inserted === 1;
}

/**
 * Deletes the records that are past their time and notes when (hourly WP-Cron task, or a login
 * when the task has not run for a day).
 */
function saml_purge_assertion_ids()
{
	global $wpdb;
	if (get_site_option('onelogin_saml_db_version') !== ONELOGIN_SAML_DB_VERSION) {
		return;
	}
	$suppress = $wpdb->suppress_errors();
	$deleted = $wpdb->query($wpdb->prepare('DELETE FROM ' . saml_assertion_table() . ' WHERE expires_at < %d', time()));
	$wpdb->suppress_errors($suppress);
	if ($deleted !== false) {
		update_site_option('onelogin_saml_assertions_purged', time());
	}
}

function saml_acs() {
	if (may_disable_saml()) {
		return true;
	}

	$auth = initialize_saml();
	if ($auth == false) {
		wp_redirect(home_url());
		exit();
	}

	// The AuthnRequest ID this browser sent, if any (IdP-initiated logins have none).
	$request_id = isset($_COOKIE[SAML_REQUEST_ID_COOKIE]) ? sanitize_text_field(wp_unslash($_COOKIE[SAML_REQUEST_ID_COOKIE])) : null;
	if ($request_id === '') {
		$request_id = null;
	}
	saml_set_request_id_cookie('', time() - 3600);

	try {
		$auth->processResponse($request_id);
		$errors = $auth->getErrors();
	} catch (\Throwable $e) {
		saml_log_exception('acs', $e);
		$errors = array('invalid_response');
	}

	if (!empty($errors)) {
		// Don't raise an error on passive mode
		$errorReason = (string) $auth->getLastErrorReason();
		if (strpos($errorReason, 'Responder') !== false && strpos($errorReason, 'Passive') !== false ) {
			$relayState = (isset($_REQUEST['RelayState']) && is_string($_REQUEST['RelayState'])) ? esc_url_raw(wp_unslash($_REQUEST['RelayState']), array('https', 'http')) : '';

			if (empty($relayState)) {
				wp_redirect(home_url());
			} else {
				redirect_to_relaystate_if_trusted(saml_relaystate_target($relayState));
			}
			exit();
		}

		saml_render_acs_error($errors);
	}

	// The toolkit compares URL prefixes: require the configured ACS URL itself.
	if ($auth->getSettings()->isStrict() && !saml_response_addressed_to_acs($auth)) {
		saml_render_acs_error(array('invalid_response'));
	}

	// Accept each assertion only once: its ID is recorded in the plugin's table, and an ID
	// already there (or one that cannot be recorded) refuses the response.
	$assertion_id = $auth->getLastAssertionId();
	if (!empty($assertion_id)) {
		$not_on_or_after = (int) $auth->getLastAssertionNotOnOrAfter();
		if (!saml_record_assertion_id($assertion_id, $not_on_or_after > 0 ? $not_on_or_after + 5 * MINUTE_IN_SECONDS : 0)) {
			saml_render_acs_error(array('invalid_response'));
		}
	}

	$useFriendlyName = get_option('onelogin_saml_advanced_settings_use_friendlyname', false);
	if ($useFriendlyName) {
		$attrs = $auth->getAttributesWithFriendlyName();
	} else {
		$attrs = $auth->getAttributes();
	}

	$username = $email = '';
	if (empty($attrs)) {
		$nameid = $auth->getNameId();
		if (empty($nameid)) {
			echo __("The SAMLResponse may contain NameID or AttributeStatement");
			exit();
		}
		$username = $nameid;
		$email = $nameid;
	} else {
		$usernameMapping = get_option('onelogin_saml_attr_mapping_username');
		$mailMapping =  get_option('onelogin_saml_attr_mapping_mail'); 

		if (!empty($usernameMapping) && isset($attrs[$usernameMapping]) && !empty($attrs[$usernameMapping][0])){
			$username = $attrs[$usernameMapping][0];
		}
		if (!empty($mailMapping) && isset($attrs[$mailMapping])  && !empty($attrs[$mailMapping][0])){
			$email = $attrs[$mailMapping][0];
		}
	}

	$preventAccents = get_option('onelogin_saml_prevent_accents', false);
	if ($preventAccents) {
		$email_without_accents = remove_accents($email);
		if ($email_without_accents !== $email) {
			echo __("Emails with accents are not allowed");
			exit();
		}
	}

	// Never match an account through a value that sanitising changed.
	$raw_username = trim((string) $username);
	$raw_email = trim((string) $email);
	$username = sanitize_user($raw_username);
	$email = sanitize_email($raw_email);
	// WordPress stores logins in their strict form, so with the username matcher any other value
	// could only find an account through an equivalent one.
	$matcher_option = get_option('onelogin_saml_account_matcher');
	if (empty($matcher_option) || $matcher_option == 'username') {
		$username = sanitize_user($raw_username, true);
	}

	// Only the case of A-Z may differ (multisite stores usernames in lower case).
	if (get_option('onelogin_saml_reject_normalized_identifiers', 'on') && (saml_ascii_lower($username) !== saml_ascii_lower($raw_username) || $email !== $raw_email)) {
		echo esc_html__("The username or email sent by the IdP contains characters that WordPress does not allow, so the login was rejected.", 'onelogin-saml-sso');
		exit();
	}

	if (empty($username)) {
		echo __("The username could not be retrieved from the IdP and is required");
		exit();
	}
	else if (empty($email)) {
		echo __("The email could not be retrieved from the IdP and is required");
		exit();
	} else if (!is_email($email)) {
		echo __("The email provided is invalid");
		exit();
	} else {
		$userdata = array();

		$userdata['user_login'] = $username;
		$userdata['user_email'] = $email;
	}

	$idp_sent_roles = false;
	if (!empty($attrs)) {
		$firstNameMapping = get_option('onelogin_saml_attr_mapping_firstname');
		$lastNameMapping = get_option('onelogin_saml_attr_mapping_lastname');
		$nickNameMapping = get_option('onelogin_saml_attr_mapping_nickname');
		$roleMapping = get_option('onelogin_saml_attr_mapping_role');

		if (!empty($firstNameMapping) && isset($attrs[$firstNameMapping]) && !empty($attrs[$firstNameMapping][0])){
			$userdata['first_name'] = $attrs[$firstNameMapping][0];
		}

		if (!empty($lastNameMapping) && isset($attrs[$lastNameMapping])  && !empty($attrs[$lastNameMapping][0])){
			$userdata['last_name'] = $attrs[$lastNameMapping][0];
		}
		if (!empty($nickNameMapping) && isset($attrs[$nickNameMapping])  && !empty($attrs[$nickNameMapping][0])){
			$userdata['nickname'] = $attrs[$nickNameMapping][0];
		}

		if (!empty($roleMapping) && isset($attrs[$roleMapping])){
			$idp_sent_roles = true;
			$multiValued = get_option('onelogin_saml_role_mapping_multivalued_in_one_attribute_value', false);
			if ($multiValued && count($attrs[$roleMapping]) == 1) {
				$roleValues = array();
				$pattern = get_option('onelogin_saml_role_mapping_multivalued_pattern');
				if (!empty($pattern)) {
					$matched = @preg_match_all($pattern, $attrs[$roleMapping][0], $roleValues);
					$attrs[$roleMapping] = ($matched && isset($roleValues[1])) ? $roleValues[1] : array();
					if ($matched === false) {
						$idp_sent_roles = false; // invalid pattern: never demote because of it
					}
				} else {
					$roleValues = explode(';', $attrs[$roleMapping][0]);
					$attrs[$roleMapping] = $roleValues;
				}
			}

			$all_roles = wp_roles()->get_names();
			$roles_found = array();

			foreach ($attrs[$roleMapping] as $samlRole) {
				$samlRole = trim($samlRole);
				if (empty($samlRole)) {
					continue;
				}

				foreach ($all_roles as $role_value => $role_name) {
					$role_value = sanitize_key($role_value);
					$matchList = array_filter(array_map('trim', explode(',', (string) get_option('onelogin_saml_role_mapping_'.$role_value))), 'strlen');
					if (in_array($samlRole, $matchList, true)) {
						$roles_found[$role_value] = true;
					}
				}
			}

			// Per-site option; the network value is the fallback for networks that never injected settings.
			$multirole = get_option('onelogin_saml_multirole', get_site_option('onelogin_saml_multirole'));
			$userdata['roles'] = [];

			uksort($roles_found, 'saml_role_order_compare');
			foreach ($roles_found as $role_value => $_role_found) {
				$userdata['roles'][] = $role_value;
				if (!$multirole || is_multisite()) {
					break;
				}
			}
		}
	}

	$enroll_roles = !empty($userdata['roles']) ? $userdata['roles'] : array(get_option('default_role'));
	$matcher = get_option('onelogin_saml_account_matcher');
	$newuser = false;

	if (empty($matcher) || $matcher == 'username') {
		$matcherValue = $userdata['user_login'];
		$user_id = username_exists($matcherValue);
	} else {
		$matcherValue = $userdata['user_email'];
		$user_id = email_exists($matcherValue);
	}

	// The database lookup ignores case and some characters: require the same value, ASCII case aside.
	if ($user_id) {
		$matched_user = get_userdata($user_id);
		$stored = $matched_user ? ((empty($matcher) || $matcher == 'username') ? $matched_user->user_login : $matched_user->user_email) : '';
		if (saml_ascii_lower($stored) !== saml_ascii_lower($matcherValue)) {
			echo esc_html__("The username or email sent by the IdP contains characters that WordPress does not allow, so the login was rejected.", 'onelogin-saml-sso');
			exit();
		}
	}

	do_action('onelogin_saml_attrs_pre_setup_user', $attrs);

	if ($user_id && is_multisite() && is_user_spammy(get_userdata($user_id))) {
		echo esc_html__("This account can't sign in.", 'onelogin-saml-sso');
		exit();
	}

	// A site's own SAML settings must not sign in super admins or users of other sites,
	// unless the network administrator trusts site-level settings.
	if ($user_id && is_multisite() && !get_site_option('onelogin_network_saml_trust_site_settings', false)) {
		if (is_super_admin($user_id) && !is_main_site()) {
			echo esc_html__("This account can't sign in through this site's SAML settings.", 'onelogin-saml-sso');
			exit();
		}
		if (!is_user_member_of_blog($user_id) && !get_site_option('onelogin_network_saml_global_jit')) {
			echo esc_html__('This account is not a member of this site.', 'onelogin-saml-sso');
			exit();
		}
		if (!is_main_site() && saml_user_administers_another_site($user_id)) {
			echo esc_html__("This account can't sign in through this site's SAML settings.", 'onelogin-saml-sso');
			exit();
		}
	}

	if ($user_id) {
		if (is_multisite()) {
			if (get_site_option('onelogin_network_saml_global_jit')) {
				enroll_user_on_sites($user_id, $enroll_roles);
			} else if (!is_user_member_of_blog($user_id)) {
				if (get_option('onelogin_saml_autocreate')) {
					//Exist's but is not user to the current blog id
					$blog_id = get_current_blog_id();
					enroll_user_on_blogs($blog_id, $user_id, $enroll_roles);
				} else {
					$user_id = null;
					echo __("User provided by the IdP "). ' "'. esc_attr($matcherValue). '" '. __("does not exist in this wordpress site and auto-provisioning is disabled.");
					exit();
				}
			}
		}

		if (get_option('onelogin_saml_updateuser')) {
			$userdata['ID'] = $user_id;
			// The email is shared by the whole network: a site's own settings change it only for users of that site alone.
			if (is_multisite() && !is_main_site() && !get_site_option('onelogin_network_saml_trust_site_settings', false) && count(get_blogs_of_user($user_id)) > 1) {
				unset($userdata['user_email']);
			}
			$roles = [];
			if (isset($userdata['roles'])) {
				// Prevent to change the role to the superuser (id=1)
				if ($user_id == 1) {
					unset($userdata['roles']);
				} else {
					$roles = $userdata['roles'];
					unset($userdata['roles']);
				}
			}

			// A demotion at the IdP must reach WordPress when the admin opts in.
			if (empty($roles) && $idp_sent_roles && $user_id != 1 && get_option('onelogin_saml_role_mapping_reset_unmatched', false) && !get_option('onelogin_saml_role_mapping_preserve_existing', false)) {
				$roles = array(get_option('default_role'));
			}

			$GLOBALS['onelogin_saml_acs_updating_user'] = true;
			$user_id = wp_update_user($userdata);
			unset($GLOBALS['onelogin_saml_acs_updating_user']);
			if (!is_a($user_id, 'WP_Error') && !empty($roles)) {
				update_user_role($user_id, $roles);
			}
		}
	} else if (get_option('onelogin_saml_autocreate')) {
		$newuser = true;
		if (!validate_username($username)) {
			echo __("The username provided by the IdP"). ' "'. esc_attr($username). '" '. __("is not valid and can't create the user at wordpress");
			exit();
		}

		if (!isset($userdata['roles'])) {
			$userdata['roles'] = array();
			$userdata['roles'][] = get_option('default_role');
		}
		$userdata['role'] = array_shift($userdata['roles']);
		$roles = $userdata['roles'];
		$enroll_roles = array_values(array_filter(array_merge(array($userdata['role']), $roles)));
		if (empty($enroll_roles)) {
			$enroll_roles = array(get_option('default_role'));
		}
		unset($userdata['roles']);
		$userdata['user_pass'] = wp_generate_password();
		$user_id = wp_insert_user($userdata);
		if ($user_id && !is_a($user_id, 'WP_Error')) {
			if (is_multisite()) {
				if (get_site_option('onelogin_network_saml_global_jit')) {
					enroll_user_on_sites($user_id, $enroll_roles);
				} else {
					$blog_id = get_current_blog_id();
					enroll_user_on_blogs($blog_id, $user_id, $enroll_roles);
				}
			} else if (!empty($roles)) {
				add_roles_to_user($user_id, $roles);
			}
		}
	} elseif (apply_filters('onelogin_saml_show_no_user_error_response', true)) {
		echo __("User provided by the IdP "). ' "'. esc_attr($matcherValue). '" '. __("does not exist in wordpress and auto-provisioning is disabled.");
		exit();
	}

	if (is_a($user_id, 'WP_Error')) {
		$errors = $user_id->get_error_messages();
		foreach($errors as $error) {
			echo esc_html($error).'<br>';
		}
		exit();
	} else if ($user_id) {
		// On the first SAML login, drop the local password, application passwords and every existing session,
		// and take the IdP's email.
		// This must stay before wp_set_auth_cookie(), or destroy_all() would end the new session too.
		$reset_default = get_option('users_can_register') ? 'on' : '';
		if (!$newuser && !get_user_meta($user_id, 'onelogin_saml_linked', true)
			&& get_option('onelogin_saml_reset_local_credentials_on_link', $reset_default)
			&& !user_can($user_id, 'manage_options')) {
			$email_owner = email_exists($email);
			if ($email_owner && (int) $email_owner !== (int) $user_id) {
				echo esc_html__("This account can't be linked to your single sign-on identity. Contact the administrator.", 'onelogin-saml-sso');
				exit();
			}
			wp_set_password(wp_generate_password(32, true, true), $user_id);
			WP_Session_Tokens::get_instance($user_id)->destroy_all();
			if (class_exists('WP_Application_Passwords')) {
				WP_Application_Passwords::delete_all_application_passwords($user_id);
			}
			$linked_user = get_userdata($user_id);
			if ($linked_user && strcasecmp($linked_user->user_email, $email) !== 0) {
				$GLOBALS['onelogin_saml_acs_updating_user'] = true;
				add_filter('send_email_change_email', '__return_false');
				$updated = wp_update_user(array('ID' => $user_id, 'user_email' => $email));
				remove_filter('send_email_change_email', '__return_false');
				unset($GLOBALS['onelogin_saml_acs_updating_user']);
				if (is_a($updated, 'WP_Error')) {
					echo esc_html__("This account can't be linked to your single sign-on identity. Contact the administrator.", 'onelogin-saml-sso');
					exit();
				}
			}
		}
		update_user_meta($user_id, 'onelogin_saml_linked', time());

		wp_set_current_user($user_id);

		do_action( 'onelogin_saml_attrs', $attrs, wp_get_current_user(), get_current_user_id(), $newuser);
		
		$rememberme = (bool) get_option('onelogin_saml_rememberme', false);
		// Keep NameID and SessionIndex with the WordPress session, server-side.
		$slo_data = array(
			'nameId' => $auth->getNameId(),
			'sessionIndex' => $auth->getSessionIndex(),
			'nameIdFormat' => $auth->getNameIdFormat(),
			'nameIdNameQualifier' => $auth->getNameIdNameQualifier(),
			'nameIdSPNameQualifier' => $auth->getNameIdSPNameQualifier(),
		);
		$attach = function ($session) use ($slo_data) {
			$session['onelogin_saml'] = $slo_data;
			return $session;
		};
		add_filter('attach_session_information', $attach);
		wp_set_auth_cookie($user_id, $rememberme);
		remove_filter('attach_session_information', $attach);

		$secure = is_ssl();
		// Only marks a SAML session; the logout data stays on the server.
		setcookie(SAML_LOGIN_COOKIE, 1, time() + MONTH_IN_SECONDS, SITECOOKIEPATH, COOKIE_DOMAIN, $secure, true);
	}

	// Trigger the wp_login hook used by wp_signon()
	// @see https://developer.wordpress.org/reference/hooks/wp_login/
	$trigger_wp_login_hook = get_option('onelogin_saml_trigger_login_hook', get_site_option('onelogin_saml_trigger_login_hook'));

	if ( $trigger_wp_login_hook ) {
		$user = get_user_by( 'id', $user_id );

		if ( false !== $user ) {
			do_action( 'wp_login', $user->user_login, $user );
		}
	}

	if (isset($_REQUEST['RelayState']) && is_string($_REQUEST['RelayState'])) {
		$relayState = esc_url_raw( $_REQUEST['RelayState'], ['https','http']);

		if (!empty($relayState) && ((substr($relayState, -strlen('/wp-login.php')) === '/wp-login.php') || (substr($relayState, -strlen('/alternative_acs.php')) === '/alternative_acs.php'))) {
			wp_redirect( apply_filters('onelogin_saml_after_login_redirect_url', home_url()) );
		} else {
			redirect_to_relaystate_if_trusted(saml_relaystate_target($relayState));
		}
	} else {
		wp_redirect( apply_filters('onelogin_saml_after_login_redirect_url', home_url()) );
	}
	exit();
}

function saml_clear_cookies()
{
	$secure = is_ssl();
	$cookies = array(SAML_LOGIN_COOKIE, SAML_NAMEID_COOKIE, SAML_SESSIONINDEX_COOKIE, SAML_NAMEID_FORMAT_COOKIE, SAML_NAMEID_NAME_QUALIFIER_COOKIE, SAML_NAMEID_SP_NAME_QUALIFIER_COOKIE);
	foreach ($cookies as $cookie) {
		setcookie($cookie, '', time() - 3600, SITECOOKIEPATH, COOKIE_DOMAIN, $secure, true);
	}
}

function saml_local_logout()
{
	if (is_user_logged_in()) {
		wp_logout();
	}
	saml_clear_cookies();
}

/** An unsigned LogoutRequest carrying an encrypted NameID: refused before any decryption. */
function saml_sls_unsigned_encrypted_request()
{
	if (!isset($_GET['SAMLRequest']) || isset($_GET['Signature']) || !is_string($_GET['SAMLRequest'])) {
		return false;
	}
	$decoded = base64_decode(wp_unslash($_GET['SAMLRequest']), true);
	if ($decoded === false) {
		return false;
	}
	$xml = @gzinflate($decoded);
	return stripos($xml === false ? $decoded : $xml, 'EncryptedID') !== false;
}

function saml_sls() {
	if (may_disable_saml()) {
		return true;
	}

	// Ignore SAML logout messages unless SLO is enabled and an IdP SLO endpoint is set.
	if (!get_option('onelogin_saml_slo') || !get_option('onelogin_saml_idp_slo')) {
		wp_safe_redirect(home_url());
		exit();
	}
	if (!isset($_GET['SAMLRequest']) && !isset($_GET['SAMLResponse'])) {
		wp_safe_redirect(home_url());
		exit();
	}

	$auth = initialize_saml();
	if ($auth == false) {
		wp_redirect(home_url());
		exit();
	}

	$retrieve_parameters_from_server = get_option('onelogin_saml_advanced_settings_retrieve_parameters_from_server', false);
	$idp_redirect = null;
	try {
		if (saml_sls_unsigned_encrypted_request()) {
			$errors = array('invalid_logout_request');
		} else if (isset($_GET['SAMLRequest'])) {
			// $stay = true: the toolkit returns the LogoutResponse URL instead of redirecting,
			// so local logout and cookie clearing still run.
			$idp_redirect = $auth->processSLO(false, null, $retrieve_parameters_from_server, 'saml_local_logout', true);
		} else {
			$auth->processSLO(false, null, $retrieve_parameters_from_server);
		}
		if (!isset($errors)) {
			$errors = $auth->getErrors();
		}
	} catch (\Throwable $e) {
		saml_log_exception('sls', $e);
		$errors = array('invalid_logout_message');
	}

	if (empty($errors)) {
		saml_local_logout();
		if (!empty($idp_redirect)) {
			// Built by the toolkit from the configured IdP SLO URL.
			wp_redirect($idp_redirect);
			exit();
		}

		if (get_option('onelogin_saml_forcelogin') && get_option('onelogin_saml_customize_stay_in_wordpress_after_slo')) {
			wp_redirect(home_url().'/wp-login.php?loggedout=true');
		} else {
			if (isset($_REQUEST['RelayState']) && is_string($_REQUEST['RelayState'])) {
				redirect_to_relaystate_if_trusted($_REQUEST['RelayState']);
			} else {
				wp_redirect(home_url());
			}
		}
		exit();
	} else {
		echo __("SLS endpoint found an error.");
		foreach($errors as $error) {
			echo esc_html($error).'<br>';
		}
		exit();
	}
}

function saml_metadata() {
	require_once plugin_dir_path(__FILE__).'_toolkit_loader.php';
	require plugin_dir_path(__FILE__).'settings.php';

	try {
		$samlSettings = new Settings($settings, true);
		$metadata = $samlSettings->getSPMetadata();
	} catch (\Throwable $e) {
		saml_log_exception('metadata', $e);
		status_header(500);
		echo esc_html__('The SP metadata could not be generated. Check the plugin settings.', 'onelogin-saml-sso');
		exit();
	}

	header('Content-Type: text/xml');
	echo ent2ncr($metadata);
	exit();
}


function saml_validate_config() {
	saml_load_translations();
	require_once plugin_dir_path(__FILE__).'_toolkit_loader.php';
	require plugin_dir_path(__FILE__).'settings.php';
	require_once plugin_dir_path(__FILE__)."validate.php";
	exit();
}

function initialize_saml() {
	require_once plugin_dir_path(__FILE__).'_toolkit_loader.php';
	require plugin_dir_path(__FILE__).'settings.php';

	if (!is_saml_enabled()) {
		return false;
	}

	try {
		$auth = new Auth($settings);
	} catch (\Exception $e) {
		echo '<br>'.__("The Onelogin SSO/SAML plugin is not correctly configured.", 'onelogin-saml-sso').'<br>';
		echo esc_html($e->getMessage());
		echo '<br>'.__("If you are the administrator", 'onelogin-saml-sso').', <a href="'.esc_url( get_site_url().'/wp-login.php?normal').'">'.__("access using your wordpress credentials", 'onelogin-saml-sso').'</a> '.__("and fix the problem", 'onelogin-saml-sso');
		exit();
	}

	return $auth;
}

function is_saml_enabled() {
	$saml_enabled = get_option('onelogin_saml_enabled', 'not defined');
	if ($saml_enabled == 'not defined') {
		// If no data was saved about enable/disable saml, then
		// check if entityId also is not defined and then consider the
		// plugin disabled
		if (get_option('onelogin_saml_idp_entityid', 'not defined') == 'not defined') {
			$saml_enabled = false;
		} else {
			$saml_enabled = true;
		}
	} else {
		$saml_enabled = $saml_enabled == 'on'? true : false;
	}
	return $saml_enabled;
}

/** Whether the user can manage a site of the network other than the current one. */
function saml_user_administers_another_site($user_id)
{
	foreach (array_keys(get_blogs_of_user($user_id)) as $blog_id) {
		if ((int) $blog_id === (int) get_current_blog_id()) {
			continue;
		}
		switch_to_blog($blog_id);
		$can = user_can($user_id, 'manage_options');
		restore_current_blog();
		if ($can) {
			return true;
		}
	}
	return false;
}

function enroll_user_on_sites($user_id, $roles) {
	$opts = array('number' => 1000);
	$sites = get_sites($opts);
	foreach ($sites as $site) {
		if (get_blog_option($site->id, "onelogin_saml_autocreate") && !is_user_member_of_blog($user_id, $site->id)) {
			foreach($roles as $role) {
				add_user_to_blog($site->id, $user_id, $role);
			}
		}
	}
}

function enroll_user_on_blogs($blog_id, $user_id, $roles) {
	foreach($roles as $role) {
		add_user_to_blog($blog_id, $user_id, $role);
	}
}

function update_user_role($user_id, $roles)
{
	$user = get_user_by('id', $user_id);

	if (get_option('onelogin_saml_role_mapping_preserve_existing', false)) {
		// Keep roles and per-user capabilities assigned outside the role mapping
		foreach($roles as $role) {
			$user->add_role($role);
		}
		return;
	}

	$role = array_shift($roles);
	$user->set_role($role);	// This removes previous assignations

	foreach($roles as $role) {
		$user->add_role($role);
	}
}

function add_roles_to_user($user_id, $roles)
{
	$user = get_user_by('id', $user_id);

	foreach($roles as $role) {
		$user->add_role($role);
	}
}

// Prevent that the user change important fields
class preventLocalChanges
{
	function __construct()
	{
		if (!is_saml_enabled()) {
			return;
		}
		if (self::email_locked()) {
			add_action('admin_footer', array($this, 'disable_email'));
		}
		if (self::password_locked()) {
			add_action('admin_footer', array($this, 'disable_password'));
		}
		if (self::email_locked() || self::password_locked()) {
			add_filter('wp_pre_insert_user_data', array($this, 'enforce'), 10, 3);
			add_action('user_profile_update_errors', array($this, 'explain'), 10, 3);
			add_action('admin_init', array($this, 'no_email_confirmation'));
			add_filter('send_email_change_email', array($this, 'no_email_change_notice'), 10, 2);
			add_filter('send_password_change_email', array($this, 'no_password_change_notice'), 10, 2);
		}
	}

	static function email_locked()
	{
		// Matching accounts by email implies the email must not change locally.
		return get_option('onelogin_saml_customize_action_prevent_change_mail', false)
			|| get_option('onelogin_saml_account_matcher') === 'email';
	}

	static function password_locked()
	{
		return (bool) get_option('onelogin_saml_customize_action_prevent_change_password', false);
	}

	// Revert email/password changes a non-admin makes to their own account,
	// whatever the path (profile.php, REST API, email-change confirmation link).
	function enforce($data, $update, $user_id)
	{
		if (!$update || !self::applies($user_id)) {
			return $data;
		}
		$old = get_userdata($user_id);
		if (!$old) {
			return $data;
		}
		if (self::email_locked() && isset($data['user_email'])) {
			$data['user_email'] = $old->user_email;
		}
		if (self::password_locked() && isset($data['user_pass'])) {
			$data['user_pass'] = $old->user_pass;
		}
		return $data;
	}

	// True when the locks apply: a non-admin changing an account outside the ACS.
	static function applies($user_id)
	{
		return $user_id && empty($GLOBALS['onelogin_saml_acs_updating_user']) && !current_user_can('manage_options')
			&& !(defined('WP_CLI') && WP_CLI) && !wp_doing_cron();
	}

	// wp_update_user() decides to send these before enforce() reverts the change.
	function no_email_change_notice($send, $user)
	{
		return (self::email_locked() && self::applies(isset($user['ID']) ? $user['ID'] : 0)) ? false : $send;
	}

	function no_password_change_notice($send, $user)
	{
		return (self::password_locked() && self::applies(isset($user['ID']) ? $user['ID'] : 0)) ? false : $send;
	}

	function explain($errors, $update, $user)
	{
		if (!$update || current_user_can('manage_options')) {
			return;
		}
		if (self::password_locked() && !empty($user->user_pass)) {
			$errors->add('onelogin_saml_password_locked', __('Your password is managed by your identity provider and cannot be changed here.', 'onelogin-saml-sso'));
		}
	}

	function no_email_confirmation()
	{
		if (self::email_locked() && !current_user_can('manage_options')) {
			remove_action('personal_options_update', 'send_confirmation_on_profile_email');
		}
	}

	function disable_email()
	{
		global $pagenow;
		if ($pagenow == 'profile.php' && !current_user_can( 'manage_options' )) {

			?>
			<script>
				jQuery(document).ready(function ($) {
					if ($('input[name=email]').length) {
						$('input[name=email]').attr("readonly", "readonly");
					}

				});
			</script>
		<?php
		}
	}

	function disable_password()
	{
		global $pagenow;
		if ($pagenow == 'profile.php' && !current_user_can( 'manage_options' )) {

			?>
			<script>
				jQuery(document).ready(function ($) {
					$('tr[id=password]').hide();
					$('tr[id=password]').next().hide();
				});
			</script>
		<?php
		}
	}

}

$preventLocalChanges = new preventLocalChanges();
