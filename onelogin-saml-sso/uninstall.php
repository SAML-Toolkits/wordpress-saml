<?php
// Deleting the plugin removes its table of processed SAML assertions. SAML settings are kept.
if (!defined('WP_UNINSTALL_PLUGIN')) {
	exit;
}

global $wpdb;
$wpdb->query('DROP TABLE IF EXISTS ' . $wpdb->base_prefix . 'onelogin_saml_assertions');
delete_site_option('onelogin_saml_db_version');
delete_site_option('onelogin_saml_assertions_purged');
wp_clear_scheduled_hook('onelogin_saml_purge_assertions');
