<?php

if ( !function_exists( 'add_action' ) ) {
    echo 'Hi there!  I\'m just a plugin, not much I can do when called directly.';
    exit;
}

if (!current_user_can('manage_network_options')) {
     header("HTTP/1.0 403 Forbidden");
     echo '<h1>'.__("Access Forbidden!", 'onelogin-saml-sso').'</h1>';
     exit();
}

$title = __("Network SSO/SAML Global Settings", 'network-onelogin-saml-sso');

$option_group = 'onelogin_saml_configuration_network';

?>

<h1><?php echo esc_html($title); ?></h1>

<form method="post" action="edit.php?action=network_saml_global_settings">
<?php
    wp_nonce_field('network_saml_global_settings_validate');

    $checkedStr = get_site_option('onelogin_network_saml_global_jit')? 'checked="checked"' : '';
?>
    <table class="form-table">
        <tbody data-ol-has-click-handler="">
            <tr><th scope="row"><?php echo __("Provision user in all sites where jit is enabled");?></th>
                <td><input type="checkbox" name="global_jit" <?php echo $checkedStr;?>></td>
                <td><?php echo __("If disabled, plugin will enroll the user only in the specific site that validated the SAMLResponse. This is supposed to help environments where all sites uses the same IdP and configurations. The user will be enrolled with the role calculated on the site that processed the site, not per site logic will be executed to determine the role");?> <?php echo esc_html__('Global JIT trusts the SAML settings and role mapping of every site.', 'onelogin-saml-sso'); ?></td>
            </tr>
<?php $trustChecked = get_site_option('onelogin_network_saml_trust_site_settings') ? 'checked="checked"' : ''; ?>
            <tr><th scope="row"><?php echo esc_html__('Trust site-level SAML settings', 'onelogin-saml-sso'); ?></th>
                <td><input type="checkbox" name="trust_site_settings" <?php echo $trustChecked; ?>></td>
                <td><?php echo esc_html__('When off, a site\'s own SAML settings cannot sign in super admins (except on the main site) or existing users who are not members of that site. Turn on only if every site administrator is trusted at network level.', 'onelogin-saml-sso'); ?></td>
            </tr>
            <tr><th scope="row"><?php echo esc_html__('Last clean-up of processed assertions', 'onelogin-saml-sso'); ?></th>
                <td colspan="2"><?php plugin_setting_readonly_onelogin_saml_assertions_purged(); ?></td>
            </tr>
        </tbody>
    </table>
<?php
    submit_button();

    echo '</form>';
