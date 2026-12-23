=== IAM Digital Services SAML SSO (old OneLogin) ===
Contributors: IAM DIgital Services, onelogin
Tags: sso, saml, single sign on, onelogin, okta
Requires at least: 5.6
Tested up to: 7.1.4
Requires PHP: 8.0
Stable tag: 3.8.0

This plugin provides single sign-on via SAML and gives users one-click access to their WordPress accounts from identity providers like OneLogin.

== Description ==

This SAML plugin eliminates passwords and allows you to authenticate WordPress users (typically editors) against your existing Active Directory or LDAP server as well increase security using YubiKeys or VeriSign VIP Access via OneLogin. OneLogin is pre-integrated with thousands of apps and handles all of your SSO needs in the cloud and behind the firewall.

* Eliminate passwords in WordPress
* Allow users to sign into WordPress with their *Active Directory* or *LDAP* credentials
* Give users one-click access from your intranet
* Increase security using browser PKI certificates or two-factor authentication from *Yubico* or *VeriSign*
* Easily prevent access from former employees and contractors

If you used this plugin before 2.2.0 with just-in-time provision active, Read: https://wpvulndb.com/vulnerabilities/8508
To mitigate that bug, place the script at the root of wordpress and execute it (later remove it) https://gist.github.com/pitbulk/a8223c90a3534e9a7d5e0a93009a094f

== Frequently Asked Questions ==

= With "Force SAML login" on, a front-end feature that uses admin-ajax.php stopped working for visitors =

Since 3.8.0, anonymous requests to `wp-admin/admin-ajax.php`, and to front-end AJAX endpoints such as WooCommerce's `?wc-ajax=`, are refused with HTTP 401 while "Force SAML login" is on. To allow a specific action for visitors who are not signed in, add it with the `onelogin_saml_public_ajax_actions` filter, for example in a must-use plugin:

`add_filter('onelogin_saml_public_ajax_actions', function ($actions) { $actions[] = 'my_public_action'; return $actions; });`

= "Prevent local login" is on and I am locked out =

Since 3.8.0, "Prevent local login" refuses every login with a password: the login form, XML-RPC, application passwords and login forms of other plugins. If the IdP is unavailable, add `define('ONELOGIN_SAML_ALLOW_LOCAL_LOGIN', true);` to wp-config.php, log in with your password, and remove the line afterwards. To allow password logins for some accounts only, use the `onelogin_saml_allow_local_login` filter, which receives `false`, the user (or error) found so far and the username:

`add_filter('onelogin_saml_allow_local_login', function ($allow, $user, $username) { return $username === 'breakglass'; }, 10, 3);`

= Where should I keep the SP private key? =

Either in the database (advanced settings) or as files. Files in the plugin's `php/certs/` folder must never be served by the web server: the folder ships an `.htaccess` that denies access on Apache 2.2 and 2.4, but nginx and some hosts ignore it (on nginx add `location ~* /onelogin-saml-sso/php/certs/ { deny all; }`). The settings validation page warns when the key can be downloaded. Better, keep the files outside the web root: add `define('ONELOGIN_CUSTOMPATH', '/path/outside/webroot/');` to wp-config.php (with the trailing slash) and put `sp.key` and `sp.crt` in `/path/outside/webroot/certs/`.

= Does the alternative ACS endpoint work with a custom folder layout? =

`alternative_acs.php` looks for `wp-load.php` in the folders above the plugin, so it works when the content folder is moved inside the WordPress folder. Installs where `wp-load.php` is not in a parent folder of the plugin (for example Bedrock, where WordPress lives in `web/wp/` and plugins in `web/app/plugins/`) should use the default ACS (`/wp-login.php?saml_acs`) instead.

= Logging out asks "Do you really want to log out?" =

Since 3.8.0, Single Log Out starts only from a WordPress logout link that carries its security nonce, such as the "Log Out" link of the admin bar. A bare `wp-login.php?action=logout` link shows the WordPress confirmation page first. For logouts started by the IdP, turn on "Reject Unsigned Messages" in the advanced settings (with strict mode on) and have the IdP sign its logout messages.

= A SAML login is refused with "contains characters that WordPress does not allow" =

Since 3.8.0, the username and email sent by the IdP must be values WordPress can store unchanged. With the "username" account matcher, the username must be a valid WordPress login: letters a-z in any case, digits, spaces and `. _ - @`. Have the IdP send the plain login (for example `user` instead of `DOMAIN\user`), or use the "email" account matcher. The changelog of 3.8.0 lists the rules.

== Changelog ==

= 3.8.0 =
Security release: updating is recommended. Requires PHP 8.0 and WordPress 5.6. Read the behaviour changes and the new options before upgrading.

* Update the bundled php-saml toolkit to 4.6.0 and xmlseclibs to 4.0.2, which adds phpseclib 3 to the bundled libraries. The toolkit now escapes the values it writes in SAML messages, so settings that were entered already XML-escaped (for example `&amp;` in an IdP URL) must be unescaped.
* Security hardening of login, logout, multisite, network administration and settings handling.

Behaviour changes

* Each SAML assertion is accepted only once. The IDs of processed assertions are kept in a new database table, `onelogin_saml_assertions` (with the site's table prefix; one table for a whole network), for one hour, or until the assertion expires when it is valid for longer. An hourly WP-Cron task deletes the older records; when it has not run for a day (for example with WP-Cron disabled), the next SAML login does it. The advanced settings (on multisite, the Network Global Settings) show when that last happened. The table is created when the plugin is activated, or on the first admin page or SAML login after the update. While it cannot be created, SAML logins are refused and administrators see a notice. Deleting the plugin removes the table.
* On multisite, a site's own SAML settings no longer sign in super admins (except on the main site) or enrol existing users who are not members of that site, unless global JIT or the new network option "Trust site-level SAML settings" is on.
* "Prevent local login" applies to every password login (XML-RPC, application passwords and the login forms of other plugins) and turns application passwords off. See the FAQ.
* With "Force SAML login" on, anonymous admin-ajax and front-end AJAX requests are refused unless their action is allowed with the `onelogin_saml_public_ajax_actions` filter. See the FAQ.
* Single Log Out starts only from a WordPress logout link that carries its nonce; other logout links show the WordPress confirmation page.
* SP-initiated Single Log Out ends the WordPress session before going to the IdP.
* On multisite, the main site's SAML settings can be changed only by network administrators, unless "Trust site-level SAML settings" is on.
* SAML logout messages are processed only when "Single Log Out" is enabled and an IdP SLO URL is set.
* "Prevent change mail" and "Prevent change password" are enforced for non-administrators wherever the account can be changed. With the email account matcher, the email is locked the same way.
* The Single Log Out data is kept with the WordPress session; only the `saml_login` cookie remains. SP-initiated logins set a short-lived `saml_request_id` cookie.
* The address SAML messages must be sent to is taken from the site URL (or "Set Base URL"). New installs use the metadata URL as SP entity ID.
* Signature and digest algorithms default to SHA-256, debug mode is off unless turned on, and the strict mode checkbox shows its real default (on). Administrators see a warning while strict mode is off or debug mode is on.

How SAML users are matched to WordPress accounts

Some users who could sign in with 3.7 are refused by 3.8.0. Check the usernames your IdP sends before upgrading. A refused login shows "The username or email sent by the IdP contains characters that WordPress does not allow, so the login was rejected."

* With the "username" account matcher (the default), the username sent by the IdP must be a valid WordPress login: letters a-z in any case, digits, spaces and `. _ - @`. Usernames with other characters are refused, for example `DOMAIN\user`, `o'brien`, `user+tag` or `José`. Have the IdP send the plain login (`user` instead of `DOMAIN\user`), or use the "email" matcher.
* With either matcher, the email must be an address WordPress keeps unchanged. With the "email" matcher, the username is used only to create new accounts and may contain other characters, but not HTML tags, accents, `%` codes or HTML entities.
* An existing account is used only when its username (or its email, with the "email" matcher) is exactly the value sent by the IdP. Only the case of the letters A-Z may differ. This applies even when "Reject altered usernames and emails" is off.
* On multisite, WordPress stores usernames in lower case, so an IdP username with capital letters still finds its account.
* Spaces before or after the values are ignored.
* Turning off "Reject altered usernames and emails" (on by default) brings back the earlier lookup by the value WordPress would store: for example `DOMAIN\user` finds the account `DOMAINuser` again. Turn it off only if users cannot choose or change their username at the IdP.

New options

* "Reject altered usernames and emails" (on), "Trust site-level SAML settings" (network, off), "Reset local password on first SAML login" (on when registration is open; also revokes application passwords and takes the IdP's email), "Block WordPress registration while SAML is enabled" (off).
* Advanced: "Reject responses to requests this browser did not start" (off), "Accept AES-CBC and 3DES encrypted assertions" and "Accept RSA 1.5 key transport" (both on, as before).
* Role mapping: "Reset role when no mapping matches" (off). A response without the role attribute leaves roles unchanged.

Fixes

* On multisite, users enrolled on a site through SAML keep their role, and "Trigger wp_login hook" and "Multiple role support" are read from each site's settings.
* Role mappings ignore spaces around commas and compare values exactly.
* "Trust URL domains on RelayState" accepts domains separated by commas, spaces or new lines.
* After login, `redirect_to` in the RelayState is decoded once, and the home page is used when there is none.
* The alternative ACS endpoint finds `wp-load.php` when the content folder is moved.
* Malformed SAML messages and metadata problems show an error page instead of a PHP fatal error.
* Every setting is sanitized by type when saved.
* The validation page reports a private key stored in the database correctly and warns when the SP key file can be downloaded. The `php/certs` folder also denies access on Apache 2.4.
* No PHP 8.1+ deprecation notices from the SAML session cookies.

= 3.7.1 =

* Fix open redirect attacks on sso endpoint when user logged. 

= 3.7.0 =
* Add new "Preserve existing roles" option to the Role Mapping section. When enabled, roles resolved by the role mapping are only added to the user, preserving existing roles and per-user capabilities assigned in WordPress (e.g. via plugins like User Role Editor). Note that with this option enabled, roles revoked on the IdP side are not removed in WordPress.
* Add onelogin_saml_show_no_user_error_response filter to allow customize user Provisioning error when user does not exists and Provisioning is disabled
* Add onelogin_saml_after_login_redirect_url filter to allow customize the redirect url after ACS.
* Add onelogin_saml_attrs hook after user creation/update, before storing data on session.
* Make RememberMe option a checkbox, rather than an input text field (field was renamed as well, so this setting needs to be updated after the upgrade, if you had it enabled).
* Add a new setting to prevent accents in emails. sanitize_email in WP versions older than 6.6 will stripe accents, what could be used maliciously to try to impersonate accounts when the email is the SAML identifier. In addition some DB are by default accent-insensitive and could treat accented and non-accented emails as equivalent. When this option is enabled, SAML Responses containing emails with accents will be rejected
* Add a new setting to use the FriendlyName instead the Name
* Add a new setting to allow multiple AttributeNames
* Add a new setting to support setProxyVars, used to trust HTTP_X_FORWARDED_HOST, HTTP_X_FORWARDED_PROTO and HTTP_X_FORWARDED_PORT values
* Add a new setting to allow define a BaseURL in case the SAML plugin resolves wrong the protocol, host, port or path.

= 3.6.0 =
* Update php-saml to 4.3.1 (PHP8 compatibility)

= 3.5.0 =
* Security: Update xmlseclibs to 3.1.4 due CVE-2025-66475
* Update php-saml to 3.8.1

= 3.4.0 =
* Update php-saml to 3.6.1 and xmlseclibs to 3.1.1
* Support Passive mode and don't raise error when passive authentication failed
* Allow set desired target on saml_sso endpoint by the use of a 'target' GET parameter
* Add new parameter to determine if the account was created or already existed
* Add Support for WPS Hide Login
* Use add_query_arg to better adjust login URLs
* Login always returned to frontend page, now if redirect_to is set, redirects there

= 3.3.1 =
* wp_login was triggered with wrong arguments, user object was not initializated
* Minor refactor

= 3.3.0 =
* Add support for Nickname user field
* Fix redirect protection. Absolute URLs failed and only relatives were accepted
* Add support for saml_nameid_name_qualifier and saml_nameid_name_sp_qualifier which fixes detected issues on SLO process with ADFS
* Add to setcookie method the cookie domain, secure flag and httponly
* [#101](https://github.com/onelogin/wordpress-saml/issues/101) SAML request was improperly generated when requestedAuthNContext was empty.
* Replace deprecated method (sanitize_url --> esc_url_raw )
* Support triggering wp_login hook controller by a setting
* Update php-saml to 3.5.0

= 3.2.1 =
* Sanitize inputs
* Update php-saml to 3.4.1
* Fix nameidformat field

= 3.2.0 =
* Avoid untrusted redirections
* Disable SAML on CLI/Cron on ACS and SLS endpoints. Allow custom filter to disable SAML
* Support multi-role
* Fix variable assignment during conditional check
* Swap to `manage_options` for the cap check on the validate page.
* Fix unintentional variable assignment
* Set 1000 as the limit of sites to be managed by SAML network settings

= 3.1.2 =
* Minor fix to extract all sites for the multi-site features

= 3.1.1 =
* Multisites: Add the option to automatically enroll users on sites when a SAML Network setting enabled
* Fix #86. Set default role when not provided only on create action
* Detect Ajax and cron tasks

= 3.1.0 =
* Multisite improvement. Now when multisite is enabled, on the "Network Admin" dashboard appears a "Network SAML Settings" where you can define a SAML template setting, and then inject it in sites. Also will allow you enable/disable multiple sites on a unique view.
* Now the onelogin_saml_keep_local_login will also hide the login form on wp-login.php view. So when on a logout action, we can notify the user with the typical message of 'You are now logged out.' without showing the local login form.
* Update php-saml to 3.3.1
* Update xmlseclibs to 3.0.4

= 3.0.0 =
* Update php-saml to 3.1.0 to make the plugin compatible with PHP7.3
* Overriding user_register will prevent admins to register users, so deactivating that override
* Stop using $blog_id at the is_user_member_of_blog call

= 2.8.0 =
* Update php-saml to 2.14.0
* Remove the use of screen_icon method

= 2.7.1 =
* Fix is_saml_enabled method

= 2.7.0 =
* Make NameID optional

= 2.6.0 =
* Update php-saml to 2.13.0
* Add Status setting in order to enable or disable the plugin (Required on multi-sites environment since the plugin is enabled globally for the network)
* Add 'Remember Me' Login option to Settings
* Fix bug on escaping value for customize_links_saml_login
* If password is disabled.. turn field readonly.. not disable it
* Add ability to expose attributes that come from saml via a WordPress
* On multi-site environment, provision users on specific site if JIT enabled on that site.

= 2.5.0 =
* Update php-saml library to 2.11.0
* Allow WP-CLI to work
* Sanitize SAML settings input
* Add support to SAML NameId Format

= 2.4.7 =
* Fix Signature & Digest algorithm support

= 2.4.6 =
* Fix validate page (debug/strict values were showed wrong)
* Avoid error 500 when accesing ACS URL directly, instead print error.

= 2.4.5 =
* Update php-saml library to 2.10.5
* Fixes some grammatical error
* Use WP to determine wp-content path
* Avoid double site URL concatenation
* Replace deprecated add_contextual_help method
* Signature & Digest algorithm support
* On SP metadata publication validate only SP part.

= 2.4.4 =
* Relax Destination check.
*  On SLS, Print errors, not lastError (it will be printed if debug enabled)

= 2.4.3 =
 * Update php-saml library to [2.10.0](https://github.com/onelogin/php-saml/releases/tag/v2.10.0) (it includes SAML Signature Wrapping attack prevention and other security improvements).
* Fix Idp initiated sign out issue (WP session not closed) [#25](https://github.com/onelogin/wordpress-saml/issues/25)
* Fix Ordering issue with Auth Check for SAML Validation  [#23](https://github.com/onelogin/wordpress-saml/issues/23) 
* Be able to enable lowercase URL encoding (Compatibility issue with ADFS when validating Signatures

= 2.4.2 =
 * Update php-saml library to 2.9.0 (it includes SAML Signature Wrapping attack prevention).

= 2.4.1 =
 * Update php-saml library to 2.8.0

= 2.4.0 =
 * Use the worpress roles API to generate the options for the mappings a nd use these mappings to set the user role. Add Role precedence support.
 * Add alternative ACS URL (WPEngine compatible)
 * Update php-saml library to 2.7.0

= 2.3.1 =
 * Fix SAML link

= 2.3.0 =
 * Uncomment out filter based custom role code
 * Add 'Keep Local login' functionality in order to prompt the normal login form + a SAML link instead of directly execute the SP-initiaited SSO flow
 * Fix changelog
 * Update php-saml library to 2.6.1

= 2.2.0 =
 * Password security issue
 * Add alternative solution/documentation about custom roles (php/functions.php L167)
 * Call exit after any error message or redirection

= 2.1.8 =
 * Improve the role/group support when multiple values on a single attribute statement.
 * Prevent to auto-update the role of the superuser

= 2.1.7 =
 * Add NameIDFormat support.
 * Add requestedAuthnContext support.
 * SessionIndex and nameID is now passed to the IdP
 * Now retrieveParametersFromServer can be activated

= 2.1.6 =
 * Update php-saml library to 2.5.0
 * Remove deprecated method wp_login
 * SLS inprovement

= 2.1.5 =
 * Refactor sso/slo flow

= 2.1.4 =
 * Added stay when slo and forced logn

= 2.1.3 =
 * Updated the php-saml toolkit (now 2.2.0)
 * Added more Customization related to change password, reset password, change mail

= 2.1.2 =
 * Fix minor bugs. Add customRole support (editing php/functions.php file, review commented code)


= 2.1.1 =
 * Fix bug introduced in the reimplementation

= 2.1.0 =
 * Reimplement the plugin architecture (was an independent plugin, now depends on wordpress).
 * Update the php-saml toolkit
 * Improve the i18n support
 * Improve base url and pase path
 * Override user registration or reset password links to link 3rd party (like IdP) urls.
 * Fix bug when role attribute carry a space as attribute

= 2.0.0 =
 * Based on the new php toolkit, added many functionalities: JIT, SLO.

= 1.0.1 =
 * Fixed installation issue.


= 1.0.0 =
 * First version.

== Upgrade Notice ==

= 3.8.0 =
Security release. Requires PHP 8.0 and WordPress 5.6. Some usernames that 3.7 accepted, such as `DOMAIN\user`, are now refused: read "How SAML users are matched to WordPress accounts" in the changelog. Also changes login, logout and multisite behaviour and adds a database table: review the new options before upgrading.
