# IAM Digital Services SAML SSO for WordPress (old OneLogin SAML SSO)

SAML 2.0 single sign-on for WordPress and multisite. Users sign in with the account they already have at
their identity provider (IdP), protected by its password policy, multi-factor authentication or passkeys,
and WordPress accounts follow the directory: they are created, updated and given roles from the
attributes the IdP sends.

It works with Microsoft Entra ID (Azure AD), Okta, Google Workspace, AD FS, Keycloak, OneLogin,
PingFederate, Shibboleth, SimpleSAMLphp and any other SAML 2.0 identity provider.

The plugin was created by OneLogin and is now maintained by [IAM Digital Services](https://iamdigitalservices.com),
the maintainers of the open source SAML toolkits. It is built on
[php-saml](https://github.com/SAML-Toolkits/php-saml), bundled with the plugin.

- WordPress.org: https://wordpress.org/plugins/onelogin-saml-sso/
- Changelog: [`onelogin-saml-sso/readme.txt`](onelogin-saml-sso/readme.txt)

## Features

**Single sign-on**
- Login started from WordPress (SP-initiated) or from the IdP's app portal (IdP-initiated).
- Single Logout (SLO), started by WordPress or by the IdP.
- "Force SAML login" for the whole site, or a SAML link next to the WordPress login form.
- Service provider metadata at `/wp-login.php?saml_metadata` and a page that validates the settings.

**User provisioning**
- Just-in-time provisioning: accounts are created at the first SAML login.
- Email, first name, last name, nickname and roles updated at every login.
- Attribute mapping by Name or FriendlyName, with multi-valued attributes.
- Role mapping from IdP groups to WordPress roles: several roles per user, groups split with a regular
  expression, role precedence, and an option to keep the roles given in WordPress.
- Accounts matched by username or by email.

**Account security**
- "Prevent local login" refuses every password login (login form, XML-RPC, application passwords and
  other plugins' login forms), with an emergency switch in `wp-config.php`.
- Users can be stopped from changing their email or password, resetting their password or registering.
- Optionally, the local password of an existing account is reset at its first SAML login.

**SAML security**
- Signed and encrypted assertions, signed AuthnRequest and logout messages, SHA-256 by default.
- Strict validation, replay protection (each assertion is accepted only once) and an optional check that
  a response answers a request the same browser started.
- The service provider private key can be kept in the database or in files outside the web root.

**Multisite**
- Network settings that can be copied to every site, or settings per site.
- SAML enabled per site from the network admin, and global just-in-time provisioning.
- A site's own SAML settings cannot sign in super admins or users of other sites, unless the network
  trusts site-level settings.

**For developers**
- Filters and actions: `onelogin_saml_attrs`, `onelogin_saml_attrs_pre_setup_user`,
  `onelogin_saml_after_login_redirect_url`, `onelogin_saml_show_no_user_error_response`,
  `onelogin_saml_allow_local_login`, `onelogin_saml_public_ajax_actions` and `onelogin_disable_saml_sso`.

## Requirements

- WordPress 5.6 or later (single site or multisite).
- PHP 8.0 or later, with the `openssl`, `dom` and `zlib` extensions.
- HTTPS is strongly recommended.

## Installation

From WordPress: Plugins > Add New, search for "SAML SSO", install and activate.

From this repository: copy the `onelogin-saml-sso` folder into `wp-content/plugins/` and activate it.
The libraries it needs are bundled; there is nothing to install with Composer.

## Configuration

1. Open Settings > SSO/SAML Settings (on multisite, the "Network SAML Settings" menu of the network admin).
2. Enter the IdP Entity ID, Single Sign On Service URL, Single Log Out Service URL and X.509 certificate,
   from the metadata of your IdP.
3. Register WordPress at the IdP with the metadata at `https://your-site/wp-login.php?saml_metadata`
   (Assertion Consumer Service: `https://your-site/wp-login.php?saml_acs`, Single Logout:
   `https://your-site/wp-login.php?saml_sls`).
4. Map the IdP attributes (at least the username or the email) and, if wanted, the roles.
5. Check "Enable", save, and validate the settings with the link at the top of the settings page.
6. Test a SAML login in a private window while keeping your administrator session open, before turning
   on "Force SAML login" or "Prevent local login".

### WP Engine and similar hosts

Some hosts cache plugins and protect `wp-login.php`. Ask them to exclude this plugin from the cache and to
allow HTTP POST requests to `wp-login.php` from the IdP.

## Security

Please report vulnerabilities privately, not in a public issue: use
[Report a vulnerability](https://github.com/SAML-Toolkits/wordpress-saml/security/advisories/new) in the
Security tab of this repository, or write to contact@iamdigitalservices.com.

Updating to the latest version is always recommended. Releases with security fixes:

- **3.8.0**: security release (php-saml 4.6.0, xmlseclibs 4.0.2, PHP 8.0 and WordPress 5.6 required).
  Some usernames that 3.7 accepted are now refused: read "How SAML users are matched to WordPress
  accounts" in the [changelog](onelogin-saml-sso/readme.txt) before upgrading.
- **3.7.1**: open redirect on the SSO endpoint for logged-in users.
- **3.5.0**: xmlseclibs 3.1.4 (CVE-2025-66475).
- **3.2.0**: RelayState redirection.
- **3.0.0**: XML entity expansion (XEE) denial of service.
- **2.4.3**: signature wrapping and other validations.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
