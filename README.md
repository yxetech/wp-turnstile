# WP Turnstile

Lightweight Cloudflare Turnstile protection for the WordPress login, lost password and registration screens, comments, and Oxygen 6 / Breakdance Forms.

> **Built with AI assistance** for YXETech's own WordPress sites and shared freely **as-is** under GPLv2+. No formal support or warranty is provided, though issues and pull requests are welcome.

- **Repository:** https://github.com/YXETECH/wp-turnstile
- **Version:** 1.3.0

## Features

- Adds a Cloudflare Turnstile widget to any of these, each switched on or off separately under **Settings → Turnstile**:
  - WordPress Login (`wp-login.php`)
  - WordPress Lost Password
  - WordPress Registration
  - WordPress Comments (logged-out visitors only)
  - Oxygen 6 / Breakdance Forms (for example a Contact Us form)
  - The Oxygen 6 / Breakdance Login Form (covered by the WordPress Login setting)
- Checks every submission on the server with Cloudflare's `siteverify` service. If Cloudflare does not confirm success, the submission is rejected ("fail closed").
- Widget theme: Auto, Light or Dark.
- The Secret Key is stored but never shown again after saving, never printed into a page and never logged.
- **Clear Saved Keys** button to remove the saved keys so you can enter new ones.
- **Test Your Keys** box with a live Turnstile widget that checks the Site Key and Secret Key against Cloudflare.
- Optional keys in `wp-config.php`, and an emergency kill switch if you get locked out.
- Optional debug logging of failed checks (Cloudflare error codes only).
- **Turn off XML-RPC logins** (on by default): XML-RPC cannot show a Turnstile check, so logins through XML-RPC are turned off unless you untick this setting. Pingbacks are not affected.
- The visitor IP sent to Cloudflare is taken from the `CF-Connecting-IP` header only when the request really came from a Cloudflare server. Otherwise the connecting address is used, so visitors cannot fake their IP.
- Login protection covers `wp-login.php` and the Oxygen 6 / Breakdance Login Form. REST API, application passwords, WP-CLI, cron and the Oxygen MCP / OAuth connector are not blocked.

All five form types are protected by default once both keys are saved.

## How it works

1. The widget is shown on each protected form you enabled.
2. When the form is submitted, the browser sends a one-time token in the field `cf-turnstile-response`.
3. The server sends that token and the Secret Key to Cloudflare. If Cloudflare does not answer success, the submission is rejected with "Verification failed. Please complete the security check and try again."

For Oxygen / Breakdance Forms, the check runs before the form handler stores or emails anything. After a form shows a success or error message, the widget is reset so the visitor gets a fresh token (Turnstile tokens can only be used once).

## Requirements

- WordPress 6.3 or later (the plugin loads Cloudflare's script with the deferred loading option added in WordPress 6.3).
- PHP 7.0 or later.
- A free Cloudflare account to create a Turnstile widget (the site itself does not have to use Cloudflare).
- For form protection: Oxygen 6 or Breakdance with its Forms feature.

## Installation

1. Download `wp-turnstile-v1.3.0.zip` from the [Releases](https://github.com/YXETECH/wp-turnstile/releases) page.
2. In WordPress, go to **Plugins → Add New → Upload Plugin**, choose the zip, click **Install Now**, then **Activate**.
3. In Cloudflare, create a Turnstile widget that lists this site's hostname, and copy its **Site Key** and **Secret Key**.

## Enter the keys (Settings → Turnstile)

1. Paste the **Site Key** and **Secret Key**.
2. Tick which forms to protect, and choose a widget theme if you like.
3. Click **Save Changes**. The keys apply immediately.

After saving:
- The **Site Key** stays visible so you can see what is set.
- The **Secret Key** is never shown again. It appears as a locked box `•••••••••••••••• (Saved)` with a green **Secret Key Saved** label.
- Changing other settings and saving keeps the saved Secret Key. A blank field never wipes it.

Until both keys are set, Turnstile is not enforced anywhere.

## Test your keys

Once both keys are set, a **Test Your Keys** box appears below **Clear Saved Keys**.

1. Look at the live widget in the box. A checkbox or green tick means the Site Key works on this domain. An error means the Site Key is wrong or this hostname is not listed on the widget in Cloudflare.
2. Complete the check, then click **Test Verification**.
3. The result appears at the top of the box: green "Turnstile verification passed!", or red "Turnstile verification failed." with Cloudflare's error code(s) and a short explanation.
4. Each check works only once. Reload the page to test again.

Cloudflare's script loads only on this settings page, not on other admin pages.

## Change the keys

1. Click **Clear Saved Keys** and confirm.
2. Both saved keys are removed and the fields unlock. Other settings are kept.
3. Enter the new Site Key and Secret Key, then click **Save Changes**.

Clearing the keys pauses Turnstile protection until new keys are saved.

## Optional: keys in wp-config.php

If these lines are in `wp-config.php`, they override the keys saved on the settings page:

```php
define( 'WP_TURNSTILE_SITE_KEY',   'your-site-key' );
define( 'WP_TURNSTILE_SECRET_KEY', 'your-secret-key' );
```

The settings page then shows a notice, the Site Key read-only, and the Secret Key masked.

## Where keys are stored

Keys entered on the settings page are saved in the WordPress option `wp_turnstile_settings` as plain text in the database. Since 1.3.0 this option is not autoloaded, so it is not loaded on every page request; settings saved by older versions are switched over automatically. They are not encrypted on purpose: encryption would depend on the WordPress salts, and changing the salts would break the keys. Anyone who can read the database or a database backup could see the Secret Key, so if that matters to you, use the `wp-config.php` constants instead.

## Locked out of wp-admin?

Add to `wp-config.php`:

```php
define( 'WP_TURNSTILE_DISABLED', true );
```

Or rename the folder `wp-content/plugins/wp-turnstile` over SFTP/SSH.

## Debug logging

Turn on **Debug logging** on the settings page. Failed checks are written to the PHP error log starting with `[WP Turnstile]`, with the form, HTTP status and Cloudflare error codes only. Keys and tokens are never logged.

| Error code | Meaning |
|---|---|
| `missing-input-secret` | Secret Key not sent (empty). |
| `invalid-input-secret` | Secret Key is wrong or belongs to another widget. |
| `missing-input-response` | No token arrived: the widget did not render, was blocked, or a bot posted directly. |
| `invalid-input-response` / `timeout-or-duplicate` | Token is bad, expired (about 5 minutes) or already used. |
| `wp-error` / `http-error` | The site could not reach Cloudflare. Check the hosting firewall or outbound HTTPS. |

If the widget itself shows an error, make sure the site's hostname is listed on the Turnstile widget in Cloudflare.

## Uninstall

Deleting the plugin from the **Plugins** screen removes its saved settings, including the saved keys.

## Changelog

### 1.3.0
- Security: the Oxygen 6 / Breakdance Login Form now requires the Turnstile check too. Before, it sent logins through a different route that skipped the check on `wp-login.php`.
- Security: the `CF-Connecting-IP` header is now trusted only when the request comes from a Cloudflare IP address, so it can no longer be faked to hide the real visitor IP.
- Security: the saved settings, which include the Secret Key, are no longer autoloaded on every page request. Settings saved by 1.2.1 and 1.2.2 are switched over automatically, and the saved keys and choices are kept.
- Added a **Turn off XML-RPC logins** setting, on by default. XML-RPC cannot show a Turnstile check, so leaving it on stops logins through XML-RPC. Untick it only if you use an app that signs in with XML-RPC. Pingbacks are not affected.
- Keeps the 1.2.2 changes: header and footer templates found by post type, `wp_turnstile` internal names, and `uninstall.php`.

### 1.2.2
- Fixed: when looking for a form in the site header or footer, the plugin checked two fixed post IDs (12 and 14). It now finds the Oxygen 6 / Breakdance header and footer templates by their post type, so this works on any site.
- Cleanup: renamed internal `pw_` names (settings group, field IDs, a JavaScript flag) to `wp_turnstile` names. No change in behaviour.
- Added `uninstall.php` so deleting the plugin removes its saved settings and keys.
- Prepared for GitHub: author set to YXETech, license details added.

### 1.2.1
- Fixed a bug where **Clear Saved Keys** removed the Site Key but the Secret Key stayed saved (and its box stayed locked).

### Earlier versions
- 1.2.0 and earlier: settings page for the keys, hidden Secret Key, live key test, and protection for login, lost password, registration, comments and Oxygen / Breakdance Forms.

## License

GPLv2 or later. See [LICENSE](LICENSE).

---
Steve Grok
