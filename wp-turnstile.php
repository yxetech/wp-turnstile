<?php
/**
 * Plugin Name: WP Turnstile
 * Description: Lightweight Cloudflare Turnstile protection for WordPress login, lost password, registration, comments, and Oxygen / Breakdance Forms.
 * Version:     1.3.0
 * Author:      YXETech
 * Author URI:  https://yxetech.net
 * Plugin URI:  https://github.com/YXETECH/wp-turnstile
 * License:     GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 *
 * ============================================================================
 * WP TURNSTILE - MANUAL DEBUGGING GUIDE
 * ============================================================================
 *
 * WHAT IT DOES
 *   1. Shows a Cloudflare Turnstile widget on the protected forms you enable
 *      under Settings -> Turnstile.
 *   2. When the form is submitted, the browser sends a one-time token in the
 *      field "cf-turnstile-response".
 *   3. The server sends that token + the Secret Key to Cloudflare's
 *      "siteverify" endpoint. If Cloudflare does not say success, the
 *      submission is rejected (fail closed).
 *
 * KEYS (two ways - either works)
 *   A) Settings -> Turnstile (easiest): type the Site Key and Secret Key,
 *      click "Save Changes". The Site Key stays visible. The Secret Key is
 *      stored but never shown again (it shows as "******** (Saved)").
 *      To change the keys, click "Clear Saved Keys", then enter new ones.
 *   B) wp-config.php (optional override):
 *        define( 'WP_TURNSTILE_SITE_KEY',   'your-site-key' );
 *        define( 'WP_TURNSTILE_SECRET_KEY', 'your-secret-key' );
 *      A defined constant always wins over the key saved in Settings, and the
 *      Settings page then shows that key as read-only.
 *   Where keys are stored: keys entered in Settings are kept in the normal
 *   WordPress option "wp_turnstile_settings" (plain text in the database,
 *   like most plugins do). They are NOT encrypted on purpose: encryption
 *   would need the WordPress salts, so rotating salts would break the keys
 *   and lock people out. The Secret Key is never printed into any page,
 *   never logged, and never sent to the browser. Anyone who can read the
 *   database or a DB backup could see it, so if that matters, use option B.
 *
 * EMERGENCY KILL SWITCH (if you get locked out of wp-admin)
 *   Add this line to wp-config.php (above "stop editing"):
 *       define( 'WP_TURNSTILE_DISABLED', true );
 *   Turnstile is then skipped everywhere and you can log in normally.
 *   You can also deactivate the plugin by renaming its folder over SFTP/SSH:
 *       wp-content/plugins/wp-turnstile  ->  wp-turnstile.off
 *
 * TEST YOUR KEYS (Settings -> Turnstile)
 *   Once both keys are set, a "Test Your Keys" box appears on the settings
 *   page with a live Turnstile widget. If the widget shows an error instead
 *   of a checkbox/tick, the Site Key is wrong or this hostname is not listed
 *   on the widget in Cloudflare. Complete the check and click
 *   "Test Verification": the plugin sends the token to Cloudflare exactly as
 *   a real form would and shows a green pass or a red fail with the error
 *   codes. Cloudflare's script is only loaded on this one admin page.
 *
 * SAFETY FOR AUTOMATION
 *   Login protection only runs on an interactive wp-login.php POST that
 *   contains the username field ("log"). REST API, XML-RPC, application
 *   passwords, WP-CLI, cron, and the Oxygen MCP / OAuth connector never go
 *   through that path, so they are never blocked.
 *
 * READING CLOUDFLARE siteverify ERROR CODES
 *   Turn on "Debug logging" in Settings -> Turnstile. Failures are written to
 *   the PHP error log with the prefix [WP Turnstile]. Keys and tokens
 *   are never logged. Common "error-codes":
 *     missing-input-secret   Secret Key not sent (empty/undefined constant).
 *     invalid-input-secret   Secret Key is wrong or belongs to another widget.
 *     missing-input-response No token arrived - widget did not render, was
 *                            blocked (ad blocker), or a bot posted directly.
 *     invalid-input-response Token is bad, expired (older than ~5 minutes),
 *                            or was already used once.
 *     timeout-or-duplicate   Same as above: token expired or reused.
 *     bad-request            Malformed request to Cloudflare.
 *     internal-error         Cloudflare-side problem; user can retry.
 *     http-error / wp-error  The site could not reach Cloudflare (timeout,
 *                            outbound HTTPS blocked). Check hosting firewall.
 *   Hostname problems: in the Cloudflare dashboard the widget must list this
 *   site's hostname (e.g. example.com), otherwise the widget shows
 *   an error and no token is produced.
 * ============================================================================
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WP_Turnstile_Guard {

	const OPT     = 'wp_turnstile_settings';
	const VERIFY  = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
	const API_JS  = 'https://challenges.cloudflare.com/turnstile/v0/api.js';
	const MESSAGE = 'Verification failed. Please complete the security check and try again.';

	/** Per-request cache so one submission is verified with Cloudflare only once. */
	private static $checked = null;
	/** Error codes from the last failed verify() call (safe diagnostics, no keys). */
	private static $last_codes = array();
	/**
	 * True only while the "Clear Saved Keys" handler is writing the option.
	 * Why: register_setting() makes WordPress run sanitize() on EVERY
	 * update_option() of our option, including the one in handle_clear_keys().
	 * sanitize() normally keeps the old Secret Key when the new one is blank,
	 * which would silently put the cleared secret back. This flag tells
	 * sanitize() that a blank key really means "remove it".
	 */
	private static $clearing_keys = false;
	/** Result of the admin "Test Verification" (array) or null. */
	private static $test_result = null;
	/** Set true when a Breakdance form renders, so the script is enqueued only then. */
	private static $bd_form_seen = false;

	/* ---------------------------------------------------------------------
	 * Settings & keys
	 * ------------------------------------------------------------------ */

	public static function defaults() {
		return array(
			'login'    => 1,
			'lostpass' => 1,
			'register' => 1,
			'comment'  => 1,
			'bdforms'  => 1,
			'xmlrpc_block' => 1, // Turn off XML-RPC logins (on by default).
			'theme'    => 'auto',
			'debug'    => 0,
			'site_key' => '',
			'secret_key' => '',
		);
	}

	public static function settings() {
		$saved = get_option( self::OPT, array() );
		return array_merge( self::defaults(), is_array( $saved ) ? $saved : array() );
	}

	public static function site_key() {
		if ( defined( 'WP_TURNSTILE_SITE_KEY' ) && WP_TURNSTILE_SITE_KEY ) {
			return (string) WP_TURNSTILE_SITE_KEY;
		}
		$s = self::settings();
		return (string) $s['site_key'];
	}

	public static function secret_key() {
		if ( defined( 'WP_TURNSTILE_SECRET_KEY' ) && WP_TURNSTILE_SECRET_KEY ) {
			return (string) WP_TURNSTILE_SECRET_KEY;
		}
		$s = self::settings();
		return (string) $s['secret_key'];
	}

	/** Is protection switched on for this area? Needs keys, kill switch off. */
	public static function enabled( $area ) {
		if ( defined( 'WP_TURNSTILE_DISABLED' ) && WP_TURNSTILE_DISABLED ) {
			return false;
		}
		$s = self::settings();
		return ! empty( $s[ $area ] ) && '' !== self::site_key() && '' !== self::secret_key();
	}

	/* ---------------------------------------------------------------------
	 * Boot: register hooks
	 * ------------------------------------------------------------------ */

	public static function boot() {
		add_action( 'admin_menu', array( __CLASS__, 'admin_menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'register_settings' ) );
		// Keep the saved settings (which hold the Secret Key) out of the autoloaded options.
		add_action( 'plugins_loaded', array( __CLASS__, 'migrate_autoload' ) );
		add_action( 'added_option', array( __CLASS__, 'keep_autoload_off' ) );
		add_action( 'updated_option', array( __CLASS__, 'keep_autoload_off' ) );
		// Optional: turn off XML-RPC logins (XML-RPC cannot show a Turnstile check).
		add_filter( 'xmlrpc_enabled', array( __CLASS__, 'filter_xmlrpc_enabled' ) );
		add_action( 'admin_post_wp_turnstile_clear_keys', array( __CLASS__, 'handle_clear_keys' ) );
		add_action( 'admin_post_wp_turnstile_test', array( __CLASS__, 'handle_test' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'admin_assets' ) );

		// WordPress login screen (wp-login.php).
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'login_assets' ) );
		add_action( 'login_form', array( __CLASS__, 'render_login_widget' ) );
		add_filter( 'authenticate', array( __CLASS__, 'check_login' ), 30, 1 );
		add_action( 'lostpassword_form', array( __CLASS__, 'render_lostpass_widget' ) );
		add_action( 'lostpassword_post', array( __CLASS__, 'check_lostpass' ), 10, 1 );
		add_action( 'register_form', array( __CLASS__, 'render_register_widget' ) );
		add_filter( 'registration_errors', array( __CLASS__, 'check_register' ), 10, 1 );

		// Front end: comments + Oxygen/Breakdance forms.
		add_action( 'wp_enqueue_scripts', array( __CLASS__, 'front_assets' ), 20 );
		add_filter( 'comment_form_submit_button', array( __CLASS__, 'render_comment_widget' ), 10, 1 );
		add_filter( 'preprocess_comment', array( __CLASS__, 'check_comment' ) );

		// Breakdance Forms render hooks (inside the <form>): before the footer
		// buttons (just above Submit).
		add_action( 'breakdance_form_before_footer', array( __CLASS__, 'render_bd_widget' ) );
		// Server-side: runs before the AJAX handler stores or emails anything.
		add_action( 'wp_ajax_breakdance_form_custom', array( __CLASS__, 'check_bd_form' ), 1 );
		add_action( 'wp_ajax_nopriv_breakdance_form_custom', array( __CLASS__, 'check_bd_form' ), 1 );
		// Breakdance Login Form submits to admin-ajax.php as breakdance_form_login (not wp-login.php).
		// Priority 1 runs before Breakdance's own login handler.
		add_action( 'wp_ajax_breakdance_form_login', array( __CLASS__, 'check_bd_login' ), 1 );
		add_action( 'wp_ajax_nopriv_breakdance_form_login', array( __CLASS__, 'check_bd_login' ), 1 );
		// Extra safety net: field validation (no-op if already verified above).
		add_filter( 'breakdance_form_validate_field', array( __CLASS__, 'check_bd_field' ), 10, 2 );
	}

	/* ---------------------------------------------------------------------
	 * Widget rendering & scripts
	 * ------------------------------------------------------------------ */

	/** The widget HTML. Turnstile adds a hidden input "cf-turnstile-response". */
	public static function widget_html( $context ) {
		$s = self::settings();
		$widget = sprintf(
			'<div class="cf-turnstile wp-turnstile wp-turnstile--%s" data-sitekey="%s" data-theme="%s" style="margin:12px 0;max-width:100%%;"></div>',
			esc_attr( $context ),
			esc_attr( self::site_key() ),
			esc_attr( $s['theme'] )
		);
		// Breakdance forms use a flex container where each field needs full width so the 300px Turnstile box is not clipped.
		if ( 'bdform' === $context ) {
			return '<div class="breakdance-form-field wp-turnstile-wrap" style="width:100%;flex:0 0 100%;">' . $widget . '</div>';
		}
		return $widget;
	}

	public static function enqueue_api() {
		wp_enqueue_script( 'cf-turnstile', self::API_JS, array(), null, array( 'strategy' => 'defer', 'in_footer' => true ) );
	}

	/** Which wp-login.php screen is being shown? */
	private static function login_action() {
		return isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : 'login';
	}

	public static function login_assets() {
		$a = self::login_action();
		if ( in_array( $a, array( 'login', '' ), true ) && self::enabled( 'login' ) ) {
			self::enqueue_api();
		} elseif ( in_array( $a, array( 'lostpassword', 'retrievepassword' ), true ) && self::enabled( 'lostpass' ) ) {
			self::enqueue_api();
		} elseif ( 'register' === $a && self::enabled( 'register' ) ) {
			self::enqueue_api();
		}
	}

	public static function render_login_widget() {
		if ( self::enabled( 'login' ) ) {
			echo self::widget_html( 'login' ); // phpcs:ignore
		}
	}

	public static function render_lostpass_widget() {
		if ( self::enabled( 'lostpass' ) ) {
			echo self::widget_html( 'lostpass' ); // phpcs:ignore
		}
	}

	public static function render_register_widget() {
		if ( self::enabled( 'register' ) ) {
			echo self::widget_html( 'register' ); // phpcs:ignore
		}
	}

	public static function render_comment_widget( $button ) {
		if ( self::enabled( 'comment' ) && ! is_user_logged_in() ) {
			$button = self::widget_html( 'comment' ) . $button;
		}
		return $button;
	}

	/** True when this page will show a comment form to a logged-out visitor. */
	private static function comment_form_visible() {
		return self::enabled( 'comment' ) && is_singular() && comments_open() && ! is_user_logged_in();
	}

	/** Widgets already printed, keyed per form, to avoid duplicates. */
	private static $bd_printed = array();

	public static function render_bd_widget( $form = null ) {
		// Shown when Breakdance forms are protected, or when login is protected
		// (the Breakdance Login Form needs the widget too).
		if ( ! self::bd_widget_needed() ) {
			return;
		}
		$id = is_object( $form ) ? spl_object_hash( $form ) : ( is_array( $form ) ? md5( serialize( array_keys( $form ) ) . count( self::$bd_printed ) ) : 'f' . count( self::$bd_printed ) );
		if ( isset( self::$bd_printed[ $id ] ) ) {
			return;
		}
		self::$bd_printed[ $id ] = true;
		self::$bd_form_seen      = true;
		echo self::widget_html( 'bdform' ); // phpcs:ignore
		self::print_late_assets();
	}


	/**
	 * Forms normally render before wp_footer, so a normal enqueue works. If a
	 * form renders later (e.g. in the footer template), print the scripts now.
	 */
	private static function print_late_assets() {
		static $done = false;
		if ( $done ) {
			return;
		}
		if ( did_action( 'wp_enqueue_scripts' ) && ! wp_script_is( 'cf-turnstile', 'done' ) ) {
			self::enqueue_api();
			wp_enqueue_script( 'wp-turnstile-reset', false );
		}
		if ( did_action( 'wp_print_footer_scripts' ) || doing_action( 'wp_footer' ) ) {
			$done = true;
			wp_print_scripts( 'cf-turnstile' );
			echo self::reset_js_tag(); // phpcs:ignore
		}
	}

	public static function front_assets() {
		if ( self::comment_form_visible() ) {
			self::enqueue_api();
		}
		// Breakdance forms: detect on this page via Oxygen's rendered output.
		if ( self::bd_widget_needed() && self::page_has_bd_form() ) {
			self::$bd_form_seen = true;
			self::enqueue_api();
		}
		if ( self::$bd_form_seen ) {
			wp_register_script( 'wp-turnstile-reset', false, array(), null, true );
			wp_enqueue_script( 'wp-turnstile-reset' );
			wp_add_inline_script( 'wp-turnstile-reset', self::reset_js() );
		}
	}

	/** Look for a Breakdance form in the current page/template tree data. */
	private static function page_has_bd_form() {
		$ids = array();
		if ( is_singular() ) {
			$ids[] = get_queried_object_id();
		}
		if ( is_front_page() ) {
			$ids[] = (int) get_option( 'page_on_front' );
		}
		// Header / footer templates may also hold a form. Find them by post type
		// (Oxygen 6 / Breakdance) instead of assuming fixed post IDs.
		$template_types = array_values( array_filter(
			array( 'oxygen_header', 'oxygen_footer', 'breakdance_header', 'breakdance_footer' ),
			'post_type_exists'
		) );
		if ( $template_types ) {
			$tpl_ids = get_posts( array(
				'post_type'              => $template_types,
				'post_status'            => 'publish',
				'posts_per_page'         => 50,
				'fields'                 => 'ids',
				'no_found_rows'          => true,
				'update_post_term_cache' => false,
			) );
			foreach ( $tpl_ids as $tpl ) {
				$ids[] = (int) $tpl;
			}
		}
		foreach ( array_unique( array_filter( $ids ) ) as $id ) {
			foreach ( array( '_oxygen_data', '_breakdance_data' ) as $meta ) {
				$data = get_post_meta( $id, $meta, true );
				if ( $data && false !== preg_match( '/FormBuilder|LoginForm/', is_string( $data ) ? $data : wp_json_encode( $data ) ) ) {
					return true;
				}
			}
			$post = get_post( $id );
			if ( $post && has_shortcode( (string) $post->post_content, 'breakdance_form' ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Turnstile tokens are single-use. After any Breakdance form response
	 * (success or error message appears next to the form) reset the widget so
	 * the visitor gets a fresh token and can try again.
	 */
	private static function reset_js() {
		return "(function(){if(window.wpTurnstileReset)return;window.wpTurnstileReset=1;"
			. "new MutationObserver(function(m){m.forEach(function(r){r.addedNodes.forEach(function(n){"
			. "if(n.nodeType===1&&n.classList&&n.classList.contains('breakdance-form-message')&&window.turnstile){"
			. "document.querySelectorAll('.wp-turnstile--bdform').forEach(function(w){try{turnstile.reset(w)}catch(e){}});"
			. "}});});}).observe(document.documentElement,{childList:true,subtree:true});})();";
	}

	private static function reset_js_tag() {
		return '<script>' . self::reset_js() . '<\/script>';
	}

	/* ---------------------------------------------------------------------
	 * Server-side verification
	 * ------------------------------------------------------------------ */

	/**
	 * Cloudflare's published IP ranges.
	 * WHERE TO UPDATE: if Cloudflare ever changes its ranges, copy the new lists from
	 * https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6 into the two lists below.
	 * (Checked against those pages on 24 Dec 2026.)
	 */
	private static function cloudflare_ranges() {
		return array(
			// IPv4
			'173.245.48.0/20',
			'103.21.244.0/22',
			'103.22.200.0/22',
			'103.31.4.0/22',
			'141.101.64.0/18',
			'108.162.192.0/18',
			'190.93.240.0/20',
			'188.114.96.0/20',
			'197.234.240.0/22',
			'198.41.128.0/17',
			'162.158.0.0/15',
			'104.16.0.0/13',
			'104.24.0.0/14',
			'172.64.0.0/13',
			'131.0.72.0/22',
			// IPv6
			'2400:cb00::/32',
			'2606:4700::/32',
			'2803:f800::/32',
			'2405:b500::/32',
			'2405:8100::/32',
			'2a06:98c0::/29',
			'2c0f:f248::/32',
		);
	}

	/** Is this IP address inside one CIDR range (works for IPv4 and IPv6)? */
	private static function ip_in_range( $ip, $cidr ) {
		$parts = explode( '/', $cidr );
		if ( 2 !== count( $parts ) ) {
			return false;
		}
		$ip_bin  = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$net_bin = @inet_pton( $parts[0] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $ip_bin || false === $net_bin || strlen( $ip_bin ) !== strlen( $net_bin ) ) {
			return false; // One is IPv4 and the other IPv6, or invalid.
		}
		$bits  = (int) $parts[1];
		$bytes = intdiv( $bits, 8 );
		$rest  = $bits % 8;
		if ( $bytes > 0 && 0 !== substr_compare( $ip_bin, substr( $net_bin, 0, $bytes ), 0, $bytes ) ) {
			return false;
		}
		if ( $rest > 0 ) {
			$mask = ( 0xFF << ( 8 - $rest ) ) & 0xFF;
			if ( ( ord( $ip_bin[ $bytes ] ) & $mask ) !== ( ord( $net_bin[ $bytes ] ) & $mask ) ) {
				return false;
			}
		}
		return true;
	}

	/** Did this request really arrive through Cloudflare? */
	private static function request_came_through_cloudflare() {
		if ( empty( $_SERVER['REMOTE_ADDR'] ) ) {
			return false;
		}
		$remote = filter_var( trim( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ), FILTER_VALIDATE_IP );
		if ( ! $remote ) {
			return false;
		}
		foreach ( self::cloudflare_ranges() as $range ) {
			if ( self::ip_in_range( $remote, $range ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Visitor IP. The CF-Connecting-IP header is only trusted when the request
	 * really came from a Cloudflare server (REMOTE_ADDR in Cloudflare's ranges).
	 * Otherwise anyone could fake that header, so REMOTE_ADDR is used instead.
	 */
	private static function client_ip() {
		if ( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && self::request_came_through_cloudflare() ) {
			$ip = filter_var( trim( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ), FILTER_VALIDATE_IP );
			if ( $ip ) {
				return $ip;
			}
		}
		if ( ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
			$ip = filter_var( trim( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ), FILTER_VALIDATE_IP );
			if ( $ip ) {
				return $ip;
			}
		}
		return '';
	}

	/**
	 * Verify the posted token with Cloudflare. Returns true only on success.
	 * Result is cached for the request (tokens are single-use at Cloudflare).
	 */
	public static function verify( $context ) {
		if ( null !== self::$checked ) {
			return self::$checked;
		}
		$token = isset( $_POST['cf-turnstile-response'] ) ? trim( (string) wp_unslash( $_POST['cf-turnstile-response'] ) ) : '';
		if ( '' === $token || strlen( $token ) > 2048 ) {
			self::$last_codes = array( 'missing-input-response' );
			self::log( $context, 0, array( 'missing-input-response' ) );
			return self::$checked = false;
		}
		$body = array(
			'secret'   => self::secret_key(),
			'response' => $token,
		);
		$ip = self::client_ip();
		if ( $ip ) {
			$body['remoteip'] = $ip;
		}
		$res = wp_remote_post( self::VERIFY, array( 'timeout' => 5, 'body' => $body ) );
		if ( is_wp_error( $res ) ) {
			self::$last_codes = array( 'wp-error' );
			self::log( $context, 0, array( 'wp-error' ) );
			return self::$checked = false; // Fail closed.
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$data = json_decode( wp_remote_retrieve_body( $res ), true );
		$ok   = ( 200 === $code && is_array( $data ) && true === ( $data['success'] ?? false ) );
		if ( ! $ok ) {
			$codes = is_array( $data ) && isset( $data['error-codes'] ) ? (array) $data['error-codes'] : array( 200 === $code ? 'bad-response' : 'http-error' );
			self::$last_codes = $codes;
			self::log( $context, $code, $codes );
		}
		return self::$checked = $ok;
	}

	/** Safe diagnostics only: never logs keys or tokens. */
	private static function log( $context, $code, $codes ) {
		$s = self::settings();
		if ( empty( $s['debug'] ) ) {
			return;
		}
		$codes = array_map( 'sanitize_key', $codes );
		error_log( sprintf( '[WP Turnstile] %s failed: HTTP %d, error-codes: %s', $context, $code, implode( ',', $codes ) ) );
	}

	/* ---------------------------------------------------------------------
	 * Checks for each protected area
	 * ------------------------------------------------------------------ */

	/**
	 * WP login. Only enforce on an interactive wp-login.php POST with the
	 * username field present. REST, XML-RPC, app passwords, WP-CLI, cron and
	 * the Oxygen MCP connector authenticate differently and are skipped.
	 */
	public static function check_login( $user ) {
		if ( ! self::enabled( 'login' ) ) {
			return $user;
		}
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) || ! isset( $_POST['log'] ) ) {
			return $user;
		}
		if ( ( defined( 'DOING_AJAX' ) && DOING_AJAX ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST )
			|| ( defined( 'WP_CLI' ) && WP_CLI ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST )
			|| ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
			return $user;
		}
		global $pagenow;
		$script = isset( $_SERVER['SCRIPT_NAME'] ) ? basename( wp_unslash( $_SERVER['SCRIPT_NAME'] ) ) : '';
		if ( 'wp-login.php' !== $pagenow && 'wp-login.php' !== $script ) {
			return $user;
		}
		if ( ! self::verify( 'login' ) ) {
			return new WP_Error( 'wp_turnstile_failed', '<strong>Error:</strong> ' . esc_html( self::MESSAGE ) );
		}
		return $user;
	}

	public static function check_lostpass( $errors ) {
		if ( self::enabled( 'lostpass' ) && 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) && ! self::verify( 'lostpassword' ) ) {
			$errors->add( 'wp_turnstile_failed', '<strong>Error:</strong> ' . esc_html( self::MESSAGE ) );
		}
	}

	public static function check_register( $errors ) {
		if ( self::enabled( 'register' ) && ! self::verify( 'register' ) ) {
			$errors->add( 'wp_turnstile_failed', '<strong>Error:</strong> ' . esc_html( self::MESSAGE ) );
		}
		return $errors;
	}

	public static function check_comment( $commentdata ) {
		// Logged-in users and trackback/pingback entries are not challenged.
		$type = $commentdata['comment_type'] ?? 'comment';
		if ( self::enabled( 'comment' ) && ! is_user_logged_in() && in_array( $type, array( '', 'comment' ), true ) && ! self::verify( 'comment' ) ) {
			wp_die( esc_html( self::MESSAGE ), esc_html__( 'Comment blocked', 'wp-turnstile' ), array( 'response' => 403, 'back_link' => true ) );
		}
		return $commentdata;
	}

	/** Breakdance AJAX submit: reject before the form handler runs. */
	public static function check_bd_form() {
		if ( self::enabled( 'bdforms' ) && ! self::verify( 'breakdance_form' ) ) {
			wp_send_json_error( array( 'type' => 'error', 'message' => self::MESSAGE ), 400 );
		}
	}

	/** Should the Turnstile widget be printed on Breakdance forms (including the Login Form)? */
	private static function bd_widget_needed() {
		return self::enabled( 'bdforms' ) || self::enabled( 'login' );
	}

	/**
	 * Breakdance Login Form: check Turnstile before Breakdance tries the password.
	 * Enforced when "WordPress Login" protection is on, or when Breakdance forms
	 * protection is on (the widget is shown in both cases).
	 */
	public static function check_bd_login() {
		if ( ( self::enabled( 'login' ) || self::enabled( 'bdforms' ) ) && ! self::verify( 'breakdance_login' ) ) {
			wp_send_json_error( array( 'type' => 'error', 'message' => self::MESSAGE ), 400 );
		}
	}

	/**
	 * XML-RPC logins: when the setting is on, XML-RPC methods that need a username
	 * and password are turned off. Pingbacks keep working.
	 */
	public static function filter_xmlrpc_enabled( $enabled ) {
		$s = self::settings();
		if ( ! empty( $s['xmlrpc_block'] ) && ! ( defined( 'WP_TURNSTILE_DISABLED' ) && constant( 'WP_TURNSTILE_DISABLED' ) ) ) {
			return false;
		}
		return $enabled;
	}

	/** Switch the saved settings option to autoload=no, keeping its value. */
	public static function keep_autoload_off( $option ) {
		if ( self::OPT !== $option ) {
			return;
		}
		if ( function_exists( 'wp_set_option_autoload' ) ) {
			wp_set_option_autoload( self::OPT, false );
		} else {
			global $wpdb;
			$wpdb->update( $wpdb->options, array( 'autoload' => 'no' ), array( 'option_name' => self::OPT ) ); // phpcs:ignore WordPress.DB
		}
	}

	/**
	 * One-time style migration for settings saved by older versions: if the option
	 * is still autoloaded, mark it autoload=no. The saved value is not changed.
	 */
	public static function migrate_autoload() {
		global $wpdb;
		$autoload = $wpdb->get_var( $wpdb->prepare( "SELECT autoload FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", self::OPT ) ); // phpcs:ignore WordPress.DB
		if ( null === $autoload ) {
			return; // Nothing saved yet.
		}
		if ( in_array( $autoload, array( 'no', 'off', 'auto-off' ), true ) ) {
			return; // Already not autoloaded.
		}
		self::keep_autoload_off( self::OPT );
	}

	public static function check_bd_field( $field_errors, $field ) {
		if ( self::enabled( 'bdforms' ) && ! self::verify( 'breakdance_form_validate' ) && is_wp_error( $field_errors ) ) {
			$field_errors->add( 'wp_turnstile_failed', self::MESSAGE );
		}
		return $field_errors;
	}

	/* ---------------------------------------------------------------------
	 * Admin UI: Settings -> Turnstile
	 * ------------------------------------------------------------------ */

	public static function admin_menu() {
		add_options_page( 'WP Turnstile', 'Turnstile', 'manage_options', 'wp-turnstile', array( __CLASS__, 'render_settings_page' ) );
	}

	public static function register_settings() {
		register_setting( 'wp_turnstile', self::OPT, array( 'sanitize_callback' => array( __CLASS__, 'sanitize' ) ) );
	}

	public static function sanitize( $in ) {
		$old = self::settings();
		$out = array();
		foreach ( array( 'login', 'lostpass', 'register', 'comment', 'bdforms', 'xmlrpc_block', 'debug' ) as $k ) {
			$out[ $k ] = empty( $in[ $k ] ) ? 0 : 1;
		}
		$theme        = isset( $in['theme'] ) ? sanitize_key( $in['theme'] ) : 'auto';
		$out['theme'] = in_array( $theme, array( 'auto', 'light', 'dark' ), true ) ? $theme : 'auto';
		// Site Key: the field shows the saved value, so save whatever was typed
		// (trimmed). If the field was not on the page at all (e.g. keys come
		// from wp-config.php), keep the saved value.
		if ( isset( $in['site_key'] ) && is_string( $in['site_key'] ) ) {
			$out['site_key'] = sanitize_text_field( trim( $in['site_key'] ) );
		} else {
			$out['site_key'] = (string) $old['site_key'];
		}
		// Secret Key: only replace it if a NEW non-empty value was typed.
		// A blank or missing field (normal once a secret is saved, because the
		// locked field is not submitted) always keeps the saved secret.
		$new_secret = ( isset( $in['secret_key'] ) && is_string( $in['secret_key'] ) ) ? sanitize_text_field( trim( $in['secret_key'] ) ) : '';
		$out['secret_key'] = '' !== $new_secret ? $new_secret : (string) $old['secret_key'];
		if ( self::$clearing_keys ) {
			// "Clear Saved Keys" was clicked: really remove both keys.
			$out['site_key']   = '';
			$out['secret_key'] = '';
		}
		// Keys are only removed with the "Clear Saved Keys" button (below).
		return $out;
	}

	/**
	 * "Clear Saved Keys" button handler (admin-post.php).
	 * Removes the Site Key and Secret Key saved in the database and unlocks
	 * the fields. Other settings (protected forms, theme, debug) are kept.
	 * Protected by a nonce and the manage_options capability.
	 */
	public static function handle_clear_keys() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'wp-turnstile' ), 403 );
		}
		check_admin_referer( 'wp_turnstile_clear_keys' );
		$s = self::settings();
		$s['site_key']   = '';
		$s['secret_key'] = '';
		self::$clearing_keys = true;
		try {
			update_option( self::OPT, $s, false );
		} finally {
			self::$clearing_keys = false;
		}
		wp_safe_redirect( add_query_arg( array( 'page' => 'wp-turnstile', 'wp_turnstile_cleared' => '1' ), admin_url( 'options-general.php' ) ) );
		exit;
	}

	/** True when a non-empty wp-config.php constant is defined for this key. */
	private static function from_const( $which ) {
		$const = 'site' === $which ? 'WP_TURNSTILE_SITE_KEY' : 'WP_TURNSTILE_SECRET_KEY';
		return defined( $const ) && constant( $const );
	}

	private static function key_rows( $s, $o ) {
		$site_const   = self::from_const( 'site' );
		$secret_const = self::from_const( 'secret' );
		$out          = '';

		if ( $site_const || $secret_const ) {
			$out .= '<div class="notice notice-info inline"><p><strong>Keys are loaded from wp-config.php.</strong> ';
			$out .= 'A key defined there always overrides the key saved on this page. ';
			$out .= 'To edit keys here instead, remove <code>WP_TURNSTILE_SITE_KEY</code> / <code>WP_TURNSTILE_SECRET_KEY</code> from wp-config.php.</p></div>';
		}

		// ---- Site Key (safe to show) ----
		$out .= '<tr><th><label for="wp_turnstile_site">Site Key</label></th><td>';
		if ( $site_const ) {
			$out .= '<input type="text" class="regular-text" id="wp_turnstile_site" value="' . esc_attr( (string) WP_TURNSTILE_SITE_KEY ) . '" readonly disabled> ';
			$out .= '<span style="color:#1a7f37;font-weight:600">Loaded from wp-config.php</span>';
		} else {
			$out .= '<input type="text" class="regular-text" id="wp_turnstile_site" name="' . esc_attr( $o ) . '[site_key]" value="' . esc_attr( (string) $s['site_key'] ) . '" autocomplete="off" spellcheck="false"> ';
			$out .= '' !== (string) $s['site_key']
				? '<span style="color:#1a7f37;font-weight:600">Saved</span>'
				: '<span style="color:#b32d2e;font-weight:600">Missing</span>';
		}
		$out .= '</td></tr>';

		// ---- Secret Key (never printed to the page) ----
		$out .= '<tr><th><label for="wp_turnstile_secret">Secret Key</label></th><td>';
		if ( $secret_const ) {
			$out .= '<input type="text" class="regular-text" id="wp_turnstile_secret" value="&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226; (Saved)" readonly disabled> ';
			$out .= '<span style="color:#1a7f37;font-weight:600">Loaded from wp-config.php</span>';
		} elseif ( '' !== (string) $s['secret_key'] ) {
			// Locked: disabled field with no name, so it is never submitted and
			// can never overwrite the saved secret. Use "Clear Saved Keys" to change it.
			$out .= '<input type="text" class="regular-text" id="wp_turnstile_secret" value="&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226;&#8226; (Saved)" readonly disabled> ';
			$out .= '<span style="color:#1a7f37;font-weight:600">&#10003; Secret Key Saved</span>';
			$out .= '<p class="description">The Secret Key is stored but never displayed. To enter a different Secret Key, click <strong>Clear Saved Keys</strong> below, then type the new keys and save.</p>';
		} else {
			$out .= '<input type="password" class="regular-text" id="wp_turnstile_secret" name="' . esc_attr( $o ) . '[secret_key]" value="" autocomplete="new-password" spellcheck="false"> ';
			$out .= '<span style="color:#b32d2e;font-weight:600">Missing</span>';
			$out .= '<p class="description">Paste the Secret Key from your Cloudflare Turnstile widget, then click Save Changes.</p>';
		}
		$out .= '</td></tr>';
		return $out;
	}

	/** Separate form for the "Clear Saved Keys" button (only if something is saved in the DB). */
	private static function clear_keys_form( $s ) {
		if ( '' === (string) $s['site_key'] && '' === (string) $s['secret_key'] ) {
			return;
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin:0 0 20px" onsubmit="return confirm(\'Clear the saved Site Key and Secret Key? Turnstile protection will pause until you enter and save keys again.\');">';
		echo '<input type="hidden" name="action" value="wp_turnstile_clear_keys">';
		wp_nonce_field( 'wp_turnstile_clear_keys' );
		submit_button( 'Clear Saved Keys', 'delete', 'wp_turnstile_clear', false );
		echo ' <span class="description">Removes the keys saved on this page so you can enter new ones.</span>';
		echo '</form>';
	}

	/** Both keys available (from Settings or wp-config.php)? */
	private static function keys_configured() {
		return '' !== self::site_key() && '' !== self::secret_key();
	}

	/** Load Cloudflare's script only on Settings -> Turnstile, and only if keys exist. */
	public static function admin_assets( $hook ) {
		if ( 'settings_page_wp-turnstile' === $hook && self::keys_configured() ) {
			self::enqueue_api();
		}
	}

	/**
	 * "Test Verification" button handler (admin-post.php).
	 * Sends the test widget's token to Cloudflare using the same verify()
	 * that real forms use, then returns to the settings page with the result.
	 */
	public static function handle_test() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'wp-turnstile' ), 403 );
		}
		check_admin_referer( 'wp_turnstile_test' );
		if ( ! self::keys_configured() ) {
			$result = array( 'ok' => false, 'codes' => array( 'keys-missing' ) );
		} else {
			$ok     = self::verify( 'admin_test' );
			$result = array( 'ok' => (bool) $ok, 'codes' => $ok ? array() : array_map( 'sanitize_key', self::$last_codes ) );
		}
		// Keep the result for this admin only, for 5 minutes, then show it once.
		set_transient( 'wp_turnstile_test_' . get_current_user_id(), $result, 300 );
		wp_safe_redirect( add_query_arg( array( 'page' => 'wp-turnstile' ), admin_url( 'options-general.php' ) ) . '#wp-turnstile-test' );
		exit;
	}

	/** Plain-English hint for a Cloudflare error code. */
	private static function code_hint( $code ) {
		$hints = array(
			'missing-input-secret'    => 'No Secret Key was sent. Save the Secret Key again.',
			'invalid-input-secret'    => 'Cloudflare rejected the Secret Key. It may have a typo or belong to a different widget.',
			'missing-input-response'  => 'No Turnstile response arrived. Complete the check in the widget first (or the widget did not load / was blocked).',
			'invalid-input-response'  => 'The Turnstile response was invalid. Try the test again.',
			'timeout-or-duplicate'    => 'The Turnstile response expired or was already used. Complete the widget again and retry.',
			'bad-request'             => 'Cloudflare said the request was malformed.',
			'internal-error'          => 'Cloudflare had an internal error. Try again.',
			'wp-error'                => 'This server could not reach Cloudflare (network or firewall).',
			'http-error'              => 'Cloudflare returned an unexpected HTTP status.',
			'bad-response'            => 'Cloudflare returned an unreadable answer.',
			'keys-missing'            => 'Both a Site Key and a Secret Key are needed before testing.',
		);
		return isset( $hints[ $code ] ) ? $hints[ $code ] : '';
	}

	/** "Test Your Keys" box, shown below Clear Saved Keys. */
	private static function render_test_section() {
		echo '<div id="wp-turnstile-test" class="card" style="max-width:760px"><h2>Test Your Keys</h2>';
		if ( ! self::keys_configured() ) {
			echo '<p class="description">Save both a Site Key and Secret Key above to test Turnstile here.</p></div>';
			return;
		}
		// Show the result of the last test once (stored per admin user).
		$key    = 'wp_turnstile_test_' . get_current_user_id();
		$result = get_transient( $key );
		if ( is_array( $result ) ) {
			delete_transient( $key );
			if ( ! empty( $result['ok'] ) ) {
				echo '<div class="notice notice-success inline"><p><strong>&#10003; Turnstile verification passed!</strong> Both your Site Key and Secret Key are working on this domain.</p></div>';
			} else {
				$codes = isset( $result['codes'] ) ? array_map( 'sanitize_key', (array) $result['codes'] ) : array();
				echo '<div class="notice notice-error inline"><p><strong>&#10007; Turnstile verification failed.</strong>';
				if ( $codes ) {
					echo ' Cloudflare error code(s): <code>' . esc_html( implode( ', ', $codes ) ) . '</code>';
				}
				echo '</p>';
				foreach ( $codes as $c ) {
					$hint = self::code_hint( $c );
					if ( '' !== $hint ) {
						echo '<p>' . esc_html( $hint ) . '</p>';
					}
				}
				echo '</div>';
			}
		}
		$s = self::settings();
		echo '<p>The widget below uses your saved Site Key on this domain. If it shows a checkbox or a green tick, the Site Key and hostname are fine. If it shows an error, check the Site Key and make sure this hostname is listed on the Turnstile widget in Cloudflare.</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="wp_turnstile_test">';
		wp_nonce_field( 'wp_turnstile_test' );
		// The widget adds its own hidden input "cf-turnstile-response" inside this form.
		printf(
			'<div class="cf-turnstile wp-turnstile wp-turnstile--admin-test" data-sitekey="%s" data-theme="%s" style="margin:12px 0"></div>',
			esc_attr( self::site_key() ),
			esc_attr( $s['theme'] )
		);
		submit_button( 'Test Verification', 'secondary', 'wp_turnstile_test_submit', false );
		echo ' <span class="description">Complete the check above first, then click. Each check works only once; reload the page to test again.</span>';
		echo '</form></div>';
	}

	public static function render_settings_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$s    = self::settings();
		$o    = self::OPT;
		echo '<div class="wrap"><h1>WP Turnstile</h1>';
		if ( defined( 'WP_TURNSTILE_DISABLED' ) && WP_TURNSTILE_DISABLED ) {
			echo '<div class="notice notice-warning"><p>Kill switch is ON (<code>WP_TURNSTILE_DISABLED</code>). Turnstile is not being enforced anywhere.</p></div>';
		}
		if ( isset( $_GET['wp_turnstile_cleared'] ) && '1' === $_GET['wp_turnstile_cleared'] ) { // phpcs:ignore WordPress.Security.NonceVerification
			echo '<div class="notice notice-success is-dismissible"><p>Saved keys were cleared. Enter the new Site Key and Secret Key, then click Save Changes.</p></div>';
		}
		if ( ( '' === self::site_key() || '' === self::secret_key() ) ) {
			echo '<div class="notice notice-warning"><p>Turnstile is not active yet: a Site Key and a Secret Key are both required.</p></div>';
		}
		echo '<form method="post" action="options.php">';
		settings_fields( 'wp_turnstile' );
		echo '<table class="form-table" role="presentation">';
		echo self::key_rows( $s, $o ); // phpcs:ignore
		echo '<tr><th>Protect</th><td>';
		$areas = array(
			'login'    => 'WordPress Login (wp-login.php)',
			'lostpass' => 'WordPress Lost Password',
			'register' => 'WordPress Registration',
			'comment'  => 'WordPress Comments (logged-out visitors)',
			'bdforms'  => 'Oxygen / Breakdance Forms (e.g. Contact Us)',
		);
		foreach ( $areas as $k => $label ) {
			printf( '<label><input type="checkbox" name="%s[%s]" value="1" %s> %s</label><br>', esc_attr( $o ), esc_attr( $k ), checked( ! empty( $s[ $k ] ), true, false ), esc_html( $label ) );
		}
		echo '</td></tr>';
		echo '<tr><th>XML-RPC logins</th><td><label><input type="checkbox" name="' . esc_attr( $o ) . '[xmlrpc_block]" value="1" ' . checked( ! empty( $s['xmlrpc_block'] ), true, false ) . '> Turn off XML-RPC logins</label><p class="description">On by default. XML-RPC (used by some apps and by password-guessing attempts) cannot show a Turnstile check, so leaving this on stops logins through XML-RPC. Untick it only if you use an app that signs in with XML-RPC. Pingbacks are not affected.</p></td></tr>';
		echo '<tr><th><label for="wp_turnstile_theme">Widget theme</label></th><td><select id="wp_turnstile_theme" name="' . $o . '[theme]">';
		foreach ( array( 'auto', 'light', 'dark' ) as $t ) {
			printf( '<option value="%s" %s>%s</option>', $t, selected( $s['theme'], $t, false ), ucfirst( $t ) );
		}
		echo '</select></td></tr>';
		echo '<tr><th>Debug logging</th><td><label><input type="checkbox" name="' . $o . '[debug]" value="1" ' . checked( ! empty( $s['debug'] ), true, false ) . '> Log failed checks (hook, HTTP status, Cloudflare error codes only) to the PHP error log</label></td></tr>';
		echo '</table>';
		submit_button();
		echo '</form>';
		self::clear_keys_form( $s );
		self::render_test_section();
		echo '<div class="card" style="max-width:760px"><h2>Manual debugging reference</h2><ul style="list-style:disc;padding-left:20px">';
		echo '<li><strong>Locked out?</strong> Add <code>define( \'WP_TURNSTILE_DISABLED\', true );</code> to wp-config.php, or rename the plugin folder <code>wp-turnstile</code>.</li>';
		echo '<li><strong>Keys</strong> are entered above, or read from <code>WP_TURNSTILE_SITE_KEY</code> / <code>WP_TURNSTILE_SECRET_KEY</code> in wp-config.php if those are defined (constants win).</li>';
		echo '<li><strong>Change keys</strong>: click <strong>Clear Saved Keys</strong>, enter the new Site Key and Secret Key, then Save Changes.</li>';
		echo '<li><strong>missing-input-response</strong>: no token arrived (widget blocked or bot posted directly).</li>';
		echo '<li><strong>invalid-input-response</strong> / <strong>timeout-or-duplicate</strong>: token bad, expired (~5 min) or already used.</li>';
		echo '<li><strong>invalid-input-secret</strong> / <strong>missing-input-secret</strong>: Secret Key wrong or empty.</li>';
		echo '<li><strong>wp-error</strong> / <strong>http-error</strong>: the server could not reach Cloudflare.</li>';
		echo '<li>Widget shows an error? Make sure this hostname is listed on the Turnstile widget in Cloudflare.</li>';
		echo '<li>Log lines start with <code>[WP Turnstile]</code>. Keys and tokens are never logged.</li>';
		echo '</ul></div></div>';
	}
}

WP_Turnstile_Guard::boot();
