<?php
/**
 * Runs when WP Turnstile is deleted from the Plugins screen.
 * Removes the saved settings (including the saved Turnstile keys).
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'wp_turnstile_settings' );
