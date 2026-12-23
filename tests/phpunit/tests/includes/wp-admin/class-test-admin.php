<?php

use IndieAuth\WP_Admin\Admin;

class Test_Admin extends WP_UnitTestCase {

	public function test_register_settings() {
		Admin::register_settings();
		$settings = get_registered_settings();

		$this->assertArrayHasKey( 'indieauth_config', $settings );
		$this->assertArrayHasKey( 'indieauth_root_user', $settings );
		$this->assertSame( 2 * WEEK_IN_SECONDS, $settings['indieauth_expires_in']['default'] );
	}

	// Without the IndieWeb plugin the settings page lives under Settings.
	public function test_general_settings_links_to_settings_page() {
		ob_start();
		Admin::general_settings();
		$output = ob_get_clean();

		$this->assertStringContainsString( 'options-general.php?page=indieauth', $output );
	}

	public function test_admin_menu_adds_settings_page() {
		global $submenu;
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		set_current_screen( 'dashboard' );

		Admin::admin_menu();

		$this->assertContains( 'indieauth', wp_list_pluck( $submenu['options-general.php'], 2 ) );
	}
	// The refresh lifetime setting is clamped to 90 days when saved.
	public function test_sanitize_refresh_expires_in() {
		$this->assertSame( 7776000, Admin::sanitize_refresh_expires_in( '999999999' ) );
		$this->assertSame( 5, Admin::sanitize_refresh_expires_in( '-5' ) );
		$this->assertSame( 0, Admin::sanitize_refresh_expires_in( null ) );
		$this->assertSame( 0, Admin::sanitize_refresh_expires_in( 'abc' ) );
		$this->assertSame( 2592000, Admin::sanitize_refresh_expires_in( '2592000' ) );
	}
	// A host plugin can lock the refresh lifetime field.
	public function test_refresh_field_managed() {
		update_option( 'indieauth_refresh_expires_in', 123 );
		add_filter(
			'indieauth_refresh_expires_in_managed',
			static function () {
				return 'Managed elsewhere.';
			}
		);
		ob_start();
		\IndieAuth\WP_Admin\Settings_Fields::render_refresh_expires_in_field();
		$output = ob_get_clean();
		remove_all_filters( 'indieauth_refresh_expires_in_managed' );
		$this->assertStringContainsString( 'disabled', $output );
		$this->assertStringContainsString( 'Managed elsewhere.', $output );
		$this->assertStringNotContainsString( 'value="123"', $output );
	}
	// Without a host plugin the field is editable.
	public function test_refresh_field_not_managed() {
		update_option( 'indieauth_refresh_expires_in', 123 );
		ob_start();
		\IndieAuth\WP_Admin\Settings_Fields::render_refresh_expires_in_field();
		$output = ob_get_clean();
		$this->assertStringNotContainsString( 'disabled', $output );
		$this->assertStringContainsString( 'value="123"', $output );
		$this->assertStringContainsString( 'max="7776000"', $output );
	}
}
