<?php

use IndieAuth\Token\User as Token_User;
use IndieAuth\Tokens;
use IndieAuth\Authorize as Indieauth_Authorize;

class Test_Authorize extends WP_UnitTestCase {

	protected static $author_id;
	protected static $subscriber_id;


	protected static $test_token = array(
		'token_type' => 'Bearer',
		'scope'      => 'create update media',
		'me'         => 'http://example.org',
		'issued_by'  => 'http://example.org/wp-json/indieauth/1.0/token',
		'client_id'  => 'https://quill.p3k.io/',
		'iat'  => 1532569712,
	);

	public function set_up() {
		global $wp_rest_server;
		$wp_rest_server = new Spy_REST_Server;
		do_action( 'rest_api_init', $wp_rest_server );
		parent::set_up();
	}

	public function tear_down() {
		unset( $_SERVER['HTTP_AUTHORIZATION'], $_SERVER['REDIRECT_HTTP_AUTHORIZATION'], $_POST['access_token'], $_REQUEST['micropub'] );
		// The plugin's own instance also answers determine_current_user, so clear the token it kept.
		foreach ( $GLOBALS['wp_filter']['indieauth_response']->callbacks as $callbacks ) {
			foreach ( $callbacks as $callback ) {
				if ( is_array( $callback['function'] ) && $callback['function'][0] instanceof Indieauth_Authorize ) {
					$callback['function'][0]->response = array();
					$callback['function'][0]->scopes   = array();
				}
			}
		}
		parent::tear_down();
	}

	public static function wpSetUpBeforeClass( $factory ) {
		static::$author_id = $factory->user->create(
			array(
				'role' => 'author',
			)
		);
		static::$subscriber_id = $factory->user->create(
			array(
				'role' => 'subscriber',
			)
		);
	}

	public static function wpTearDownAfterClass() {
		self::delete_user( self::$author_id );
		self::delete_user( self::$subscriber_id );
	}

	// Sets a test token
	public function set_token() {
		$tokens    = new Tokens( 'access' );
		$tokens->set_user( self::$author_id );
		return $tokens->set( static::$test_token );
	}

	/*
	 * Do not name this method `test_authorize`. A method with the same name as the class
	 * (case-insensitive) is treated as a PHP4-style constructor on PHP < 8.0, which
	 * bypasses the PHPUnit TestCase constructor and breaks the whole test class.
	 */
	// A token issued before tokens became posts still logs the user in, and is moved once the request is done.
	public function test_authorize_with_access_token_from_user_meta() {
		$legacy = new Token_User( '_indieauth_token_', self::$author_id );
		$token  = $legacy->set( array( 'issued_by' => rest_url( 'indieauth/1.0/token' ) ) + static::$test_token );

		$_REQUEST['micropub']  = 'endpoint';
		$_POST['access_token'] = $token;
		$authorize             = new Indieauth_Authorize();

		$this->assertEquals( self::$author_id, $authorize->determine_current_user( false ) );
		// Not while the user is being determined, creating a post would ask for the current user.
		$this->assertCount( 1, $legacy->get_all() );
		$this->run_shutdown();
		$this->assertSame( array(), $legacy->get_all() );
		$this->assertCount( 1, ( new Tokens( 'access', self::$author_id ) )->get_all() );
	}

	// The last use is stored, but not on every request.
	public function test_last_access_is_stored_once_per_hour() {
		$token  = self::set_token();
		$tokens = new Tokens( 'access', self::$author_id );

		$_SERVER['REMOTE_ADDR'] = '203.0.113.1';
		$authorize              = new Indieauth_Authorize();
		$authorize->verify_access_token( $token );
		$this->run_shutdown();
		$first = $tokens->get( $token );

		$this->assertEqualsWithDelta( time(), $first['last_accessed'], 5 );
		$this->assertSame( '203.0.113.1', $first['last_ip'] );

		// A second use shortly after is not written.
		$_SERVER['REMOTE_ADDR'] = '203.0.113.2';
		$this->assertSame( '203.0.113.2', $authorize->verify_access_token( $token )['last_ip'] );
		$this->run_shutdown();
		$this->assertSame( '203.0.113.1', $tokens->get( $token )['last_ip'] );

		// After more than an hour it is.
		$tokens->update( $token, array( 'last_accessed' => time() - 2 * HOUR_IN_SECONDS ) + $first );
		$authorize->verify_access_token( $token );
		$this->run_shutdown();
		$stored = $tokens->get( $token );

		unset( $_SERVER['REMOTE_ADDR'] );

		$this->assertEqualsWithDelta( time(), $stored['last_accessed'], 5 );
		$this->assertSame( '203.0.113.2', $stored['last_ip'] );
	}

	public function test_authorize_with_access_token() {
		$token = self::set_token();
		$_REQUEST['micropub']       = 'endpoint';
		$_POST['access_token'] = $token;
		$authorize = new Indieauth_Authorize();
		$user_id = $authorize->determine_current_user( false );
		$this->assertEquals( $user_id, self::$author_id );
	}

	public function test_authorize_bearer() {
		$token = self::set_token();
		$_REQUEST['micropub']       = 'endpoint';
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$user_id = apply_filters( 'determine_current_user', false );
		$this->assertEquals( $user_id, self::$author_id );
		wp_set_current_user( $user_id );
		$this->assertNull( $authorize->rest_authentication_errors() );
	}

	public function test_authorize_bearer_other_non_matching_provider() {
		$token = self::set_token();
		$self_author_id = self::$author_id;
		add_filter( 'determine_current_user', function( $user_id ) use ( $self_author_id ) {
			if ( 'Bearer other-valid-token' === $_SERVER['HTTP_AUTHORIZATION'] ) {
				return $self_author_id + 1;
			}
			return $user_id;
		} );
		$_REQUEST['micropub']       = 'endpoint';
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$user_id = apply_filters( 'determine_current_user', false );
		$this->assertEquals( $user_id, self::$author_id );
		wp_set_current_user( $user_id );
		$this->assertNull( $authorize->rest_authentication_errors() );
	}

	public function test_authorize_bearer_other_provider() {
		$self_author_id = self::$author_id;
		add_filter( 'determine_current_user', function( $user_id ) use ( $self_author_id ) {
			if ( 'Bearer other-valid-token' === $_SERVER['HTTP_AUTHORIZATION'] ) {
				return $self_author_id;
			}
			return $user_id;
		} );
		$_REQUEST['micropub']       = 'endpoint';
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer other-valid-token';
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$user_id = apply_filters( 'determine_current_user', false );
		$this->assertEquals( $user_id, self::$author_id );
		wp_set_current_user( $user_id );
		$this->assertNull( $authorize->rest_authentication_errors() );
	}

	public function test_authorize_bearer_no_valid_token_other_provider() {
		$self_author_id = self::$author_id;
		add_filter( 'determine_current_user', function( $user_id ) use ( $self_author_id ) {
			if ( 'Bearer other-valid-token' === $_SERVER['HTTP_AUTHORIZATION'] ) {
				return $self_author_id;
			}
			return $user_id;
		} );
		$_REQUEST['micropub']       = 'endpoint';
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer other-invalid-token';
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$user_id = apply_filters( 'determine_current_user', false );
		$this->assertFalse( $user_id );
		wp_set_current_user( $user_id );
		// A token that is not ours may belong to another plugin, so it must not fail authentication by itself.
		$this->assertNull( $authorize->rest_authentication_errors() );
		$this->assertTrue( is_oauth_error( $authorize->deferred_error ) );
	}

	/**
	 * Registers the routes for the unknown token tests: a public one, one requiring
	 * authentication, and two that answer with their own error.
	 */
	private function register_test_routes() {
		register_rest_route(
			'indieauth-test/1.0',
			'/public',
			array(
				'methods'             => 'GET',
				'callback'            => function () {
					return array( 'ok' => true );
				},
				'permission_callback' => '__return_true',
			)
		);
		register_rest_route(
			'indieauth-test/1.0',
			'/protected',
			array(
				'methods'             => 'GET',
				'callback'            => function () {
					return array( 'ok' => true );
				},
				'permission_callback' => function () {
					return is_user_logged_in();
				},
			)
		);
		register_rest_route(
			'indieauth-test/1.0',
			'/custom-error',
			array(
				'methods'             => 'GET',
				'callback'            => function () {
					return array( 'ok' => true );
				},
				'permission_callback' => function () {
					return new WP_Error( 'other_plugin_error', 'Custom', array( 'status' => 403 ) );
				},
			)
		);
		register_rest_route(
			'indieauth-test/1.0',
			'/custom-unauthorized',
			array(
				'methods'             => 'GET',
				'callback'            => function () {
					return array( 'ok' => true );
				},
				'permission_callback' => function () {
					return new WP_Error( 'invalid_api_key', 'Custom', array( 'status' => 401 ) );
				},
			)
		);
	}

	/**
	 * Authenticates the current request with an unknown Bearer token.
	 *
	 * @return Indieauth_Authorize
	 */
	private function authorize_with_unknown_token() {
		$this->register_test_routes();
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ema-health-check';
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$user_id = apply_filters( 'determine_current_user', false );
		$this->assertFalse( $user_id );
		wp_set_current_user( 0 );
		return $authorize;
	}

	public function test_unknown_token_does_not_break_public_route() {
		$this->authorize_with_unknown_token();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/public' ) );
		$this->assertEquals( 200, $response->get_status() );
		$this->assertEquals( array( 'ok' => true ), $response->get_data() );
	}

	public function test_unknown_token_on_protected_route_returns_invalid_token() {
		$this->authorize_with_unknown_token();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/protected' ) );
		$this->assertEquals( 401, $response->get_status() );
		$this->assertEquals( 'invalid_token', $response->get_data()['code'] );
	}

	public function test_unknown_token_keeps_other_plugins_error() {
		$this->authorize_with_unknown_token();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/custom-error' ) );
		$this->assertEquals( 403, $response->get_status() );
		$this->assertEquals( 'other_plugin_error', $response->get_data()['code'] );
	}

	// A route's own 401 is about its own credentials, not ours.
	public function test_unknown_token_keeps_other_plugins_unauthorized_error() {
		$this->authorize_with_unknown_token();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/custom-unauthorized' ) );
		$this->assertEquals( 401, $response->get_status() );
		$this->assertEquals( 'invalid_api_key', $response->get_data()['code'] );
	}

	public function test_unknown_token_does_not_replace_error_for_authenticated_user() {
		$this->register_test_routes();
		$self_author_id = self::$author_id;
		add_filter( 'determine_current_user', function( $user_id ) use ( $self_author_id ) {
			if ( 'Bearer other-valid-token' === $_SERVER['HTTP_AUTHORIZATION'] ) {
				return $self_author_id;
			}
			return $user_id;
		} );
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer other-valid-token';
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		wp_set_current_user( apply_filters( 'determine_current_user', false ) );
		$this->assertTrue( is_user_logged_in() );
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/protected' ) );
		$this->assertEquals( 200, $response->get_status() );
	}

	public function test_valid_token_on_protected_route() {
		$this->register_test_routes();
		$token = self::set_token();
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		wp_set_current_user( apply_filters( 'determine_current_user', false ) );
		$this->assertNull( $authorize->deferred_error );
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/protected' ) );
		$this->assertEquals( 200, $response->get_status() );
	}

	/**
	 * Forgets the current user, as at the start of a request, and fails instead of
	 * exhausting memory if determining the user starts over (#388).
	 */
	private function start_request_without_current_user() {
		wp_set_current_user( 0 );
		$GLOBALS['current_user'] = null;
		$depth                   = 0;
		add_filter(
			'determine_current_user',
			function ( $user_id ) use ( &$depth ) {
				if ( ++$depth > 10 ) {
					throw new RuntimeException( 'determine_current_user recursed.' );
				}
				return $user_id;
			},
			1
		);
	}

	// A token lookup must not ask who the current user is, as that asks for the token again (#388).
	public function test_valid_token_does_not_recurse_while_determining_the_user() {
		$token = self::set_token();
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$this->start_request_without_current_user();
		$this->assertSame( self::$author_id, wp_get_current_user()->ID );

		// A request through the REST server succeeds and is made by the token's user.
		$this->start_request_without_current_user();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/wp/v2/users/me' ) );
		$this->assertEquals( 200, $response->get_status() );
		$this->assertSame( self::$author_id, $response->get_data()['id'] );
	}
	public function test_unknown_token_does_not_recurse_while_determining_the_user() {
		$this->register_test_routes();
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . str_repeat( 'ab', 32 );
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$this->start_request_without_current_user();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/protected' ) );
		$this->assertEquals( 401, $response->get_status() );
	}

	/**
	 * Runs the shutdown actions, without the one that flushes the output buffers of the test runner.
	 */
	private function run_shutdown() {
		remove_action( 'shutdown', 'wp_ob_end_flush_all', 1 );
		do_action( 'shutdown' );
		add_action( 'shutdown', 'wp_ob_end_flush_all', 1, 0 );
	}

	/**
	 * Issues a token the way plugin versions before tokens became posts did.
	 *
	 * @param string $prefix User meta prefix.
	 * @param int    $expiry Seconds until the token expires, negative for an expired token.
	 * @return string The token.
	 */
	private function set_legacy_token( $prefix = '_indieauth_token_', $expiry = 300 ) {
		$legacy = new Token_User( $prefix, self::$author_id );
		return $legacy->set( array( 'issued_by' => rest_url( 'indieauth/1.0/token' ) ) + static::$test_token, $expiry );
	}

	// A token still in user meta must not create a post while the user is determined, that asks for the user again (#388).
	public function test_legacy_token_does_not_recurse_while_determining_the_user() {
		$token = $this->set_legacy_token();
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$this->start_request_without_current_user();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/wp/v2/users/me' ) );
		$this->assertEquals( 200, $response->get_status() );
		$this->assertSame( self::$author_id, $response->get_data()['id'] );
		// Verified from user meta only, not moved yet.
		$legacy = new Token_User( '_indieauth_token_', self::$author_id );
		$this->assertCount( 1, $legacy->get_all() );
		$this->assertSame( 0, count( get_posts( array( 'post_type' => Tokens::POST_TYPE, 'post_status' => 'indieauth_access', 'author' => self::$author_id, 'fields' => 'ids' ) ) ) );
	}

	// Once the request is done the token is moved, it works from there and can be revoked.
	public function test_legacy_token_is_moved_on_shutdown_and_still_works() {
		$token = $this->set_legacy_token();
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$this->start_request_without_current_user();
		$this->assertSame( self::$author_id, wp_get_current_user()->ID );
		$this->run_shutdown();
		// Moved, in one store only.
		$this->assertSame( array(), ( new Token_User( '_indieauth_token_', self::$author_id ) )->get_all() );
		$tokens = new Tokens( 'access', self::$author_id );
		$this->assertCount( 1, $tokens->get_all() );
		// A second shutdown does not add a second post.
		$this->run_shutdown();
		$this->assertCount( 1, $tokens->get_all() );
		$this->start_request_without_current_user();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/wp/v2/users/me' ) );
		$this->assertEquals( 200, $response->get_status() );
		$this->assertSame( self::$author_id, $response->get_data()['id'] );
		// Revoking it removes it for good.
		$this->assertTrue( $tokens->revoke( $token ) );
		$this->assertFalse( $tokens->get( $token ) );
		$this->assertSame( array(), ( new Token_User( '_indieauth_token_', self::$author_id ) )->get_all() );
	}

	// Revoking a token while it still is in user meta must not bring it back on shutdown.
	public function test_legacy_token_revoked_before_shutdown_stays_revoked() {
		$token = $this->set_legacy_token();
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$this->start_request_without_current_user();
		$this->assertSame( self::$author_id, wp_get_current_user()->ID );
		$tokens = new Tokens( 'access', self::$author_id );
		$this->assertTrue( $tokens->revoke( $token ) );
		$this->run_shutdown();
		$this->assertFalse( $tokens->get( $token ) );
		$this->assertSame( array(), $tokens->get_all() );
	}

	/**
	 * Removes a legacy token the way a revoke in another request does: the user meta row is
	 * gone from the database, and the object cache of this request still has it.
	 *
	 * @param string $token  The token.
	 * @param string $prefix User meta prefix.
	 */
	private function revoke_legacy_token_elsewhere( $token, $prefix = '_indieauth_token_' ) {
		global $wpdb;
		$deleted = $wpdb->delete(
			$wpdb->usermeta,
			array(
				'user_id'  => self::$author_id,
				'meta_key' => $prefix . base64_encode( hash( 'sha256', $token, true ) ), // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
			)
		);
		$this->assertSame( 1, $deleted );
	}
	// Another request revokes the token while this one is running. The shutdown move must not bring it back, although
	// the user meta cache of this request still has it.
	public function test_legacy_token_revoked_by_another_request_is_not_moved_on_shutdown() {
		$this->register_test_routes();
		$token = $this->set_legacy_token();
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$this->start_request_without_current_user();
		$this->assertSame( self::$author_id, wp_get_current_user()->ID );
		$this->revoke_legacy_token_elsewhere( $token );
		$this->run_shutdown();
		$tokens = new Tokens( 'access', self::$author_id );
		$this->assertSame( array(), $tokens->get_all() );
		$this->assertFalse( $tokens->get( $token ) );
		wp_cache_flush();
		$this->assertFalse( $tokens->get( $token ) );
		$this->start_request_without_current_user();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/protected' ) );
		$this->assertEquals( 401, $response->get_status() );
	}
	// Another request revokes the token after the shutdown move has read user meta, but before the post is inserted. Revoking wins.
	public function test_legacy_token_revoked_by_another_request_during_the_move_stays_revoked() {
		$this->register_test_routes();
		$token = $this->set_legacy_token();
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$this->start_request_without_current_user();
		$this->assertSame( self::$author_id, wp_get_current_user()->ID );
		$tokens  = new Tokens( 'access', self::$author_id );
		$revoked = false;
		$revoke  = function ( $data ) use ( &$revoke, &$revoked, $token ) {
			if ( Tokens::POST_TYPE === $data['post_type'] && ! $revoked ) {
				$revoked = true;
				remove_filter( 'wp_insert_post_data', $revoke );
				$this->revoke_legacy_token_elsewhere( $token );
			}
			return $data;
		};
		add_filter( 'wp_insert_post_data', $revoke );
		$this->run_shutdown();
		$this->assertTrue( $revoked );
		wp_cache_flush();
		$this->assertSame( array(), ( new Token_User( '_indieauth_token_', self::$author_id ) )->get_all() );
		$this->assertSame( array(), $tokens->get_all() );
		$this->assertFalse( $tokens->get( $token ) );
		$this->start_request_without_current_user();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/protected' ) );
		$this->assertEquals( 401, $response->get_status() );
	}
	// An expired token that is a post must not be deleted while the user is determined: a hook on the delete can ask for the user (#388).
	public function test_expired_token_is_not_deleted_while_determining_the_user() {
		$this->register_test_routes();
		$tokens = new Tokens( 'access', self::$author_id );
		$token  = $tokens->set( static::$test_token, -30 );
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		// What an audit log plugin does.
		$asked = function () {
			get_current_user_id();
		};
		add_action( 'before_delete_post', $asked );
		add_action( 'pre_delete_post', $asked );
		$this->start_request_without_current_user();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/protected' ) );
		$this->assertEquals( 401, $response->get_status() );
		$this->run_shutdown();
		$ids = array( 'post_type' => Tokens::POST_TYPE, 'post_status' => 'indieauth_access', 'author' => self::$author_id, 'fields' => 'ids' );
		$this->assertCount( 1, get_posts( $ids ) );
		// The cleanup that runs twice a day deletes it.
		IndieAuth\IndieAuth::expires();
		$this->assertCount( 0, get_posts( $ids ) );
	}
	// The first use of a token from user meta stores when and from where it was used, with the moved token.
	public function test_legacy_token_keeps_last_accessed_and_ip_when_moved() {
		$token = $this->set_legacy_token();
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$_SERVER['REMOTE_ADDR']        = '203.0.113.9';
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$this->start_request_without_current_user();
		$this->assertSame( self::$author_id, wp_get_current_user()->ID );
		$this->run_shutdown();
		$moved = ( new Tokens( 'access', self::$author_id ) )->get( $token );
		$this->assertIsArray( $moved );
		$this->assertEqualsWithDelta( time(), $moved['last_accessed'], 5 );
		$this->assertSame( '203.0.113.9', $moved['last_ip'] );
		$this->assertSame( 'create update media', $moved['scope'] );
	}
	// A copy that is left in user meta next to the post must go with the token, whatever key the revoke is given.
	public function test_destroy_removes_the_user_meta_copy_for_every_kind_of_key() {
		$legacy = new Token_User( '_indieauth_token_', self::$author_id );
		$tokens = new Tokens( 'access', self::$author_id );
		$keys   = array(
			'raw token'    => function ( $token ) {
				return $token;
			},
			'base64 hash'  => function ( $token ) {
				return base64_encode( hash( 'sha256', $token, true ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
			},
			'hex hash'     => function ( $token ) {
				return hash( 'sha256', $token ); // The name of the post, as the token list sends it.
			},
		);
		foreach ( $keys as $kind => $key ) {
			$token = $tokens->set( static::$test_token );
			add_user_meta( self::$author_id, '_indieauth_token_' . base64_encode( hash( 'sha256', $token, true ) ), static::$test_token + array( 'user' => self::$author_id ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
			$this->assertCount( 1, $legacy->get_all(), $kind );
			$this->assertTrue( $tokens->destroy( $key( $token ) ), $kind );
			$this->assertSame( array(), $legacy->get_all(), $kind );
			$this->assertFalse( $tokens->get( $token ), $kind );
		}
	}
	// A token revoked in another request must not authorize in this one, although this request has its user meta cached.
	public function test_legacy_token_revoked_by_another_request_does_not_authorize() {
		$token  = $this->set_legacy_token();
		$tokens = new Tokens( 'access' );
		// Fills the caches.
		$this->assertIsArray( $tokens->get( $token, true, true ) );
		$this->revoke_legacy_token_elsewhere( $token );
		$this->assertFalse( $tokens->get( $token, true, true ) );
		$this->assertFalse( $tokens->get( $token ) );
	}
	// A write to a token while the user is determined can ask for the user, so verifying a token writes nothing until shutdown.
	public function test_verifying_a_token_writes_nothing_until_shutdown() {
		$token  = self::set_token();
		$tokens = new Tokens( 'access', self::$author_id );
		$writes = 0;
		$count  = function ( $check, $post_id ) use ( &$writes ) {
			if ( Tokens::POST_TYPE === get_post_type( $post_id ) ) {
				++$writes;
			}
			return $check;
		};
		add_filter( 'add_post_metadata', $count, 10, 2 );
		add_filter( 'update_post_metadata', $count, 10, 2 );
		add_filter( 'delete_post_metadata', $count, 10, 2 );
		$authorize = new Indieauth_Authorize();
		$result    = $authorize->verify_access_token( $token );
		$this->assertSame( self::$author_id, $result['user'] );
		$this->assertSame( 0, $writes );
		$this->run_shutdown();
		$this->assertGreaterThan( 0, $writes );
		$this->assertEqualsWithDelta( time(), $tokens->get( $token )['last_accessed'], 5 );
	}
	// Revoking a token that is in both stores while a move is under way must not leave the token in either.
	public function test_revoking_a_token_in_both_stores_during_a_move_removes_both() {
		$token  = $this->set_legacy_token();
		$tokens = new Tokens( 'access', self::$author_id );
		// Queues the move.
		$this->assertIsArray( ( new Tokens( 'access' ) )->get( $token, true, true ) );
		// Moves it, and puts the copy back, as when the user meta could not be removed.
		$this->assertIsArray( $tokens->get( $token ) );
		add_user_meta( self::$author_id, '_indieauth_token_' . base64_encode( hash( 'sha256', $token, true ) ), static::$test_token + array( 'user' => self::$author_id ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
		// The move runs right after the revoke deleted the post.
		$move = function () use ( &$move ) {
			remove_action( 'deleted_post', $move );
			$this->run_shutdown();
		};
		add_action( 'deleted_post', $move );
		$this->assertTrue( $tokens->revoke( $token ) );
		$this->run_shutdown();
		wp_cache_flush();
		$this->assertFalse( $tokens->get( $token ) );
		$this->assertSame( array(), $tokens->get_all() );
		$this->assertSame( array(), ( new Token_User( '_indieauth_token_', self::$author_id ) )->get_all() );
	}
	// A revoke that lands after the move made the post must not let the post authorize, not even for the moment before the move has checked again.
	public function test_moved_token_does_not_authorize_before_the_move_has_checked_for_a_revoke() {
		$token  = $this->set_legacy_token();
		$tokens = new Tokens( 'access' );
		// Queues the move.
		$this->assertIsArray( $tokens->get( $token, true, true ) );
		$authorized = null;
		$check      = function ( $meta_id, $post_id, $key ) use ( &$check, &$authorized, $token, $tokens ) {
			if ( '_indieauth_token' !== $key || Tokens::POST_TYPE !== get_post_type( $post_id ) ) {
				return;
			}
			remove_action( 'added_post_meta', $check, 10 );
			// The revoke of another request, and a request that verifies the token right now.
			$this->revoke_legacy_token_elsewhere( $token );
			$authorized = $tokens->get( $token, true, true );
		};
		add_action( 'added_post_meta', $check, 10, 3 );
		$this->run_shutdown();
		$this->assertFalse( $authorized );
		wp_cache_flush();
		$this->assertFalse( $tokens->get( $token ) );
		$this->assertSame( array(), ( new Tokens( 'access', self::$author_id ) )->get_all() );
	}
	// A revoke between the second check and the publishing deletes the post, and there is nothing left to publish.
	public function test_token_revoked_while_it_is_moved_is_not_published() {
		$token = $this->set_legacy_token();
		$this->assertIsArray( ( new Tokens( 'access' ) )->get( $token, true, true ) );
		$tokens = new Tokens( 'access', self::$author_id );
		$revoke = function ( $query ) use ( &$revoke, $tokens, $token ) {
			if ( false !== strpos( $query, 'UPDATE `' . $GLOBALS['wpdb']->posts . '` SET `post_status` = \'indieauth_access\'' ) ) {
				remove_filter( 'query', $revoke );
				$this->assertTrue( $tokens->destroy( $token ) );
			}
			return $query;
		};
		add_filter( 'query', $revoke );
		$this->run_shutdown();
		wp_cache_flush();
		$this->assertFalse( $tokens->get( $token ) );
		$this->assertSame( array(), $tokens->get_all() );
		$this->assertSame( array(), ( new Token_User( '_indieauth_token_', self::$author_id ) )->get_all() );
	}
	// A token renewed after it was verified keeps its new expiry when the activity is stored at shutdown.
	public function test_activity_stored_at_shutdown_keeps_a_renewal() {
		$token  = self::set_token();
		$tokens = new Tokens( 'access', self::$author_id );
		$authorize = new Indieauth_Authorize();
		$this->assertIsArray( $authorize->verify_access_token( $token ) );
		$renewed = $tokens->get( $token );
		$renewed['exp'] = time() + 10 * DAY_IN_SECONDS;
		$this->assertTrue( $tokens->update( $token, $renewed ) );
		$this->run_shutdown();
		$stored = $tokens->get( $token );
		$this->assertSame( $renewed['exp'], $stored['exp'] );
		$this->assertEqualsWithDelta( time(), $stored['last_accessed'], 5 );
	}
	// A token that does not say where it was issued is accepted by one site of a network until it is moved, not by two.
	public function test_network_legacy_token_without_issuer_is_not_accepted_by_a_second_site() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Needs a network.' );
		}
		$legacy = new Token_User( '_indieauth_token_', self::$author_id );
		$info   = static::$test_token;
		unset( $info['issued_by'] );
		$token = $legacy->set( $info, 300 );
		$this->assertIsArray( ( new Tokens( 'access' ) )->get( $token, true, true ) );
		$other = self::factory()->blog->create();
		add_user_to_blog( $other, self::$author_id, 'author' );
		switch_to_blog( $other );
		$this->assertFalse( ( new Tokens( 'access' ) )->get( $token, true, true ) );
		restore_current_blog();
		$this->assertIsArray( ( new Tokens( 'access' ) )->get( $token, true, true ) );
	}
	// On a network the user meta is shared: a token another site issued is not accepted here, and not moved.
	public function test_network_legacy_token_of_another_site_is_rejected() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Needs a network.' );
		}
		$this->register_test_routes();
		$legacy = new Token_User( '_indieauth_token_', self::$author_id );
		$token  = $legacy->set( array( 'issued_by' => 'https://other.example.org/wp-json/indieauth/1.0/token' ) + static::$test_token, 300 );
		$this->assertFalse( ( new Tokens( 'access' ) )->get( $token, true, true ) );
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$this->start_request_without_current_user();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/protected' ) );
		$this->assertEquals( 401, $response->get_status() );
		$this->run_shutdown();
		$this->assertCount( 1, $legacy->get_all() );
		$this->assertSame( array(), ( new Tokens( 'access', self::$author_id ) )->get_all() );
	}
	// On a network a token this site issued is accepted, and moved when the request is done.
	public function test_network_legacy_token_of_this_site_is_accepted_and_moved() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Needs a network.' );
		}
		$token = $this->set_legacy_token();
		$info  = ( new Tokens( 'access' ) )->get( $token, true, true );
		$this->assertIsArray( $info );
		$this->assertSame( self::$author_id, $info['user'] );
		$legacy = new Token_User( '_indieauth_token_', self::$author_id );
		$this->assertCount( 1, $legacy->get_all() );
		$this->run_shutdown();
		$this->assertSame( array(), $legacy->get_all() );
		$this->assertCount( 1, ( new Tokens( 'access', self::$author_id ) )->get_all() );
	}
	// A token that does not say where it was issued is moved to the site that accepted it, whichever site is active at shutdown.
	public function test_network_legacy_token_is_moved_to_the_site_that_accepted_it() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Needs a network.' );
		}
		$legacy = new Token_User( '_indieauth_token_', self::$author_id );
		$info   = static::$test_token;
		unset( $info['issued_by'] );
		$token = $legacy->set( $info, 300 );
		$this->assertIsArray( ( new Tokens( 'access' ) )->get( $token, true, true ) );
		$other = self::factory()->blog->create();
		switch_to_blog( $other );
		$this->run_shutdown();
		$this->assertCount( 0, ( new Tokens( 'access', self::$author_id ) )->get_all() );
		restore_current_blog();
		$this->assertSame( array(), $legacy->get_all() );
		$this->assertCount( 1, ( new Tokens( 'access', self::$author_id ) )->get_all() );
	}
	public function test_expired_legacy_token_is_unauthorized() {
		$this->register_test_routes();
		$token = $this->set_legacy_token( '_indieauth_token_', -30 );
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$this->start_request_without_current_user();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/protected' ) );
		$this->assertEquals( 401, $response->get_status() );
		$this->run_shutdown();
		$this->assertSame( array(), ( new Tokens( 'access', self::$author_id ) )->get_all() );
	}

	public function test_revoked_legacy_token_is_unauthorized() {
		$this->register_test_routes();
		$token = $this->set_legacy_token();
		$this->assertTrue( ( new Tokens( 'access', self::$author_id ) )->revoke( $token ) );
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;
		$authorize = new Indieauth_Authorize();
		$authorize->load();
		$this->start_request_without_current_user();
		$response = rest_do_request( new WP_REST_Request( 'GET', '/indieauth-test/1.0/protected' ) );
		$this->assertEquals( 401, $response->get_status() );
	}

	// Tests map_meta_cap for standard permissions
	public function test_publish_posts_with_scopes() {				
		add_filter( 'indieauth_scopes', 
				function ( $scopes ) {
					return array( 'create', 'update', 'media' );
				},
				10 
			);
		$this->assertTrue( user_can( static::$author_id, 'publish_posts' ) );
	}

	// Tests map_meta_cap for delete posts
	public function test_delete_posts_without_scope() {				
		add_filter( 'indieauth_response', 
				function ( $token ) {
					return static::$test_token;
				},
				10 
			);
		add_filter( 'indieauth_scopes', 
				function ( $scopes ) {
					return array( 'media' );
				},
				10 
			);
		$this->assertFalse( user_can( static::$author_id, 'delete_posts' ) );
	}

	// Tests map_meta_cap for delete posts
	public function test_delete_posts_with_scope() {				
		add_filter( 'indieauth_response', 
				function ( $token ) {
					return static::$test_token;
				},
				10 
			);
		add_filter( 'indieauth_scopes', 
				function ( $scopes ) {
					return array( 'delete' );
				},
				10 
			);
		$this->assertTrue( user_can( static::$author_id, 'delete_posts' ) );
	}

	// Tests map_meta_cap for delete posts for a user without this permission
	public function test_delete_posts_with_scope_but_no_permission() {				
		add_filter( 'indieauth_response', 
				function ( $token ) {
					return static::$test_token;
				},
				10 
			);
		add_filter( 'indieauth_scopes', 
				function ( $scopes ) {
					return array( 'delete' );
				},
				10 
			);
		$this->assertFalse( user_can( static::$subscriber_id, 'delete_posts' ) );
	}

	// A profile token cannot create an application password, which needs no capability on your own user.
	public function test_profile_scope_cannot_create_app_password() {
		add_filter(
			'indieauth_response',
			function () {
				return static::$test_token;
			}
		);
		add_filter(
			'indieauth_scopes',
			function () {
				return array( 'profile' );
			}
		);
		$this->assertFalse( user_can( static::$author_id, 'create_app_password', static::$author_id ) );
		$this->assertFalse( user_can( static::$author_id, 'edit_user', static::$author_id ) );
	}

	// A token only gets the capabilities of its scopes, not every other capability of the user.
	public function test_create_scope_cannot_manage_options() {
		$admin_id = self::factory()->user->create( array( 'role' => 'administrator' ) );
		add_filter(
			'indieauth_response',
			function () {
				return static::$test_token;
			}
		);
		add_filter(
			'indieauth_scopes',
			function () {
				return array( 'create', 'update', 'media' );
			}
		);
		$this->assertFalse( user_can( $admin_id, 'manage_options' ) );
		$this->assertFalse( user_can( $admin_id, 'activate_plugins' ) );
		$this->assertTrue( user_can( $admin_id, 'publish_posts' ) );
	}

	// Plugins can allow extra capabilities for tokens.
	public function test_allowed_caps_filter() {
		add_filter(
			'indieauth_response',
			function () {
				return static::$test_token;
			}
		);
		add_filter(
			'indieauth_scopes',
			function () {
				return array( 'profile' );
			}
		);
		$this->assertFalse( user_can( static::$author_id, 'upload_files' ) );
		add_filter(
			'indieauth_allowed_caps',
			function ( $allowed ) {
				$allowed[] = 'upload_files';
				return $allowed;
			}
		);
		$this->assertTrue( user_can( static::$author_id, 'upload_files' ) );
	}

	// The Site Health test uses the same lookup as the plugin, without an instance.
	public function test_get_authorization_header_static_http_authorization() {
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer abc';
		$this->assertSame( 'Bearer abc', Indieauth_Authorize::get_authorization_header() );
	}

	public function test_get_authorization_header_static_redirect() {
		$_SERVER['REDIRECT_HTTP_AUTHORIZATION'] = 'Bearer abc';
		$this->assertSame( 'Bearer abc', Indieauth_Authorize::get_authorization_header() );
	}

	// getallheaders() does not exist in every SAPI, the lookup must not fail then.
	public function test_get_authorization_header_none() {
		$this->assertNull( Indieauth_Authorize::get_authorization_header() );
	}
}
