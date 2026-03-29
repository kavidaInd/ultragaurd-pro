<?php
/**
 * RemoteIntelligence — Fetches updated threat intelligence data from the
 * UltraGuard intelligence server and falls back to bundled local JSON files.
 *
 * Architecture
 * ─────────────
 * Every seeder (SignatureSeeder, FirewallSeeder) calls fetch() to obtain data.
 * fetch() tries the remote endpoint first; if the request fails for any reason
 * (no license key, network unreachable, server error, timeout) it transparently
 * returns the local bundled JSON so seeding always completes.
 *
 * Remote endpoint contract
 * ─────────────────────────
 * Base URL:  https://intelligence.ultraguard.net/api/v1/
 *
 * Endpoints:
 *   GET /malware-signatures?since={version}&site={site_url}
 *   GET /attack-patterns?since={version}&site={site_url}
 *   GET /firewall-rules?since={version}&site={site_url}
 *   GET /country-codes           (static, version-gated only)
 *
 * Authentication: X-UltraGuard-License: {license_key}
 *
 * Successful response (200):
 *   {
 *     "_meta":  { "version": "1.2.0", "updated": "2026-03-19", "source": "remote" },
 *     "signatures|patterns|rules|countries": [ … ]
 *   }
 *
 * No-change response (304): server returns 304 when the 'since' version matches
 * the latest available — fetch() returns null so the caller skips re-seeding.
 *
 * Error response (4xx/5xx / network error): fetch() logs and returns local data.
 *
 * Caching
 * ────────
 * Successful remote responses are cached in a WP transient for
 * CACHE_TTL seconds (default 6 hours) per data type to avoid hammering
 * the intelligence server on every admin page load.
 *
 * @package UltraguardPro\support
 * @since   6.5.1
 */

namespace UltraguardPro\support;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class RemoteIntelligence {

    /** Base URL of the UltraGuard intelligence API. */
    const API_BASE = 'https://intelligence.ultraguard.net/api/v1/';

    /** Remote cache TTL in seconds (6 hours). */
    const CACHE_TTL = 21600;

    /** HTTP request timeout in seconds. */
    const TIMEOUT = 15;

    /** Supported data types and their local JSON file names. */
    const DATA_TYPES = [
        'malware-signatures' => 'malware-signatures.json',
        'attack-patterns'    => 'attack-patterns.json',
        'firewall-rules'     => 'firewall-rules.json',
        'country-codes'      => 'country-codes.json',
    ];

    /** Transient key prefix for cached remote responses. */
    const TRANSIENT_PREFIX = 'ultraguard_remote_intel_';

    /** WP option key storing the last remote fetch timestamp per type. */
    const LAST_FETCH_OPTION = 'ultraguard_remote_intel_last_fetch';

    // ── Public API ─────────────────────────────────────────────────────────────

    /**
     * Fetch intelligence data for the given type.
     *
     * Resolution order:
     *   1. WP transient cache (avoids re-fetching within CACHE_TTL)
     *   2. Remote intelligence server (requires valid license key)
     *   3. Bundled local JSON file (always available, never fails)
     *
     * @param  string $type     One of the DATA_TYPES keys.
     * @param  string $since    Currently installed data version (for delta requests).
     * @param  bool   $force    When true, bypasses the transient cache.
     * @return array{
     *   data:    array,          // The parsed JSON payload
     *   source:  'remote'|'local'|'cache',
     *   version: string,
     *   error:   string|null
     * }
     */
    public function fetch( string $type, string $since = '', bool $force = false ): array {
        if ( ! isset( self::DATA_TYPES[ $type ] ) ) {
            return $this->error_result( "Unknown data type: {$type}" );
        }

        // ── 1. Transient cache ─────────────────────────────────────────────────
        if ( ! $force ) {
            $cached = $this->get_cache( $type );
            if ( $cached !== null ) {
                return [
                    'data'    => $cached['data'],
                    'source'  => 'cache',
                    'version' => $cached['_meta']['version'] ?? '',
                    'error'   => null,
                ];
            }
        }

        // ── 2. Remote server ───────────────────────────────────────────────────
        $license_key = $this->get_license_key();
        if ( $license_key ) {
            $remote = $this->fetch_remote( $type, $since, $license_key );
            if ( $remote !== null ) {
                // Cache the successful response
                $this->set_cache( $type, $remote );
                $this->record_fetch_timestamp( $type );

                return [
                    'data'    => $remote,
                    'source'  => 'remote',
                    'version' => $remote['_meta']['version'] ?? '',
                    'error'   => null,
                ];
            }
        }

        // ── 3. Local JSON fallback ─────────────────────────────────────────────
        return $this->read_local( $type );
    }

    /**
     * Fetch all data types in sequence, returning a map of type → result.
     * Uses fetch() per type so each benefits from its own cache slot.
     *
     * @param  string[] $types   Subset of DATA_TYPES keys. Defaults to all.
     * @param  bool     $force   Bypass transient cache.
     * @return array<string, array>  type → fetch() result
     */
    public function fetch_all( array $types = [], bool $force = false ): array {
        if ( empty( $types ) ) {
            $types = array_keys( self::DATA_TYPES );
        }

        $results = [];
        foreach ( $types as $type ) {
            $results[ $type ] = $this->fetch( $type, '', $force );
        }
        return $results;
    }

    /**
     * Check whether a newer version of the given data type is available
     * on the remote server without downloading the full payload.
     *
     * Uses a lightweight HEAD request; falls back to false on error.
     *
     * @param  string $type     Data type key.
     * @param  string $current  Currently installed version string.
     * @return bool
     */
    public function remote_update_available( string $type, string $current ): bool {
        $license_key = $this->get_license_key();
        if ( ! $license_key ) { return false; }

        $url  = self::API_BASE . $type . '/version';
        $result = SecureRemoteTransport::signed_request(
            'HEAD',
            add_query_arg( [ 'current' => $current, 'site' => home_url() ], $url ),
            $type . '/version',
            [],
            $license_key,
            home_url(),
            'UltraGuard-Pro/' . ( defined( 'ULTRAGUARD_PRO_VERSION' ) ? ULTRAGUARD_PRO_VERSION : '0' ),
            [ 'timeout' => 8 ]
        );

        if ( ! $result['success'] || ! is_array( $result['response'] ) ) { return false; }

        $remote_version = wp_remote_retrieve_header( $result['response'], 'x-ultraguard-version' );
        if ( ! $remote_version ) { return false; }

        return version_compare( $remote_version, $current, '>' );
    }

    /**
     * Purge all cached remote responses, forcing fresh fetches on next run.
     *
     * @return void
     */
    public function purge_cache(): void {
        foreach ( array_keys( self::DATA_TYPES ) as $type ) {
            delete_transient( self::TRANSIENT_PREFIX . $type );
        }
    }

    /**
     * Return the timestamp of the last successful remote fetch for a type,
     * or 0 if never fetched.
     *
     * @param  string $type
     * @return int  Unix timestamp
     */
    public function last_fetch_time( string $type ): int {
        $map = (array) get_option( self::LAST_FETCH_OPTION, [] );
        return (int) ( $map[ $type ] ?? 0 );
    }

    // ── Private: HTTP ──────────────────────────────────────────────────────────

    /**
     * Make the authenticated GET request to the intelligence server.
     *
     * Returns the decoded payload array on success, or null on any error
     * (network failure, non-200 status, invalid JSON, 304 not-modified).
     *
     * @param  string $type
     * @param  string $since
     * @param  string $license_key
     * @return array|null
     */
    private function fetch_remote( string $type, string $since, string $license_key ): ?array {
        $url = add_query_arg(
            array_filter( [
                'since' => $since,
                'site'  => home_url(),
                'wp'    => get_bloginfo( 'version' ),
            ] ),
            self::API_BASE . $type
        );

        $result = SecureRemoteTransport::signed_request(
            'GET',
            $url,
            $type,
            [],
            $license_key,
            home_url(),
            'UltraGuard-Pro/' . ( defined( 'ULTRAGUARD_PRO_VERSION' ) ? ULTRAGUARD_PRO_VERSION : '0' ),
            [
                'timeout'    => self::TIMEOUT,
                'user-agent' => 'UltraGuard-Pro/' . ( defined( 'ULTRAGUARD_PRO_VERSION' ) ? ULTRAGUARD_PRO_VERSION : '0' ),
            ]
        );

        if ( ! $result['success'] ) {
            $this->log( "Remote fetch failed [{$type}]: " . ( $result['message'] ?? 'unknown error' ) );
            return null;
        }

        $code = (int) ( $result['code'] ?? 0 );

        // 304 = our version is already current
        if ( $code === 304 ) {
            return null;
        }

        if ( $code !== 200 ) {
            $this->log( "Remote fetch [{$type}] returned HTTP {$code}" );
            return null;
        }

        if ( ! SecureRemoteTransport::verify_response( $result['response'], (string) $result['request_id'], $license_key, $this->require_signed_responses() ) ) {
            $this->log( "Remote fetch [{$type}] failed response signature verification." );
            return null;
        }

        $body = (string) wp_remote_retrieve_body( $result['response'] );
        $data = json_decode( $body, true );

        if ( json_last_error() !== JSON_ERROR_NONE ) {
            $this->log( "Remote fetch [{$type}]: invalid JSON — " . json_last_error_msg() );
            return null;
        }

        // Validate minimal structure
        if ( empty( $data ) || ! is_array( $data ) ) {
            $this->log( "Remote fetch [{$type}]: empty payload" );
            return null;
        }

        // Tag source in meta for admin UI display
        if ( isset( $data['_meta'] ) ) {
            $data['_meta']['source'] = 'remote';
        }

        return $data;
    }

    /**
     * Build HTTP headers for the intelligence API request.
     *
     * @param  string $license_key
     * @return array<string, string>
     */
    private function build_headers( string $license_key ): array {
        $request = SecureRemoteTransport::build_request_context(
            'GET',
            '/',
            [],
            $license_key,
            home_url(),
            'UltraGuard-Pro/' . ( defined( 'ULTRAGUARD_PRO_VERSION' ) ? ULTRAGUARD_PRO_VERSION : '0' ),
            [
                'X-UltraGuard-License' => $license_key,
                'X-UltraGuard-Site'    => home_url(),
                'Accept-Encoding'      => 'gzip, deflate',
            ]
        );

        return $request['headers'];
    }

    private function require_signed_responses(): bool {
        return (bool) apply_filters( 'ultraguard_pro/remote_intelligence/require_signed_response', false );
    }

    // ── Private: local JSON ────────────────────────────────────────────────────

    /**
     * Read and return the bundled local JSON file for the given type.
     *
     * @param  string $type
     * @return array  fetch()-shaped result array
     */
    private function read_local( string $type ): array {
        $file = self::DATA_TYPES[ $type ];
        $path = $this->json_dir() . $file;

        if ( ! file_exists( $path ) ) {
            return $this->error_result( "Local data file not found: {$path}" );
        }

        $raw = file_get_contents( $path );
        if ( $raw === false ) {
            return $this->error_result( "Could not read local data file: {$path}" );
        }

        $data = json_decode( $raw, true );
        if ( json_last_error() !== JSON_ERROR_NONE ) {
            return $this->error_result( "Invalid JSON in {$file}: " . json_last_error_msg() );
        }

        if ( isset( $data['_meta'] ) ) {
            $data['_meta']['source'] = 'local';
        }

        return [
            'data'    => $data,
            'source'  => 'local',
            'version' => $data['_meta']['version'] ?? '',
            'error'   => null,
        ];
    }

    // ── Private: cache ─────────────────────────────────────────────────────────

    /**
     * Retrieve a cached remote response.
     *
     * @param  string $type
     * @return array|null  Parsed JSON payload or null on cache miss
     */
    private function get_cache( string $type ): ?array {
        $cached = get_transient( self::TRANSIENT_PREFIX . $type );
        return is_array( $cached ) ? $cached : null;
    }

    /**
     * Store a remote response payload in the WP transient cache.
     *
     * @param  string $type
     * @param  array  $data
     * @return void
     */
    private function set_cache( string $type, array $data ): void {
        set_transient( self::TRANSIENT_PREFIX . $type, $data, self::CACHE_TTL );
    }

    /**
     * Record the current time as the last fetch timestamp for this type.
     *
     * @param  string $type
     * @return void
     */
    private function record_fetch_timestamp( string $type ): void {
        $map          = (array) get_option( self::LAST_FETCH_OPTION, [] );
        $map[ $type ] = time();
        update_option( self::LAST_FETCH_OPTION, $map, false );
    }

    // ── Private: helpers ───────────────────────────────────────────────────────

    /**
     * Retrieve the active license key from plugin settings.
     *
     * Returns an empty string when no key is configured, which causes
     * fetch() to skip the remote request and use local files.
     *
     * @return string
     */
    private function get_license_key(): string {
        // Check dedicated license option first, then fall back to main settings
        $key = (string) get_option( 'ultraguard_pro_license_key', '' );
        if ( $key ) { return $key; }

        $settings = (array) get_option( 'ultraguard_pro_settings', [] );
        return (string) ( $settings['license_key'] ?? '' );
    }

    /**
     * Absolute path to the bundled JSON assets directory.
     *
     * @return string  e.g. /var/www/html/wp-content/plugins/ultraguard-pro/assets/json/
     */
    private function json_dir(): string {
        $base = defined( 'ULTRAGUARD_PRO_PATH' )
            ? ULTRAGUARD_PRO_PATH
            : trailingslashit( dirname( __DIR__, 2 ) );
        return trailingslashit( $base . 'assets/json' );
    }

    /**
     * Write a debug-gated log entry.
     *
     * @param string $msg
     */
    private function log( string $msg ): void {
        if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
            \UltraguardPro\core\Logger::error( '[UltraGuard RemoteIntelligence] ' . $msg );
        }
    }

    /**
     * Build a standardised error result array.
     *
     * @param  string $message
     * @return array
     */
    private function error_result( string $message ): array {
        $this->log( $message );
        return [
            'data'    => [],
            'source'  => 'error',
            'version' => '',
            'error'   => $message,
        ];
    }
}
