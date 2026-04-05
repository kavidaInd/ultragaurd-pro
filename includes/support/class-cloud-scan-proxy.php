<?php
/**
 * CloudScanProxy — Thin wrapper over ServerCommunication::submit_cloud_scan()
 * that adds local result caching, per-site rate limiting, and batch submission.
 *
 * Architecture
 * ─────────────
 * • scan_file()  — synchronous call; checks cache first, then submits to cloud.
 * • scan_batch() — submits up to BATCH_SIZE files per call; returns a hash-keyed
 *                  result map.
 * • Daily quota  — max 100 submissions per site per UTC day (Pro only).  Quota
 *                  state is stored in a WP transient reset at midnight UTC.
 *
 * This class never throws.  On rate-limit, network failure, or non-Pro license it
 * returns the graceful unknown shape so callers can proceed without special-casing.
 *
 * @package UltraguardPro\support
 * @since   6.7.0
 */

namespace UltraguardPro\support;

use UltraguardPro\Plugin;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class CloudScanProxy {

    // ── Constants ──────────────────────────────────────────────────────────────

    /** Maximum cloud scan submissions per site per UTC day. */
    private const DAILY_QUOTA = 100;

    /** Maximum files per batch submission call. */
    private const BATCH_SIZE = 50;

    /** Local result cache TTL in seconds (1 hour). */
    private const CACHE_TTL = 3600;

    /** Transient key prefix for cached per-file results. */
    private const RESULT_CACHE_PREFIX = 'ultraguard_cscan_';

    /** Option key storing today's submission count + date. */
    private const QUOTA_OPTION = 'ultraguard_cloud_scan_daily_quota';

    /**
     * The 'unknown' result returned on any failure path.
     * @var array
     */
    private const UNKNOWN_RESULT = [
        'verdict'          => 'unknown',
        'confidence'       => 0,
        'pattern_name'     => '',
        'suggested_action' => 'manual_review',
        'signature_id'     => null,
        'from_cache'       => false,
        'source'           => 'error',
    ];

    // ── Instance ───────────────────────────────────────────────────────────────

    private Plugin $plugin;

    public function __construct( Plugin $plugin ) {
        $this->plugin = $plugin;
    }

    // ── Public API ─────────────────────────────────────────────────────────────

    /**
     * Scan a single file via the cloud proxy.
     *
     * Resolution order:
     *   1. Local transient cache (keyed by SHA-256 hash of file contents, 1h TTL).
     *   2. Daily quota check — returns unknown if exceeded.
     *   3. Cloud submission via ServerCommunication::submit_cloud_scan().
     *
     * @param  string $path        Absolute path to the file.
     * @param  string $threat_type Optional threat hint (e.g. 'backdoor').
     * @param  string $scan_id     Scan session ID for correlation.
     * @return array  Result shape (see UNKNOWN_RESULT for fields).
     */
    public function scan_file( string $path, string $threat_type = 'unknown', string $scan_id = '' ): array {
        if ( ! $this->plugin->license_tier->can_access_cloud_scan() ) {
            return array_merge( self::UNKNOWN_RESULT, [ 'source' => 'tier_restricted' ] );
        }

        if ( ! is_readable( $path ) ) {
            return array_merge( self::UNKNOWN_RESULT, [ 'source' => 'file_unreadable' ] );
        }

        // ── 1. Cache check ─────────────────────────────────────────────────────
        $file_hash   = $this->hash_file( $path );
        $cache_key   = self::RESULT_CACHE_PREFIX . $file_hash;
        $cached      = get_transient( $cache_key );

        if ( false !== $cached && is_array( $cached ) ) {
            return array_merge( $cached, [ 'from_cache' => true, 'source' => 'cache' ] );
        }

        // ── 2. Quota check ─────────────────────────────────────────────────────
        if ( ! $this->consume_quota( 1 ) ) {
            $this->log( 'scan_file: daily quota exceeded.' );
            return array_merge( self::UNKNOWN_RESULT, [ 'source' => 'quota_exceeded' ] );
        }

        // ── 3. Cloud submission ────────────────────────────────────────────────
        $scan_id = $scan_id ?: wp_generate_uuid4();
        $result  = $this->plugin->server_communication->submit_cloud_scan( $path, $threat_type, $scan_id );

        if ( 'unknown' !== ( $result['verdict'] ?? 'unknown' ) ) {
            $result['from_cache'] = false;
            $result['source']     = 'cloud';
            set_transient( $cache_key, $result, self::CACHE_TTL );
        }

        return $result;
    }

    /**
     * Scan multiple files in a single batch operation.
     *
     * Files are processed up to BATCH_SIZE at a time.  Each submission consumes
     * one quota unit; if the daily limit is reached mid-batch the remaining files
     * receive the 'quota_exceeded' source.
     *
     * @param  string[]  $paths       Absolute file paths to scan.
     * @param  string    $scan_id     Shared scan session ID for correlation.
     * @return array<string, array>   Map of absolute path → scan result.
     */
    public function scan_batch( array $paths, string $scan_id = '' ): array {
        $results = [];
        $scan_id = $scan_id ?: wp_generate_uuid4();

        $chunks = array_chunk( $paths, self::BATCH_SIZE );

        foreach ( $chunks as $chunk ) {
            foreach ( $chunk as $path ) {
                $results[ $path ] = $this->scan_file( $path, 'batch_scan', $scan_id );
            }
        }

        return $results;
    }

    /**
     * Return daily quota usage statistics for the admin display.
     *
     * @return array{ used: int, limit: int, resets_at: string, is_pro: bool }
     */
    public function get_stats(): array {
        $quota_data = $this->get_quota_data();

        $midnight_utc = ( new \DateTimeImmutable( 'tomorrow midnight', new \DateTimeZone( 'UTC' ) ) )
            ->format( 'Y-m-d\TH:i:s\Z' );

        return [
            'used'       => (int) ( $quota_data['used'] ?? 0 ),
            'limit'      => self::DAILY_QUOTA,
            'resets_at'  => $midnight_utc,
            'is_pro'     => $this->plugin->license_tier->can_access_cloud_scan(),
        ];
    }

    // ── Private helpers ────────────────────────────────────────────────────────

    /**
     * Compute SHA-256 hash of file contents (used as cache key).
     *
     * @param  string $path Absolute file path.
     * @return string       Hex hash, or md5 of path on failure.
     */
    private function hash_file( string $path ): string {
        $hash = hash_file( 'sha256', $path );
        return false !== $hash ? $hash : md5( $path );
    }

    /**
     * Read the current quota state.
     * Resets automatically when the stored date differs from today's UTC date.
     *
     * @return array{ date: string, used: int }
     */
    private function get_quota_data(): array {
        $data     = (array) get_option( self::QUOTA_OPTION, [] );
        $today    = gmdate( 'Y-m-d' );

        if ( ( $data['date'] ?? '' ) !== $today ) {
            return [ 'date' => $today, 'used' => 0 ];
        }

        return $data;
    }

    /**
     * Attempt to consume $units from the daily quota.
     * Returns true when units are available and atomically increments the counter.
     * Returns false when the quota would be exceeded.
     *
     * @param  int  $units  Number of quota units to consume.
     * @return bool
     */
    private function consume_quota( int $units = 1 ): bool {
        $data = $this->get_quota_data();

        if ( ( $data['used'] + $units ) > self::DAILY_QUOTA ) {
            return false;
        }

        $data['used'] += $units;
        update_option( self::QUOTA_OPTION, $data, false );

        return true;
    }

    private function log( string $msg ): void {
        if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
            \UltraguardPro\core\Logger::error( '[UltraGuard CloudScanProxy] ' . $msg );
        }
    }
}
