<?php
/**
 * UltraGuard Pro — Server-Sent Events (SSE) Stream
 *
 * Modular SSE system where modules register their own channels.
 * Replaces constant AJAX polling with a single long-lived HTTP connection.
 *
 * Flow:
 *  1. Modules register channels via 'ultraguard_pro_register_sse_channels' hook
 *  2. Client connects: GET wp-admin/admin-ajax.php?action=ultraguard_sse_stream&channels=a,b&nonce=X
 *  3. Server sets SSE headers, enters a loop (~30 s max for shared hosting)
 *  4. Each tick: check subscribed channels for changed data, push deltas only
 *  5. Client EventSource reconnects automatically with Last-Event-ID
 *  6. If SSE is blocked/unsupported, JS falls back to minimal smart polling
 *
 * @package UltraguardPro\view
 */

namespace UltraguardPro\view;

use UltraguardPro\core\CacheManager;

defined( 'ABSPATH' ) || exit;

class SseStream {

    /** Max seconds to hold the connection open (increased for better SSE experience) */
    const MAX_DURATION = 60;

    /** Seconds between server-side ticks */
    const TICK_INTERVAL = 2;

    /** Heartbeat every N ticks to keep connection alive */
    const HEARTBEAT_EVERY = 5;

    /** Cache key prefix for last-sent fingerprints (per channel per client) */
    const FP_PREFIX = 'sse_fp_';

    /**
     * How often (in ticks) to push a refreshed nonce to the client.
     * At TICK_INTERVAL=2s this equals 300s (5 min), well within the 12-hour
     * WP nonce window so the client always reconnects with a valid nonce.
     */
    const NONCE_REFRESH_EVERY = 150;

    /**
     * Hook name for registering SSE channels.
     * Modules should use this to register their channels.
     */
    const REGISTER_HOOK = 'ultraguard_pro_register_sse_channels';

    /** @var \UltraguardPro\ultraguard_pro Plugin root */
    private $plugin;

    /** @var CacheManager */
    private $cache;

    /** @var array Registered channels registry */
    private static $channels = [];

    /** @var bool Whether channels have been registered */
    private static $registered = false;

    public function __construct( $plugin ) {
        $this->plugin   = $plugin;
        $this->cache   = CacheManager::get_instance();
    }

    /**
     * Register the SSE AJAX endpoint and channel registry.
     */
    public function register(): void {
        add_action( 'wp_ajax_ultraguard_sse_stream', [ $this, 'handle_stream' ] );
        add_action( self::REGISTER_HOOK, [ $this, 'register_default_channels' ] );
    }

    /**
     * Register a SSE channel.
     *
     * @param string   $channel_id    Unique channel identifier
     * @param callable $data_callback Callback to fetch channel data: function() : array
     * @param array    $options       Channel options:
     *   - 'throttle_ticks' (int): How often to check this channel (default: 1)
     *   - 'idle_ticks' (int): How often to check when idle (default: 5)
     *   - 'is_active_callback' (callable): Callback to check if channel is active
     */
    public static function register_channel( string $channel_id, callable $data_callback, array $options = [] ): void {
        self::$channels[ $channel_id ] = [
            'id'                => $channel_id,
            'data_callback'     => $data_callback,
            'throttle_ticks'   => $options['throttle_ticks'] ?? 1,
            'idle_ticks'       => $options['idle_ticks'] ?? 5,
            'is_active_callback' => $options['is_active_callback'] ?? null,
        ];
    }

    /**
     * Unregister a SSE channel.
     */
    public static function unregister_channel( string $channel_id ): void {
        unset( self::$channels[ $channel_id ] );
    }

    /**
     * Get all registered channels.
     */
    public static function get_channels(): array {
        return self::$channels;
    }

    /**
     * Check if a channel is registered.
     */
    public static function channel_exists( string $channel_id ): bool {
        return isset( self::$channels[ $channel_id ] );
    }

    /**
     * Register default core channels.
     * Modules should use the hook to register their own.
     * This method is kept for backwards compatibility - new modules should
     * use the 'ultraguard_pro_register_sse_channels' hook instead.
     */
    public function register_default_channels(): void {
        if ( self::$registered ) {
            return;
        }
        self::$registered = true;

        // Core system channels that are always available
        $plugin = $this->plugin;

        self::register_channel( 'security_score', function() use ( $plugin ) {
            return $this->fetch_security_score();
        }, [ 'idle_ticks' => 6 ] );

        self::register_channel( 'threat_feed', function() use ( $plugin ) {
            return $this->fetch_threat_feed();
        }, [ 'idle_ticks' => 6 ] );
    }

    // =========================================================================
    // STREAM HANDLER
    // =========================================================================

    public function handle_stream(): void {
        // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- SSE streams intentionally lift the execution limit for a bounded long-lived connection.
        @set_time_limit( 0 );
        @ignore_user_abort( true );

        // Verify nonce
        $nonce = sanitize_text_field( wp_unslash( $_GET['nonce'] ?? $_POST['nonce'] ?? ''  ) );
        if ( ! wp_verify_nonce( $nonce, 'ultraguard_admin_nonce' ) ) {
            http_response_code( 403 );
            echo 'data: {"error":"invalid nonce"}'."\n\n";
            return;
        }

        if ( ! function_exists( '\\UltraguardPro\\ultraguard_current_user_can_manage' ) || ! \UltraguardPro\ultraguard_current_user_can_manage() ) {
            http_response_code( 403 );
            echo 'data: {"error":"insufficient permissions"}'."\n\n";
            return;
        }

        // Parse subscribed channels from query string
        $raw_channels  = sanitize_text_field( wp_unslash( $_GET['channels'] ?? ''  ) );
        $channels       = array_slice( array_filter( array_map( 'sanitize_key', explode( ',', $raw_channels ) ) ), 0, 10 );
        $client_id     = substr( sanitize_text_field( wp_unslash( $_GET['client_id'] ?? 'unknown'  ) ), 0, 64 );
        $last_event_id = sanitize_text_field( wp_unslash( $_SERVER['HTTP_LAST_EVENT_ID'] ?? '' ) );

        if ( empty( $channels ) ) {
            http_response_code( 400 );
            echo 'data: {"error":"no channels"}'."\n\n";
            return;
        }

        // Trigger channel registration hook
        do_action( self::REGISTER_HOOK );

        // Filter to only registered channels
        $subscribed_channels = array_filter( $channels, [ self::class, 'channel_exists' ] );

        if ( empty( $subscribed_channels ) ) {
            http_response_code( 400 );
            echo 'data: {"error":"no valid channels"}'."\n\n";
            return;
        }

        // Set SSE headers
        $this->set_sse_headers();

        // Flush any existing output buffers
        while ( ob_get_level() > 0 ) {
            ob_end_flush();
        }

        $start     = time();
        $tick      = 0;
        $fp_key    = self::FP_PREFIX . md5( $client_id );
        $fingerprints = $this->cache->get_db( $fp_key ) ?: [];

        // Send initial connection event
        $this->send_event( 'connected', [
            'channels'  => array_values( $subscribed_channels ),
            'client_id' => $client_id,
            'server_ts' => time(),
        ] );

        // ── Main push loop ────────────────────────────────────────────────────
        while ( ( time() - $start ) < self::MAX_DURATION ) {

            if ( connection_aborted() ) {
                break;
            }

            $tick++;

            // Heartbeat keeps nginx/Apache from killing idle connection
            if ( $tick % self::HEARTBEAT_EVERY === 0 ) {
                $this->send_heartbeat( $tick );
            }

            foreach ( $subscribed_channels as $channel_id ) {
                if ( ! isset( self::$channels[ $channel_id ] ) ) {
                    continue;
                }

                $channel = self::$channels[ $channel_id ];

                // Check if channel should be throttled
                $is_active = false;
                if ( $channel['is_active_callback'] && is_callable( $channel['is_active_callback'] ) ) {
                    $is_active = (bool) call_user_func( $channel['is_active_callback'] );
                }

                $throttle_ticks = $is_active ? $channel['throttle_ticks'] : $channel['idle_ticks'];
                if ( $tick % $throttle_ticks !== 1 ) {
                    continue;
                }

                // Fetch channel data
                $data = null;
                if ( is_callable( $channel['data_callback'] ) ) {
                    try {
                        $result = call_user_func( $channel['data_callback'] );
                        $data = is_array( $result ) ? $result : null;
                    } catch ( \Throwable $e ) {
                        $data = [ 'error' => 'Failed to fetch channel data' ];
                    }
                }

                if ( $data === null ) {
                    continue;
                }

                $current_fp = md5( wp_json_encode( $data ) ?: '' );
                $last_fp    = $fingerprints[ $channel_id ] ?? '';

                if ( $current_fp !== $last_fp ) {
                    $this->send_event( $channel_id, $data, $tick );
                    $fingerprints[ $channel_id ] = $current_fp;
                }
            }

            // Persist fingerprints
            $this->cache->set_db( $fp_key, $fingerprints, 60 );

            // Periodically push a fresh nonce
            if ( $tick % self::NONCE_REFRESH_EVERY === 0 ) {
                $this->send_event( 'nonce_refresh', [
                    'nonce' => wp_create_nonce( 'ultraguard_admin_nonce' ),
                ] );
            }

            // Sleep between ticks
            if ( ( time() - $start ) < ( self::MAX_DURATION - self::TICK_INTERVAL ) ) {
                sleep( self::TICK_INTERVAL );
            } else {
                break;
            }
        }

        $this->send_event( 'stream_end', [ 'reconnect' => true, 'ts' => time() ] );
        exit;
    }

    // =========================================================================
    // DEFAULT CHANNEL DATA FETCHERS
    // =========================================================================

    private function fetch_antivirus_status(): array {
        $scan = get_option( 'ultraguard_active_scan', [] );
        $is_scanning = ( ( $scan['status'] ?? '' ) === 'running' );

        return [
            'status'           => $is_scanning ? 'scanning' : 'idle',
            'status_label'     => $is_scanning ? __( 'Scanning', 'ultraguard-security-suite' ) : __( 'Idle', 'ultraguard-security-suite' ),
            'is_scanning'      => $is_scanning,
            'progress'         => (int) ( $scan['progress'] ?? 0 ),
            'progress_label'   => ( $scan['progress'] ?? 0 ) . '%',
            'phase_label'      => $scan['phase'] ?? '',
            'current_file'     => $scan['current_file'] ?? '',
            'files_scanned'    => (int) ( $scan['files_scanned'] ?? 0 ),
            'total_files'      => (int) ( $scan['total_files'] ?? 0 ),
            'threats_found'    => (int) ( $scan['threats_found'] ?? 0 ),
            'infected_files'   => (int) ( $scan['infected_files'] ?? 0 ),
            'suspicious_files' => (int) ( $scan['suspicious_files'] ?? 0 ),
            'clean_files'      => (int) ( $scan['clean_files'] ?? 0 ),
            'quarantined'      => (int) ( $scan['quarantined'] ?? 0 ),
            'last_scan_human'  => $scan['last_scan_human'] ?? '',
            'elapsed_human'    => $scan['elapsed_human'] ?? '',
            'estimated_human'  => $scan['estimated_human'] ?? '',
            'scan_type'        => $scan['scan_type'] ?? '',
            'current_batch'    => (int) ( $scan['current_batch'] ?? 0 ),
            'total_batches'    => (int) ( $scan['total_batches'] ?? 0 ),
            'scan_just_completed' => (bool) ( $scan['scan_just_completed'] ?? false ),
        ];
    }

    private function fetch_filechecker_progress(): array {
        $progress = get_transient( 'ultraguard_fc_scan_in_progress' );

        if ( $progress && ! empty( $progress ) ) {
            return [
                'is_scanning'     => true,
                'session_id'      => $progress['session_id']      ?? '',
                'type'            => $progress['type']            ?? 'full',
                'percent'         => (int) ( $progress['percent']         ?? 0 ),
                'status'          => $progress['status']          ?? 'running',
                'started_at'      => $progress['started_at']      ?? time(),
                'current_file'    => $progress['current_file']    ?? '',
                'changes_found'   => (int) ( $progress['changes_found']   ?? 0 ),
                'files_processed' => (int) ( $progress['files_processed'] ?? 0 ),
            ];
        }

        return [
            'is_scanning'     => false,
            'percent'         => 0,
            'current_file'    => '',
            'changes_found'   => 0,
            'files_processed' => 0,
        ];
    }

    private function fetch_file_scanner_status(): array {
        $progress = get_transient( 'ultraguard_fc_scan_in_progress' );
        $is_scanning = ! empty( $progress );

        $tbl = $this->tbl( 'file_integrity' );
        $changes = $tbl ? (int) $tbl->count() : 0;

        $last_check = get_option( 'ultraguard_fc_last_scan', '' );
        $last_check_human = $last_check
            ? human_time_diff( strtotime( $last_check ), time() ) . ' ' . __( 'ago', 'ultraguard-security-suite' )
            : __( 'Never', 'ultraguard-security-suite' );

        return [
            'status'            => $is_scanning ? 'scanning' : ( $changes > 0 ? 'warning' : 'ok' ),
            'status_label'      => $is_scanning ? __( 'Scanning', 'ultraguard-security-suite' ) : ( $changes > 0 ? __( 'Changes Detected', 'ultraguard-security-suite' ) : __( 'Protected', 'ultraguard-security-suite' ) ),
            'files_checked'     => (int) ( $progress['files_processed'] ?? get_option( 'ultraguard_fc_last_files_checked', 0 ) ),
            'changes_detected'  => $changes,
            'last_check_human'  => $last_check_human,
            'quarantined'       => $this->tbl( 'fc_quarantine' ) ? (int) $this->tbl( 'fc_quarantine' )->count() : 0,
        ];
    }

    private function fetch_firewall_status(): array {
        $today = \UltraguardPro\core\Utils::site_day_start_utc();

        $logs_tbl         = $this->tbl( 'firewall_logs' );
        $rules_tbl        = $this->tbl( 'firewall_rules' );
        $blocked_tbl      = $this->tbl( 'ip_blacklist' );
        $blocked_reqs_tbl = $this->tbl( 'blocked_requests' );

        $blocked_today = $logs_tbl
            ? \UltraguardPro\core\DatabaseCrud::count_since( 'ultraguard_firewall_logs', [ 'action' => 'blocked' ], 'created_at', $today )
            : ( $blocked_reqs_tbl ? \UltraguardPro\core\DatabaseCrud::count_since( 'ultraguard_blocked_requests', [], 'created_at', $today ) : 0 );
        $blocked_total = $blocked_tbl ? (int) $blocked_tbl->count( [ 'is_active' => 1 ], 'id', false ) : 0;
        $active_rules  = $rules_tbl  ? (int) $rules_tbl->count( [ 'is_active' => 1 ], 'id', false ) : 0;

        $top_ip = '';
        if ( $logs_tbl && method_exists( $logs_tbl, 'get_top_ips' ) ) {
            $top = $logs_tbl->get_top_ips( 1 );
            $top_ip = $top[0]['ip'] ?? '';
        }

        $recent_blocks = [];
        if ( $logs_tbl && method_exists( $logs_tbl, 'get_recent' ) ) {
            $recent_blocks = array_slice( (array) $logs_tbl->get_recent( 5, 'created_at', [], false ), 0, 5 );
        }

        return [
            'status'        => $active_rules > 0 ? 'active' : 'inactive',
            'status_label'  => $active_rules > 0 ? __( 'Active', 'ultraguard-security-suite' ) : __( 'Inactive', 'ultraguard-security-suite' ),
            'blocked_today' => $blocked_today,
            'blocked_total' => $blocked_total,
            'active_rules'  => $active_rules,
            'top_threat_ip' => $top_ip,
            'recent_blocks' => $recent_blocks,
        ];
    }

    private function fetch_login_status(): array {
        $today = \UltraguardPro\core\Utils::site_day_start_utc();

        $att_tbl = $this->tbl( 'login_attempts' );
        $lo_tbl  = $this->tbl( 'login_limiter_lockouts' );
        $bl_tbl  = $this->tbl( 'll_blocked_ips' );

        $attempts_today = $att_tbl ? (int) $att_tbl->count( [ 'status' => 'failed', 'created_at >=' => $today ], 'id', false ) : 0;
        $locked_now     = $lo_tbl  ? (int) $lo_tbl->count( [ 'is_active' => 1 ], 'id', false ) : 0;
        $blocked_ips    = $bl_tbl  ? (int) $bl_tbl->count( [ 'is_active' => 1 ], 'id', false ) : 0;

        $last_attempt_human = '';
        if ( $att_tbl && method_exists( $att_tbl, 'get_last_row' ) ) {
            $row = $att_tbl->get_last_row( [ 'status' => 'failed' ] );
            if ( ! empty( $row['created_at'] ) ) {
                $last_attempt_human = human_time_diff( strtotime( $row['created_at'] ), time() ) . ' ' . __( 'ago', 'ultraguard-security-suite' );
            }
        }

        $recent_attempts = [];
        if ( $att_tbl && method_exists( $att_tbl, 'get_recent' ) ) {
            $recent_attempts = array_slice( (array) $att_tbl->get_recent( 5 ), 0, 5 );
        }

        return [
            'attempts_today'     => $attempts_today,
            'locked_now'         => $locked_now,
            'blocked_ips'        => $blocked_ips,
            'last_attempt_human' => $last_attempt_human,
            'recent_attempts'    => $recent_attempts,
        ];
    }

    private function fetch_htaccess_status(): array {
        $htaccess_path = ABSPATH . '.htaccess';
        $exists        = file_exists( $htaccess_path );
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- direct writability check
        $writable      = $exists && is_writable( $htaccess_path );

        $change_tbl    = $this->tbl( 'htaccess_change_log' );
        $today         = \UltraguardPro\core\Utils::site_day_start_utc();
        $blocks_today  = $change_tbl ? (int) $change_tbl->count( [ 'created_at >=' => $today ], 'id', false ) : 0;

        $last_modified_human = '';
        if ( $exists ) {
            $mtime = filemtime( $htaccess_path );
            if ( $mtime ) {
                $last_modified_human = human_time_diff( $mtime, time() ) . ' ' . __( 'ago', 'ultraguard-security-suite' );
            }
        }

        $rules_active = 0;
        if ( $change_tbl && method_exists( $change_tbl, 'count' ) ) {
            $rules_active = (int) $change_tbl->count( [ 'type' => 'security_rule' ] );
        }

        return [
            'status'             => $exists ? ( $writable ? 'ok' : 'warning' ) : 'error',
            'status_label'       => $exists ? ( $writable ? __( 'Protected', 'ultraguard-security-suite' ) : __( 'Read-only', 'ultraguard-security-suite' ) ) : __( 'Missing', 'ultraguard-security-suite' ),
            'rules_active'       => $rules_active,
            'blocks_today'       => $blocks_today,
            'last_modified_human'=> $last_modified_human,
            'integrity_ok'       => $exists && $writable,
        ];
    }

    private function fetch_security_score(): array {
        $plugin = $this->get_plugin_instance();
        if ( $plugin && isset( $plugin->dashboard ) ) {
            try {
                $handler = \UltraguardPro\modules\dashboard\DashboardDataHandler::get_instance( $plugin );
                $score   = $handler->get_security_score();
                return [
                    'score'       => $score['score'] ?? 0,
                    'level'       => $score['level'] ?? 'warning',
                    'label'       => ucfirst( $score['level'] ?? 'warning' ),
                    'status_text' => ucfirst( $score['level'] ?? 'warning' ),
                ];
            } catch ( \Throwable $e ) {
                // fall through to inline calculation
            }
        }

        $settings_key = function ( $key, $default ) {
            return (bool) get_option( 'ultraguard_' . $key, $default );
        };
        $score = 30;
        $score += $settings_key( 'firewall_enabled',      true  ) ? 20 : 0;
        $score += $settings_key( 'login_limiter_enabled', true  ) ? 15 : 0;
        $score += $settings_key( 'antivirus_enabled',     true  ) ? 20 : 0;
        $score += $settings_key( 'file_checker_enabled',  true  ) ? 10 : 0;
        $score += is_ssl()                                         ?  5 : 0;
        $score  = max( 0, min( 100, $score ) );

        $level = $score >= 80 ? 'excellent' : ( $score >= 60 ? 'good' : ( $score >= 40 ? 'warning' : 'critical' ) );

        return [
            'score'       => $score,
            'level'       => $level,
            'label'       => ucfirst( $level ),
            'status_text' => ucfirst( $level ),
        ];
    }

    private function fetch_threat_feed(): array {
        $feed_table = $this->tbl( 'threat_feed' );
        $total = $feed_table ? (int) $feed_table->count() : 0;
        $today = \UltraguardPro\core\Utils::site_day_start_utc();

        return [
            'total_ips'   => $total,
            'synced_at'   => get_option( 'ip_intelligence_last_sync', '' ),
        ];
    }

    private function fetch_vuln_scan_status(): array {
        $status = get_transient( 'ultraguard_vuln_scan_status' );

        return [
            'status'   => $status['status'] ?? 'idle',
            'progress' => (int) ( $status['progress'] ?? 0 ),
            'phase'    => $status['phase'] ?? '',
        ];
    }

    private function fetch_db_scan_status(): array {
        $status = get_transient( 'ultraguard_db_scan_status' );

        return [
            'status'   => $status['status'] ?? 'idle',
            'progress' => (int) ( $status['progress'] ?? 0 ),
            'phase'    => $status['phase'] ?? '',
        ];
    }

    // =========================================================================
    // SSE PROTOCOL HELPERS
    // =========================================================================

    private function set_sse_headers(): void {
        header( 'Content-Type: text/event-stream' );
        header( 'Cache-Control: no-cache, no-store, must-revalidate' );
        header( 'X-Accel-Buffering: no' );
        header( 'Connection: keep-alive' );
        header( 'Pragma: no-cache' );
        header( 'Expires: 0' );
    }

    private function send_event( string $event, array $data, int $tick = 0 ): void {
        $id = absint( $tick );

        echo "id: " . esc_attr( (string) $id ) . "\n";
        echo "event: " . esc_attr( $event ) . "\n";
        echo 'data: ' . wp_json_encode( $data ) . "\n\n";

        flush();
    }

    private function send_heartbeat( int $tick ): void {
        echo ': heartbeat tick=' . absint( $tick ) . ' ts=' . absint( time() ) . "\n\n";
        flush();
    }

    // =========================================================================
    // UTILITIES
    // =========================================================================

    private function get_plugin_instance() {
        return $this->plugin;
    }

    private function tbl( string $name ) {
        if ( isset( $this->plugin->modules ) && method_exists( $this->plugin->modules, 'get_table' ) ) {
            return $this->plugin->modules->get_table( $name );
        }
        return null;
    }
}
