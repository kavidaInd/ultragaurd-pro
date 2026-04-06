<?php
/**
 * DashboardSyncManager — Aggregates per-module stats and pushes a site-state
 * snapshot to the UltraGuard cloud dashboard.
 *
 * Architecture
 * ─────────────
 * • Pro sites: scheduled hourly via CronManager.  The snapshot is also stored
 *   locally in a WP option so the admin dashboard widget can render it without
 *   a round-trip.
 * • Free sites: no cron is registered; the snapshot is never pushed.
 * • All data collection is defensive — if a module table does not exist or a
 *   query returns no rows the collector returns a safe zero-value shape.
 *
 * Security score (0-100)
 * ──────────────────────
 * Weighted across seven dimensions.  Each dimension can contribute 0-100 points
 * (pre-weight); the final score is a weighted average rounded to the nearest int.
 * Missing modules don't reduce the score — only actively bad signals do.
 *
 * @package UltraguardPro\support
 * @since   6.7.0
 */

namespace UltraguardPro\support;

use UltraguardPro\Plugin;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class DashboardSyncManager {

    // ── Constants ──────────────────────────────────────────────────────────────

    /** WP option key for the locally cached last snapshot. */
    private const OPT_LAST_SNAPSHOT = 'ultraguard_dashboard_last_snapshot';

    /** WP-Cron hook name for hourly snapshot push. */
    private const CRON_HOOK = 'ultraguard_dashboard_sync_push';

    /**
     * Security score weights per dimension (must sum to 1.0).
     * @var array<string,float>
     */
    private const SCORE_WEIGHTS = [
        'antivirus'     => 0.25,
        'firewall'      => 0.20,
        'filechecker'   => 0.15,
        'vulnerability' => 0.15,
        'login'         => 0.10,
        'uptime'        => 0.10,
        'reputation'    => 0.05,
    ];

    // ── Instance ───────────────────────────────────────────────────────────────

    private Plugin $plugin;

    public function __construct( Plugin $plugin ) {
        $this->plugin = $plugin;
    }

    // ── Registration ──────────────────────────────────────────────────────────

    /**
     * Register the sync cron (Pro only) and wire action hooks.
     */
    public function register(): void {
        add_action( self::CRON_HOOK, [ $this, 'push_snapshot' ] );

        // Schedule / unschedule based on license tier
        add_action( 'wp_loaded', [ $this, 'maybe_schedule_cron' ] );

        // Allow manual trigger from the admin UI
        add_action( 'ultraguard_pro/dashboard/snapshot_requested', [ $this, 'push_snapshot' ] );
    }

    /**
     * Schedule or unschedule the sync cron based on current license tier.
     */
    public function maybe_schedule_cron(): void {
        $is_pro    = LicenseInfo::instance()->isPro();
        $scheduled = wp_get_scheduled_event( self::CRON_HOOK );

        if ( $is_pro && ! $scheduled ) {
            wp_schedule_event( time() + 300, 'hourly', self::CRON_HOOK );
        } elseif ( ! $is_pro && $scheduled ) {
            wp_clear_scheduled_hook( self::CRON_HOOK );
        }
    }

    // ── Public API ─────────────────────────────────────────────────────────────

    /**
     * Collect the full site-state snapshot and push it to the cloud.
     * No-ops on free tier.
     */
    public function push_snapshot(): void {
        if ( ! LicenseInfo::instance()->isPro() ) { return; }

        $snapshot = $this->collect_snapshot();
        if ( empty( $snapshot ) ) { return; }

        // Cache locally for admin widget
        update_option( self::OPT_LAST_SNAPSHOT, $snapshot, false );

        // Push to cloud via ServerCommunication
        if ( isset( $this->plugin->server_communication ) ) {
            $this->plugin->server_communication->push_dashboard_snapshot( $snapshot );
        }

        $this->log( sprintf( 'push_snapshot: snapshot dispatched (score=%d).', $snapshot['security_score'] ?? 0 ) );
    }

    /**
     * Aggregate module stats into the full snapshot payload.
     *
     * @return array  Full snapshot (see class docblock for shape).
     */
    public function collect_snapshot(): array {
        $now = ( new \DateTimeImmutable( 'now', new \DateTimeZone( 'UTC' ) ) )->format( 'Y-m-d\TH:i:s\Z' );

        $license = LicenseInfo::instance();
        $tier    = 'free';
        if ( method_exists( $license, 'isAgency' ) && $license->isAgency() ) {
            $tier = 'agency';
        } elseif ( $license->isPro() ) {
            $tier = 'pro';
        }

        $modules = [
            'firewall'      => $this->collect_firewall_stats(),
            'antivirus'     => $this->collect_antivirus_stats(),
            'filechecker'   => $this->collect_filechecker_stats(),
            'uptime'        => $this->collect_uptime_stats(),
            'login'         => $this->collect_login_stats(),
            'vulnerability' => $this->collect_vulnerability_stats(),
            'reputation'    => $this->collect_reputation_stats(),
        ];

        $snapshot = [
            'snapshot_at'    => $now,
            'site_url'       => home_url(),
            'license_tier'   => $tier,
            'modules'        => $modules,
            'security_score' => $this->calculate_security_score( $modules ),
            'alerts'         => $this->collect_active_alerts( $modules ),
        ];

        return $snapshot;
    }

    /**
     * Return the last locally-cached snapshot.
     * Used by the admin dashboard widget without a cloud round-trip.
     *
     * @return array  Snapshot array, or [] when none exists yet.
     */
    public function get_last_snapshot(): array {
        return (array) get_option( self::OPT_LAST_SNAPSHOT, [] );
    }

    /**
     * Calculate a 0-100 security score from the collected module stats.
     *
     * @param  array $modules  Module stats map (as returned by collect_snapshot()).
     * @return int
     */
    public function calculate_security_score( array $modules ): int {
        $total_weight = 0.0;
        $weighted_sum = 0.0;

        foreach ( self::SCORE_WEIGHTS as $key => $weight ) {
            if ( ! isset( $modules[ $key ] ) ) { continue; }

            $dimension_score = $this->score_module( $key, $modules[ $key ] );
            $weighted_sum   += $dimension_score * $weight;
            $total_weight   += $weight;
        }

        if ( $total_weight <= 0.0 ) { return 100; }

        return (int) round( $weighted_sum / $total_weight );
    }

    // ── Per-module collectors ──────────────────────────────────────────────────

    /**
     * @return array{ enabled: bool, blocked_24h: int, top_threats: list<array> }
     */
    private function collect_firewall_stats(): array {
        $base = [ 'enabled' => false, 'blocked_24h' => 0, 'top_threats' => [] ];

        try {
            $module = $this->plugin->modules->get( 'firewall' );
            if ( ! $module ) { return $base; }

            $base['enabled'] = true;

            $db_tables = $this->plugin->modules->get_db_tables();
            $log_table = $db_tables ? $db_tables->get_table( 'blocked_requests' ) : null;
            if ( ! $log_table ) { return $base; }

            global $wpdb;
            $table_name           = $log_table->get_table_name();
            $yesterday            = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $base['blocked_24h']  = (int) $wpdb->get_var(
                // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table_name from internal DB table class, safe by design
                $wpdb->prepare( "SELECT COUNT(*) FROM `{$table_name}` WHERE created_at >= %s", $yesterday )
            );

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $rows = $wpdb->get_results(
                $wpdb->prepare(
                    // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table_name from internal DB table class, safe by design
                    "SELECT reason, COUNT(*) as cnt FROM `{$table_name}` WHERE created_at >= %s GROUP BY reason ORDER BY cnt DESC LIMIT 5",
                    $yesterday
                ),
                ARRAY_A
            );

            $base['top_threats'] = is_array( $rows ) ? $rows : [];
        } catch ( \Exception $e ) {
            $this->log( 'collect_firewall_stats error: ' . $e->getMessage() );
        }

        return $base;
    }

    /**
     * @return array{ last_scan: string, threats_found: int, quarantined: int }
     */
    private function collect_antivirus_stats(): array {
        $base = [ 'last_scan' => '', 'threats_found' => 0, 'quarantined' => 0 ];

        try {
            $db_tables  = $this->plugin->modules->get_db_tables();
            $scan_table = $db_tables ? $db_tables->get_table( 'scan_results' ) : null;
            if ( ! $scan_table ) { return $base; }

            global $wpdb;
            $table_name = $scan_table->get_table_name();

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $row = $wpdb->get_row(
                // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table_name from internal DB table class, safe by design
                "SELECT MAX(created_at) as last_scan, SUM(CASE WHEN status='infected' THEN 1 ELSE 0 END) as threats, SUM(CASE WHEN status='quarantined' THEN 1 ELSE 0 END) as quarantined FROM `{$table_name}`",
                ARRAY_A
            );

            if ( $row ) {
                $base['last_scan']     = $this->to_iso8601( $row['last_scan'] ?? '' );
                $base['threats_found'] = (int) ( $row['threats']    ?? 0 );
                $base['quarantined']   = (int) ( $row['quarantined'] ?? 0 );
            }
        } catch ( \Exception $e ) {
            $this->log( 'collect_antivirus_stats error: ' . $e->getMessage() );
        }

        return $base;
    }

    /**
     * @return array{ last_scan: string, changes: int, malware_patterns: int }
     */
    private function collect_filechecker_stats(): array {
        $base = [ 'last_scan' => '', 'changes' => 0, 'malware_patterns' => 0 ];

        try {
            $last_scan = get_option( 'ultraguard_filechecker_last_scan', '' );
            $changes   = (int) get_option( 'ultraguard_filechecker_last_changes', 0 );
            $patterns  = (int) get_option( 'ultraguard_filechecker_malware_patterns', 0 );

            $base['last_scan']       = $this->to_iso8601( (string) $last_scan );
            $base['changes']         = $changes;
            $base['malware_patterns'] = $patterns;
        } catch ( \Exception $e ) {
            $this->log( 'collect_filechecker_stats error: ' . $e->getMessage() );
        }

        return $base;
    }

    /**
     * @return array{ status: 'up'|'down'|'degraded', uptime_7d_pct: float, response_ms: int }
     */
    private function collect_uptime_stats(): array {
        $base = [ 'status' => 'up', 'uptime_7d_pct' => 100.0, 'response_ms' => 0 ];

        try {
            $db_tables    = $this->plugin->modules->get_db_tables();
            $uptime_table = $db_tables ? $db_tables->get_table( 'uptime_checks' ) : null;
            if ( ! $uptime_table ) { return $base; }

            global $wpdb;
            $table_name = $uptime_table->get_table_name();
            $seven_days = gmdate( 'Y-m-d H:i:s', time() - ( 7 * DAY_IN_SECONDS ) );

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $row = $wpdb->get_row(
                $wpdb->prepare(
                    // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table_name from internal DB table class, safe by design
                    "SELECT status, response_time_ms, COUNT(*) as total, SUM(CASE WHEN status='up' THEN 1 ELSE 0 END) as up_count FROM `{$table_name}` WHERE checked_at >= %s ORDER BY checked_at DESC LIMIT 1000",
                    $seven_days
                ),
                ARRAY_A
            );

            if ( $row ) {
                $base['status']       = sanitize_key( $row['status'] ?? 'up' );
                $base['response_ms']  = (int) ( $row['response_time_ms'] ?? 0 );
                $total = (int) ( $row['total'] ?? 0 );
                $up    = (int) ( $row['up_count'] ?? 0 );
                $base['uptime_7d_pct'] = $total > 0 ? round( ( $up / $total ) * 100, 2 ) : 100.0;
            }
        } catch ( \Exception $e ) {
            $this->log( 'collect_uptime_stats error: ' . $e->getMessage() );
        }

        return $base;
    }

    /**
     * @return array{ lockouts_24h: int, brute_force_24h: int }
     */
    private function collect_login_stats(): array {
        $base = [ 'lockouts_24h' => 0, 'brute_force_24h' => 0 ];

        try {
            $db_tables     = $this->plugin->modules->get_db_tables();
            $login_table   = $db_tables ? $db_tables->get_table( 'login_attempts' ) : null;
            if ( ! $login_table ) { return $base; }

            global $wpdb;
            $table_name = $login_table->get_table_name();
            $yesterday  = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $row = $wpdb->get_row(
                $wpdb->prepare(
                    // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table_name from internal DB table class, safe by design
                    "SELECT SUM(CASE WHEN status='locked' THEN 1 ELSE 0 END) as lockouts, SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) as brute FROM `{$table_name}` WHERE created_at >= %s",
                    $yesterday
                ),
                ARRAY_A
            );

            if ( $row ) {
                $base['lockouts_24h']     = (int) ( $row['lockouts'] ?? 0 );
                $base['brute_force_24h']  = (int) ( $row['brute']    ?? 0 );
            }
        } catch ( \Exception $e ) {
            $this->log( 'collect_login_stats error: ' . $e->getMessage() );
        }

        return $base;
    }

    /**
     * @return array{ critical: int, high: int, patched: int }
     */
    private function collect_vulnerability_stats(): array {
        $base = [ 'critical' => 0, 'high' => 0, 'patched' => 0 ];

        try {
            $db_tables   = $this->plugin->modules->get_db_tables();
            $vuln_table  = $db_tables ? $db_tables->get_table( 'vulnerability_scans' ) : null;
            if ( ! $vuln_table ) { return $base; }

            global $wpdb;
            $table_name = $vuln_table->get_table_name();

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $row = $wpdb->get_row(
                // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table_name from internal DB table class, safe by design
                "SELECT SUM(CASE WHEN severity='critical' AND status='open' THEN 1 ELSE 0 END) as critical, SUM(CASE WHEN severity='high' AND status='open' THEN 1 ELSE 0 END) as high, SUM(CASE WHEN status='patched' THEN 1 ELSE 0 END) as patched FROM `{$table_name}`",
                ARRAY_A
            );

            if ( $row ) {
                $base['critical'] = (int) ( $row['critical'] ?? 0 );
                $base['high']     = (int) ( $row['high']     ?? 0 );
                $base['patched']  = (int) ( $row['patched']  ?? 0 );
            }
        } catch ( \Exception $e ) {
            $this->log( 'collect_vulnerability_stats error: ' . $e->getMessage() );
        }

        return $base;
    }

    /**
     * @return array{ status: 'clean'|'flagged'|'error', last_check: string }
     */
    private function collect_reputation_stats(): array {
        $base = [ 'status' => 'clean', 'last_check' => '' ];

        try {
            $status     = sanitize_key( (string) get_option( 'ultraguard_reputation_last_status', 'clean' ) );
            $last_check = (string) get_option( 'ultraguard_reputation_last_check', '' );

            $base['status']     = in_array( $status, [ 'clean', 'flagged', 'error' ], true ) ? $status : 'clean';
            $base['last_check'] = $this->to_iso8601( $last_check );
        } catch ( \Exception $e ) {
            $this->log( 'collect_reputation_stats error: ' . $e->getMessage() );
        }

        return $base;
    }

    /**
     * Collect WooCommerce security stats (optional — only relevant when WooCommerce is active).
     *
     * @return array{ enabled: bool, skimmer_threats_24h: int, honeypot_triggers_24h: int }
     */
    private function collect_woo_stats(): array {
        $base = [ 'enabled' => false, 'skimmer_threats_24h' => 0, 'honeypot_triggers_24h' => 0 ];

        if ( ! function_exists( 'WC' ) ) { return $base; }

        try {
            $base['enabled']              = true;
            $base['skimmer_threats_24h']  = (int) get_option( 'ultraguard_woo_skimmer_threats_24h', 0 );
            $base['honeypot_triggers_24h'] = (int) get_option( 'ultraguard_woo_honeypot_24h', 0 );
        } catch ( \Exception $e ) {
            $this->log( 'collect_woo_stats error: ' . $e->getMessage() );
        }

        return $base;
    }

    // ── Score helpers ──────────────────────────────────────────────────────────

    /**
     * Compute a 0-100 dimension score for one module.
     *
     * @param  string $key    Module key (matches SCORE_WEIGHTS keys).
     * @param  array  $stats  Module stats array.
     * @return float          0-100 dimension score.
     */
    private function score_module( string $key, array $stats ): float {
        switch ( $key ) {
            case 'antivirus':
                // Penalise active threats; quarantined is better than raw infected
                $threats     = (int) ( $stats['threats_found'] ?? 0 );
                $quarantined = (int) ( $stats['quarantined']   ?? 0 );
                $active      = max( 0, $threats - $quarantined );
                return max( 0.0, 100.0 - ( $active * 20.0 ) );

            case 'firewall':
                // Enabled = full score; not enabled = 0
                return ! empty( $stats['enabled'] ) ? 100.0 : 0.0;

            case 'filechecker':
                $malware = (int) ( $stats['malware_patterns'] ?? 0 );
                return max( 0.0, 100.0 - ( $malware * 25.0 ) );

            case 'vulnerability':
                $critical = (int) ( $stats['critical'] ?? 0 );
                $high     = (int) ( $stats['high']     ?? 0 );
                return max( 0.0, 100.0 - ( $critical * 30.0 ) - ( $high * 15.0 ) );

            case 'login':
                $lockouts = (int) ( $stats['lockouts_24h']    ?? 0 );
                $brute    = (int) ( $stats['brute_force_24h'] ?? 0 );
                // High activity is a warning sign, but not catastrophic
                $penalty = min( 50.0, ( $lockouts * 2.0 ) + ( $brute * 0.5 ) );
                return max( 0.0, 100.0 - $penalty );

            case 'uptime':
                $pct    = (float) ( $stats['uptime_7d_pct'] ?? 100.0 );
                $status = $stats['status'] ?? 'up';
                $score  = $pct;
                if ( 'down' === $status ) { $score -= 30.0; }
                if ( 'degraded' === $status ) { $score -= 10.0; }
                return max( 0.0, min( 100.0, $score ) );

            case 'reputation':
                if ( ( $stats['status'] ?? 'clean' ) === 'flagged' ) { return 0.0; }
                if ( ( $stats['status'] ?? 'clean' ) === 'error'   ) { return 50.0; }
                return 100.0;

            default:
                return 100.0;
        }
    }

    /**
     * Build an active alerts list from critical module conditions.
     *
     * @param  array $modules  Collected module stats.
     * @return list<array{type:string, message:string, severity:string}>
     */
    private function collect_active_alerts( array $modules ): array {
        $alerts = [];

        $antivirus = $modules['antivirus'] ?? [];
        $active_threats = max( 0, (int) ( $antivirus['threats_found'] ?? 0 ) - (int) ( $antivirus['quarantined'] ?? 0 ) );
        if ( $active_threats > 0 ) {
            $alerts[] = [
                'type'     => 'malware_active',
                'message'  => sprintf( '%d unquarantined threat(s) detected by antivirus.', $active_threats ),
                'severity' => 'critical',
            ];
        }

        $vuln = $modules['vulnerability'] ?? [];
        if ( (int) ( $vuln['critical'] ?? 0 ) > 0 ) {
            $alerts[] = [
                'type'     => 'vulnerability_critical',
                'message'  => sprintf( '%d critical vulnerability(-ies) unpatched.', $vuln['critical'] ),
                'severity' => 'critical',
            ];
        }

        if ( ( $modules['uptime']['status'] ?? 'up' ) === 'down' ) {
            $alerts[] = [
                'type'     => 'site_down',
                'message'  => 'Site reported as DOWN by the uptime monitor.',
                'severity' => 'critical',
            ];
        }

        if ( ( $modules['reputation']['status'] ?? 'clean' ) === 'flagged' ) {
            $alerts[] = [
                'type'     => 'reputation_flagged',
                'message'  => 'Site flagged in one or more reputation blacklists.',
                'severity' => 'high',
            ];
        }

        return $alerts;
    }

    // ── Helpers ────────────────────────────────────────────────────────────────

    /**
     * Convert a MySQL datetime string or Unix timestamp to ISO 8601 UTC.
     *
     * @param  string $value
     * @return string  ISO 8601 string, or '' when the input is empty/invalid.
     */
    private function to_iso8601( string $value ): string {
        if ( '' === $value ) { return ''; }

        $ts = is_numeric( $value ) ? (int) $value : strtotime( $value );
        if ( false === $ts || $ts <= 0 ) { return ''; }

        return ( new \DateTimeImmutable( '@' . $ts ) )
            ->setTimezone( new \DateTimeZone( 'UTC' ) )
            ->format( 'Y-m-d\TH:i:s\Z' );
    }

    private function log( string $msg ): void {
        if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
            \UltraguardPro\core\Logger::error( '[UltraGuard DashboardSync] ' . $msg );
        }
    }
}
