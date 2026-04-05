<?php
/**
 * CloudEventDispatcher (was: ModuleIntegrationHub)
 *
 * Registers WordPress action hooks for every security event fired by all
 * UltraGuard modules, normalises them to a standard shape, and routes them:
 *
 *  1. Into the local event ring-buffer (powers the Event Stream dashboard widget
 *     without requiring cloud connectivity).
 *  2. To the cloud push queue via ServerCommunication (all tiers, batched).
 *  3. As an immediate non-blocking push for critical-severity events (Pro only).
 *
 * All existing hook names and event field names are preserved as stable contracts.
 * New hooks follow the same `ultraguard_pro/<module>/<event>` pattern.
 *
 * @package UltraguardPro\support
 * @since   6.7.0
 */

namespace UltraguardPro\support;

use UltraguardPro\Plugin;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class CloudEventDispatcher {

    /** WP option key for the local event ring buffer. */
    private const EVENT_BUFFER_OPTION = 'ultraguard_event_buffer';

    /** Maximum events held in the ring buffer (circular — oldest discarded). */
    private const BUFFER_MAX = 500;

    /**
     * Event types classified as critical — bypass the batch queue and push immediately.
     *
     * @var string[]
     */
    private const CRITICAL_EVENT_TYPES = [
        'hack_attempt',
        'malware_detected',
        'malware_quarantined',
        'core_file_modified',
        'vulnerability_detected',
        'brute_force',
        'account_locked',
    ];

    private Plugin $plugin;

    public function __construct( Plugin $plugin ) {
        $this->plugin = $plugin;
    }

    // =========================================================================
    // REGISTRATION
    // =========================================================================

    public function register(): void {
        // ── Existing module hooks (preserved as stable contracts) ──────────────
        add_action( 'ultraguard_request_blocked', [ $this, 'on_firewall_request_blocked' ], 10, 3 );
        add_action( 'ultraguard_antivirus_scan_completed', [ $this, 'on_antivirus_scan_completed' ], 10, 2 );
        add_action( 'ultraguard_filechecker_scan_complete', [ $this, 'on_filechecker_scan_complete' ], 10, 1 );
        add_action( 'ultraguard_db_scan_complete', [ $this, 'on_database_scan_complete' ], 10, 2 );
        add_action( 'ultraguard_vulnerability_scan_complete', [ $this, 'on_vulnerability_scan_complete' ], 10, 1 );
        add_action( 'ultraguard_vulnerability_threats_found', [ $this, 'on_vulnerability_threats_found' ], 10, 1 );
        add_action( 'ultraguard_virtual_patch_applied', [ $this, 'on_virtual_patch_applied' ], 10, 3 );
        add_action( 'ultraguard_virtual_patch_removed', [ $this, 'on_virtual_patch_removed' ], 10, 2 );
        add_action( 'ultraguard_pro/two_factor/enabled', [ $this, 'on_two_factor_enabled' ], 10, 2 );
        add_action( 'ultraguard_pro/two_factor/disabled', [ $this, 'on_two_factor_disabled' ], 10, 2 );
        add_action( 'ultraguard_pro/two_factor/backup_regenerated', [ $this, 'on_two_factor_backup_regenerated' ], 10, 2 );
        add_action( 'ultraguard_pro/two_factor/account_locked', [ $this, 'on_two_factor_account_locked' ], 10, 2 );
        add_action( 'ultraguard_pro/login_protect/old_url_hit', [ $this, 'on_hidden_login_hit' ], 10, 1 );
        add_action( 'ultraguard_pro/reputation_monitor/check_complete', [ $this, 'on_reputation_check_complete' ], 10, 1 );
        add_action( 'ultraguard_pro/uptime_monitor/status_changed', [ $this, 'on_uptime_status_changed' ], 10, 2 );
        add_action( 'ultraguard_pro/woo_security/skimmer_scan_complete', [ $this, 'on_woo_skimmer_scan_complete' ], 10, 1 );
        add_action( 'ultraguard_pro/woo_security/honeypot_triggered', [ $this, 'on_woo_honeypot_triggered' ], 10, 1 );
        add_action( 'ultraguard_hardening_applied', [ $this, 'on_hardening_applied' ], 10, 1 );
        add_action( 'ultraguard_pro/module_activated', [ $this, 'on_module_activated' ], 10, 1 );
        add_action( 'ultraguard_pro/module_deactivated', [ $this, 'on_module_deactivated' ], 10, 1 );
        add_action( 'ultraguard_pro/firewall/ip_blocked', [ $this, 'on_firewall_ip_blocked' ], 10, 3 );
        add_action( 'ultraguard_pro/firewall/ip_whitelisted', [ $this, 'on_firewall_ip_whitelisted' ], 10, 3 );

        // Bridge module-specific interop requests into the shared firewall hook surface.
        add_action( 'ultraguard_pro/traffic_monitor/block_ip', [ $this, 'bridge_traffic_monitor_block' ], 10, 3 );
        add_action( 'ultraguard_pro/traffic_monitor/whitelist_ip', [ $this, 'bridge_traffic_monitor_whitelist' ], 10, 2 );

        // ── New hooks (6.7.0) ─────────────────────────────────────────────────

        // Cloud scan proxy result
        add_action( 'ultraguard_pro/cloud_scan/result_received', [ $this, 'on_cloud_scan_result' ], 10, 2 );

        // External monitoring result (pushed back from ultraguard.net infra)
        add_action( 'ultraguard_pro/uptime_monitor/external_check_received', [ $this, 'on_external_uptime_result' ], 10, 1 );

        // Reputation proxy result
        add_action( 'ultraguard_pro/reputation_monitor/proxy_check_complete', [ $this, 'on_reputation_proxy_result' ], 10, 1 );

        // Dashboard snapshot request
        add_action( 'ultraguard_pro/dashboard/snapshot_requested', [ $this, 'on_dashboard_snapshot_requested' ], 10, 1 );

        // Database scanner threats (previously missing)
        add_action( 'ultraguard_db_scan_threats_found', [ $this, 'on_database_threats_found' ], 10, 2 );

        // WooCommerce skimmer pattern match
        add_action( 'ultraguard_pro/woo_security/skimmer_pattern_matched', [ $this, 'on_woo_skimmer_pattern' ], 10, 1 );

        // File cleaned (previously missing)
        add_action( 'ultraguard_file_cleaned', [ $this, 'on_file_cleaned' ], 10, 4 );

        // Compliance report generated
        add_action( 'ultraguard_pro/compliance_reports/report_generated', [ $this, 'on_report_generated' ], 10, 2 );
    }

    public function bridge_traffic_monitor_block( string $ip, string $reason = '', string $severity = 'medium' ): void {
        do_action( 'ultraguard_pro/firewall/block_ip', $ip, 'traffic_monitor', $reason ?: $severity );
    }

    public function bridge_traffic_monitor_whitelist( string $ip, string $reason = '' ): void {
        do_action( 'ultraguard_pro/firewall/whitelist_ip', $ip, 'traffic_monitor', $reason );
    }

    public function on_firewall_request_blocked( string $ip, string $reason, string $threat ): void {
        $this->dispatch_event( [
            'source'   => 'firewall',
            'event'    => 'request_blocked',
            'category' => 'protection',
            'severity' => $threat ?: 'medium',
            'message'  => 'A request was blocked by the firewall.',
            'context'  => [
                'ip_address' => $ip,
                'reason'     => $reason,
                'threat'     => $threat,
            ],
        ] );
    }

    public function on_firewall_ip_blocked( string $ip, string $source = 'integration', string $reason = '' ): void {
        $this->dispatch_event( [
            'source'   => 'firewall',
            'event'    => 'ip_blocked',
            'category' => 'protection',
            'severity' => 'high',
            'message'  => 'An IP address was added to the firewall blocklist.',
            'context'  => [
                'ip_address'    => $ip,
                'blocked_by'    => $source,
                'block_reason'  => $reason,
            ],
        ] );
    }

    public function on_firewall_ip_whitelisted( string $ip, string $source = 'integration', string $reason = '' ): void {
        $this->dispatch_event( [
            'source'   => 'firewall',
            'event'    => 'ip_whitelisted',
            'category' => 'management',
            'severity' => 'low',
            'message'  => 'An IP address was added to the firewall allowlist.',
            'context'  => [
                'ip_address'       => $ip,
                'whitelisted_by'   => $source,
                'whitelist_reason' => $reason,
            ],
        ] );
    }

    public function on_antivirus_scan_completed( string $scan_id, array $summary ): void {
        $severity = ! empty( $summary['critical'] ) || ! empty( $summary['infected'] ) ? 'high' : 'low';

        $this->dispatch_event( [
            'source'   => 'antivirus',
            'event'    => 'scan_completed',
            'category' => 'monitoring',
            'severity' => $severity,
            'message'  => 'An antivirus scan completed.',
            'context'  => [
                'scan_id' => $scan_id,
                'summary' => $summary,
            ],
        ] );
    }

    public function on_filechecker_scan_complete( array $result ): void {
        $this->dispatch_event( [
            'source'   => 'filechecker',
            'event'    => 'scan_completed',
            'category' => 'monitoring',
            'severity' => ! empty( $result['threats_found'] ) ? 'medium' : 'low',
            'message'  => 'A file integrity scan completed.',
            'context'  => $result,
        ] );
    }

    public function on_database_scan_complete( string $scan_id, array $result ): void {
        $this->dispatch_event( [
            'source'   => 'database_scanner',
            'event'    => 'scan_completed',
            'category' => 'monitoring',
            'severity' => ! empty( $result['threats_found'] ) ? 'high' : 'low',
            'message'  => 'A database security scan completed.',
            'context'  => [
                'scan_id' => $scan_id,
                'result'  => $result,
            ],
        ] );
    }

    public function on_vulnerability_scan_complete( array $counts ): void {
        $this->dispatch_event( [
            'source'   => 'vulnerability',
            'event'    => 'scan_completed',
            'category' => 'monitoring',
            'severity' => ! empty( $counts['total'] ) ? 'medium' : 'low',
            'message'  => 'A vulnerability scan completed.',
            'context'  => $counts,
        ] );
    }

    public function on_vulnerability_threats_found( array $counts ): void {
        $this->dispatch_event( [
            'source'   => 'vulnerability',
            'event'    => 'threats_found',
            'category' => 'protection',
            'severity' => ! empty( $counts['critical'] ) ? 'critical' : 'high',
            'message'  => 'Vulnerabilities were found during scanning.',
            'context'  => $counts,
        ] );
    }

    public function on_virtual_patch_applied( string $cve_id, string $slug, $waf_id ): void {
        $this->dispatch_event( [
            'source'   => 'vulnerability',
            'event'    => 'virtual_patch_applied',
            'category' => 'protection',
            'severity' => 'medium',
            'message'  => 'A virtual patch was applied.',
            'context'  => [
                'cve_id'         => $cve_id,
                'component_slug' => $slug,
                'waf_rule_id'    => $waf_id,
            ],
        ] );
    }

    public function on_virtual_patch_removed( string $cve_id, string $new_version ): void {
        $this->dispatch_event( [
            'source'   => 'vulnerability',
            'event'    => 'virtual_patch_removed',
            'category' => 'management',
            'severity' => 'low',
            'message'  => 'A virtual patch was removed.',
            'context'  => [
                'cve_id'      => $cve_id,
                'new_version' => $new_version,
            ],
        ] );
    }

    public function on_two_factor_enabled( int $user_id, array $context = [] ): void {
        $this->dispatch_authenticator_event( 'two_factor_enabled', 'Two-factor authentication was enabled.', $user_id, 'medium', $context );
    }

    public function on_two_factor_disabled( int $user_id, array $context = [] ): void {
        $this->dispatch_authenticator_event( 'two_factor_disabled', 'Two-factor authentication was disabled.', $user_id, 'high', $context );
    }

    public function on_two_factor_backup_regenerated( int $user_id, array $context = [] ): void {
        $this->dispatch_authenticator_event( 'backup_codes_regenerated', 'Two-factor backup codes were regenerated.', $user_id, 'medium', $context );
    }

    public function on_two_factor_account_locked( int $user_id, array $context = [] ): void {
        $this->dispatch_authenticator_event( 'two_factor_account_locked', 'A user account was locked after failed two-factor verification.', $user_id, 'high', $context );
    }

    public function on_hidden_login_hit( array $payload ): void {
        $this->dispatch_event( [
            'source'   => 'login_protect',
            'event'    => 'old_login_url_hit',
            'category' => 'authentication',
            'severity' => 'medium',
            'message'  => 'The old login URL was accessed.',
            'context'  => $payload,
        ] );
    }

    public function on_reputation_check_complete( array $summary ): void {
        $severity = ! empty( $summary['blacklisted'] ) ? 'high' : 'low';

        $this->dispatch_event( [
            'source'   => 'reputation_monitor',
            'event'    => 'check_completed',
            'category' => 'monitoring',
            'severity' => $severity,
            'message'  => 'A reputation monitor check completed.',
            'context'  => $summary,
        ] );
    }

    public function on_uptime_status_changed( array $previous, array $result ): void {
        $severity = ( $result['status'] ?? 'up' ) === 'down' ? 'critical' : 'medium';

        $this->dispatch_event( [
            'source'   => 'uptime_monitor',
            'event'    => 'status_changed',
            'category' => 'monitoring',
            'severity' => $severity,
            'message'  => 'The monitored uptime status changed.',
            'context'  => [
                'previous' => $previous,
                'current'  => $result,
            ],
        ] );
    }

    public function on_woo_skimmer_scan_complete( array $results ): void {
        $threats = isset( $results['threats_found'] ) ? (int) $results['threats_found'] : count( $results );
        $severity = $threats > 0 ? 'critical' : 'low';

        $this->dispatch_event( [
            'source'   => 'woo_security',
            'event'    => 'skimmer_scan_completed',
            'category' => 'protection',
            'severity' => $severity,
            'message'  => 'A WooCommerce skimmer scan completed.',
            'context'  => $results,
        ] );
    }

    public function on_woo_honeypot_triggered( array $payload ): void {
        $this->dispatch_event( [
            'source'   => 'woo_security',
            'event'    => 'honeypot_triggered',
            'category' => 'protection',
            'severity' => 'high',
            'message'  => 'A WooCommerce checkout honeypot was triggered.',
            'context'  => $payload,
        ] );
    }

    public function on_hardening_applied( $settings = null ): void {
        $this->dispatch_event( [
            'source'   => 'hardening',
            'event'    => 'settings_applied',
            'category' => 'management',
            'severity' => 'low',
            'message'  => 'Hardening settings were applied.',
            'context'  => [],
        ] );
    }

    public function on_module_activated( string $module_id ): void {
        $this->dispatch_event( [
            'source'   => 'module_registry',
            'event'    => 'module_activated',
            'category' => 'management',
            'severity' => 'low',
            'message'  => 'A module was activated.',
            'context'  => [ 'module_id' => $module_id ],
        ], false );
    }

    public function on_module_deactivated( string $module_id ): void {
        $this->dispatch_event( [
            'source'   => 'module_registry',
            'event'    => 'module_deactivated',
            'category' => 'management',
            'severity' => 'medium',
            'message'  => 'A module was deactivated.',
            'context'  => [ 'module_id' => $module_id ],
        ], false );
    }

    private function dispatch_authenticator_event( string $event, string $message, int $user_id, string $severity, array $context = [] ): void {
        $context['user_id'] = $user_id;

        $this->dispatch_event( [
            'source'   => 'authenticator',
            'event'    => $event,
            'category' => 'authentication',
            'severity' => $severity,
            'message'  => $message,
            'context'  => $context,
        ] );
    }

    // =========================================================================
    // CORE DISPATCH + ROUTING
    // =========================================================================

    /**
     * Normalise and dispatch an event to all subscribers.
     *
     * The routing layer (added in 6.7.0) handles:
     *   1. Firing to the audit log (all tiers, always).
     *   2. Writing to the local ring-buffer (all tiers, always).
     *   3. Immediate non-blocking push for critical events (Pro only).
     *   4. Batch-queue push for non-critical events (all tiers).
     *
     * @param array $event         Structured event data (source/event/category/severity/message/context).
     * @param bool  $security_event Whether to also fire the security_event action.
     */
    private function dispatch_event( array $event, bool $security_event = true ): void {
        $normalized = [
            'source'    => sanitize_key( (string) ( $event['source']   ?? 'system' ) ),
            'event'     => sanitize_key( (string) ( $event['event']    ?? 'event'  ) ),
            'category'  => sanitize_key( (string) ( $event['category'] ?? 'general') ),
            'severity'  => sanitize_key( (string) ( $event['severity'] ?? 'low'    ) ),
            'message'   => sanitize_text_field( (string) ( $event['message'] ?? '' ) ),
            'context'   => $this->normalize_context( $event['context'] ?? [] ),
            'timestamp' => ( new \DateTimeImmutable( 'now', new \DateTimeZone( 'UTC' ) ) )->format( 'Y-m-d\TH:i:s\Z' ),
        ];

        $normalized = (array) apply_filters( 'ultraguard_pro/integration/normalize_event', $normalized, $event, $this->plugin );

        // Stable hook surface — preserved from 6.6.x
        do_action( 'ultraguard_pro/integration/event', $normalized );
        do_action( 'ultraguard_pro/integration/event/' . $normalized['source'], $normalized );
        do_action( 'ultraguard_pro/integration/event/' . $normalized['source'] . '/' . $normalized['event'], $normalized );

        if ( $security_event ) {
            do_action( 'ultraguard_pro/integration/security_event', $normalized );
        }

        // ── Route to cloud layer ───────────────────────────────────────────────
        $this->route_event( $normalized );
    }

    /**
     * Route a normalised event to the appropriate cloud destination.
     *
     * @param array $normalized  Normalised event (output of dispatch_event normalization).
     */
    private function route_event( array $normalized ): void {
        // Always: fire to audit log
        do_action( 'ultraguard_pro/integration/audit_event', $normalized );

        // Always: persist to local event buffer (works offline)
        $this->buffer_event( $normalized );

        // Pro only: push critical events immediately (non-blocking)
        if ( $this->is_critical( $normalized ) && LicenseInfo::instance()->isPro() ) {
            $this->push_immediately( $normalized );
            return;
        }

        // All tiers: enqueue for batch push (flushed every 5 min by cron)
        $this->enqueue_for_push( $normalized );
    }

    /**
     * Write an event into the local ring buffer (WP option, max 500 entries).
     * The buffer is circular — when full the oldest entry is discarded.
     *
     * @param array $event Normalised event.
     */
    private function buffer_event( array $event ): void {
        $buffer   = (array) get_option( self::EVENT_BUFFER_OPTION, [] );
        $buffer[] = $event;

        if ( count( $buffer ) > self::BUFFER_MAX ) {
            $buffer = array_slice( $buffer, -self::BUFFER_MAX );
        }

        update_option( self::EVENT_BUFFER_OPTION, $buffer, false );
    }

    /**
     * Classify an event as critical based on severity or event type.
     *
     * @param  array $event Normalised event.
     * @return bool
     */
    private function is_critical( array $event ): bool {
        if ( ( $event['severity'] ?? '' ) === 'critical' ) {
            return true;
        }

        $event_key = $event['source'] . '_' . $event['event'];

        foreach ( self::CRITICAL_EVENT_TYPES as $critical_type ) {
            if ( $event['event'] === $critical_type || $event_key === $critical_type ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Dispatch an event immediately to the cloud (non-blocking, bypasses the queue).
     *
     * @param array $event Normalised event.
     */
    private function push_immediately( array $event ): void {
        if ( ! isset( $this->plugin->server_communication ) ) { return; }

        if ( method_exists( $this->plugin->server_communication, 'push_event' ) ) {
            $this->plugin->server_communication->push_event(
                $event['source'] . '_' . $event['event'],
                $event
            );
        }
    }

    /**
     * Add an event to the batch push queue (flushed on shutdown / by cron).
     *
     * @param array $event Normalised event.
     */
    private function enqueue_for_push( array $event ): void {
        if ( ! isset( $this->plugin->server_communication ) ) { return; }

        if ( method_exists( $this->plugin->server_communication, 'push_event' ) ) {
            $this->plugin->server_communication->push_event(
                $event['source'] . '_' . $event['event'],
                $event
            );
        }
    }

    private function normalize_context( $context ): array {
        if ( ! is_array( $context ) ) {
            return [];
        }
        return $context;
    }

    // =========================================================================
    // NEW EVENT HANDLERS  (6.7.0)
    // =========================================================================

    /**
     * Cloud scan proxy returned a verdict for a previously submitted file.
     *
     * @param string $scan_id Scan session ID.
     * @param array  $result  { verdict, confidence, pattern_name, suggested_action, signature_id }
     */
    public function on_cloud_scan_result( string $scan_id, array $result ): void {
        $verdict  = sanitize_key( $result['verdict'] ?? 'unknown' );
        $severity = in_array( $verdict, [ 'malware', 'suspicious' ], true ) ? 'critical' : 'low';

        $this->dispatch_event( [
            'source'   => 'cloud_scan',
            'event'    => 'result_received',
            'category' => 'monitoring',
            'severity' => $severity,
            'message'  => sprintf( 'Cloud scan verdict: %s (confidence %d%%).', $verdict, (int) ( $result['confidence'] ?? 0 ) ),
            'context'  => array_merge( [ 'scan_id' => $scan_id ], $result ),
        ] );

        // Side effect: if verdict is malware, fire a quarantine-prompt event
        if ( 'malware' === $verdict ) {
            do_action( 'ultraguard_pro/cloud_scan/quarantine_recommended', $scan_id, $result );
        }
    }

    /**
     * An external uptime probe result was received from the ultraguard.net infra.
     *
     * @param array $result { status, response_ms, checked_at, check_source:'external', ... }
     */
    public function on_external_uptime_result( array $result ): void {
        $status   = sanitize_key( $result['status'] ?? 'unknown' );
        $severity = 'down' === $status ? 'critical' : ( 'degraded' === $status ? 'high' : 'low' );

        $this->dispatch_event( [
            'source'   => 'uptime_monitor',
            'event'    => 'external_check_received',
            'category' => 'monitoring',
            'severity' => $severity,
            'message'  => sprintf( 'External uptime check: %s (%dms).', $status, (int) ( $result['response_ms'] ?? 0 ) ),
            'context'  => $result,
        ], false ); // not a security_event
    }

    /**
     * A reputation proxy check completed (Pro users — no local API keys needed).
     *
     * @param array $result Normalised reputation result from the proxy.
     */
    public function on_reputation_proxy_result( array $result ): void {
        $blacklisted = ! empty( $result['blacklisted'] );
        $severity    = $blacklisted ? 'high' : 'low';

        $this->dispatch_event( [
            'source'   => 'reputation_monitor',
            'event'    => 'proxy_check_complete',
            'category' => 'monitoring',
            'severity' => $severity,
            'message'  => $blacklisted
                ? 'Reputation proxy flagged this site as blacklisted.'
                : 'Reputation proxy check returned clean.',
            'context'  => $result,
        ] );
    }

    /**
     * The admin (or a cron) requested a dashboard snapshot push.
     *
     * @param array $snapshot Pre-built snapshot array (may be partial — DashboardSyncManager builds the full one).
     */
    public function on_dashboard_snapshot_requested( array $snapshot ): void {
        // Delegate to DashboardSyncManager if available, otherwise push as-is
        if ( isset( $this->plugin->dashboard_sync ) && method_exists( $this->plugin->dashboard_sync, 'push_snapshot' ) ) {
            $this->plugin->dashboard_sync->push_snapshot();
            return;
        }

        if ( isset( $this->plugin->server_communication ) ) {
            $this->plugin->server_communication->push_dashboard_snapshot( $snapshot );
        }
    }

    /**
     * Database scanner found threats.
     *
     * @param string $scan_id Scan session ID.
     * @param array  $threats Array of threat records.
     */
    public function on_database_threats_found( string $scan_id, array $threats ): void {
        $count = count( $threats );

        $this->dispatch_event( [
            'source'   => 'database_scanner',
            'event'    => 'threats_found',
            'category' => 'protection',
            'severity' => $count > 0 ? 'critical' : 'low',
            'message'  => sprintf( 'Database scanner found %d threat(s).', $count ),
            'context'  => [
                'scan_id'      => $scan_id,
                'threat_count' => $count,
                'samples'      => array_slice( $threats, 0, 10 ), // Cap at 10 samples
            ],
        ] );
    }

    /**
     * A WooCommerce skimmer pattern matched in page content.
     *
     * @param array $match { pattern_name, matched_url, match_context, ... }
     */
    public function on_woo_skimmer_pattern( array $match ): void {
        $this->dispatch_event( [
            'source'   => 'woo_security',
            'event'    => 'skimmer_pattern_matched',
            'category' => 'protection',
            'severity' => 'critical',
            'message'  => sprintf( 'WooCommerce skimmer pattern matched: %s.', sanitize_text_field( $match['pattern_name'] ?? 'unknown' ) ),
            'context'  => $match,
        ] );
    }

    /**
     * A file was successfully cleaned by the antivirus.
     *
     * @param string $original_path  Path to the infected file.
     * @param string $backup_path    Path to the backup copy made before cleaning.
     * @param string $threat_type    Threat that was removed.
     * @param string $scan_id        Scan session ID.
     */
    public function on_file_cleaned( string $original_path, string $backup_path, string $threat_type, string $scan_id ): void {
        $this->dispatch_event( [
            'source'   => 'antivirus',
            'event'    => 'file_cleaned',
            'category' => 'remediation',
            'severity' => 'medium',
            'message'  => sprintf( 'Infected file cleaned: %s.', basename( $original_path ) ),
            'context'  => [
                'file_ext'    => strtolower( pathinfo( $original_path, PATHINFO_EXTENSION ) ),
                'threat_type' => sanitize_key( $threat_type ),
                'scan_id'     => $scan_id,
                'backup_made' => '' !== $backup_path,
            ],
        ] );
    }

    /**
     * A compliance report was generated.
     *
     * @param string $report_id   Unique report ID.
     * @param array  $report_meta { type, generated_at, period, ... }
     */
    public function on_report_generated( string $report_id, array $report_meta ): void {
        $this->dispatch_event( [
            'source'   => 'compliance_reports',
            'event'    => 'report_generated',
            'category' => 'management',
            'severity' => 'low',
            'message'  => sprintf( 'Compliance report generated: %s.', sanitize_text_field( $report_meta['type'] ?? $report_id ) ),
            'context'  => array_merge( [ 'report_id' => $report_id ], $report_meta ),
        ], false ); // not a security_event
    }
}

/**
 * Backward-compatibility alias.
 *
 * Plugin.php and any third-party code that instantiates ModuleIntegrationHub
 * directly will continue to work.  New code should reference CloudEventDispatcher.
 *
 * @deprecated since 6.7.0 Use CloudEventDispatcher instead.
 */
class ModuleIntegrationHub extends CloudEventDispatcher {}
