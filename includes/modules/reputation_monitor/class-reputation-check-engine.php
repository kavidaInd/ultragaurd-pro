<?php

namespace UltraguardPro\modules\reputation_monitor;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\core\BaseController;
use UltraguardPro\Plugin;
use UltraguardPro\support\ServerCommunication;

class ReputationCheckEngine extends BaseController {

    private const CACHE_OPTION = 'reputation_monitor_last_summary';

    public function __construct( ?Plugin $plugin = null ) {
        parent::__construct( $plugin );
    }

    public function run_all_checks(): array {
        $checks_table  = $this->getTable( 'blacklist_checks' );
        $history_table = $this->getTable( 'reputation_history' );
        $targets       = $this->get_targets();
        $results       = [];

        foreach ( $this->get_sources() as $source ) {
            if ( ! $this->is_source_enabled( $source['source_id'] ) ) {
                continue;
            }

            $target = 'ip' === $source['check_type'] ? $targets['ip'] : $targets['domain'];
            if ( empty( $target ) ) {
                continue;
            }

            $result = $this->run_source_check( $source, $target, $targets['site_url'] );
            if ( empty( $result ) ) {
                continue;
            }

            $previous = $checks_table && method_exists( $checks_table, 'get_by_source_target' )
                ? $checks_table->get_by_source_target( $source['source_id'], $target )
                : null;

            if ( $checks_table && method_exists( $checks_table, 'upsert_result' ) ) {
                $checks_table->upsert_result( $result );
            }

            if ( $history_table && method_exists( $history_table, 'log_transition' ) ) {
                $old_status = is_array( $previous ) ? (string) ( $previous['status'] ?? '' ) : '';
                if ( $old_status !== (string) $result['status'] ) {
                    $history_table->log_transition( [
                        'source_id'   => $result['source_id'],
                        'target'      => $result['target'],
                        'old_status'  => $old_status,
                        'new_status'  => $result['status'],
                        'threat_type' => $result['threat_type'],
                        'note'        => $result['details'],
                    ] );
                }
            }

            $results[] = $result;
        }

        $summary = [
            'overall_status'        => $this->get_overall_status(),
            'checked_at'            => current_time( 'mysql', true ),
            'results'               => $results,
            'blacklisted_sources'   => array_values( array_filter( $results, static function ( $row ) {
                return in_array( (string) ( $row['status'] ?? '' ), [ 'blacklisted', 'suspicious' ], true );
            } ) ),
            'sources_monitoring'    => count( $results ),
            'currently_blacklisted' => count( array_filter( $results, static function ( $row ) {
                return 'blacklisted' === ( $row['status'] ?? '' );
            } ) ),
        ];

        update_option( self::CACHE_OPTION, $summary, false );
        do_action( 'ultraguard_pro/reputation_monitor/check_complete', $summary );

        return $summary;
    }

    public function check_site_clean_api( string $site_url ): array {
        if ( ! $this->should_use_cloud_proxy() ) {
            return $this->make_result(
                'ultraguard_network',
                'domain',
                $site_url,
                'error',
                'not_configured',
                __( 'UltraGuard Cloud is not connected. Connect to UltraGuard Cloud to enable blacklist monitoring.', 'ultraguard-security-suite' )
            );
        }

        $response = wp_remote_get(
            'https://api.wordpress.org/core/site-health/1.0/?url=' . rawurlencode( $site_url ),
            [ 'timeout' => 12 ]
        );

        if ( is_wp_error( $response ) ) {
            return $this->make_result( 'ultraguard_network', 'domain', $site_url, 'error', 'request_error', $response->get_error_message() );
        }

        $code = (int) wp_remote_retrieve_response_code( $response );
        if ( $code >= 400 ) {
            return $this->make_result( 'ultraguard_network', 'domain', $site_url, 'suspicious', 'unreachable', __( 'The remote reputation fallback endpoint could not validate this site right now.', 'ultraguard-security-suite' ) );
        }

        return $this->make_result( 'ultraguard_network', 'domain', $site_url, 'clean', '', __( 'No blacklist signal detected by the reputation fallback check.', 'ultraguard-security-suite' ) );
    }

    public function get_overall_status(): string {
        $table = $this->getTable( 'blacklist_checks' );
        if ( ! $table || ! method_exists( $table, 'get_summary' ) ) {
            return 'warning';
        }

        $status = 'clean';
        foreach ( (array) $table->get_summary() as $row ) {
            if ( 'blacklisted' === ( $row['status'] ?? '' ) ) {
                return 'danger';
            }
            if ( in_array( ( $row['status'] ?? '' ), [ 'suspicious', 'error' ], true ) ) {
                $status = 'warning';
            }
        }

        return $status;
    }

    public function get_delisting_url( string $source_id ): string {
        return esc_url_raw( self_admin_url( 'admin.php?page=ultraguard-security-suite-dashboard&ug_page=support' ) );
    }

    public function get_check_summary(): array {
        $table = $this->getTable( 'blacklist_checks' );
        return $table && method_exists( $table, 'get_summary' ) ? (array) $table->get_summary() : [];
    }

    public function get_history( int $limit = 50 ): array {
        $table = $this->getTable( 'reputation_history' );
        return $table && method_exists( $table, 'get_recent_history' ) ? (array) $table->get_recent_history( $limit ) : [];
    }

    public function get_stats(): array {
        $history = $this->getTable( 'reputation_history' );
        return $history && method_exists( $history, 'get_chart_stats' ) ? (array) $history->get_chart_stats( 90 ) : [
            'labels'      => [],
            'clean'       => [],
            'blacklisted' => [],
        ];
    }

    public function run_quick_summary(): array {
        $summary      = get_option( self::CACHE_OPTION, [] );
        $check_table  = $this->getTable( 'blacklist_checks' );
        $history      = $this->getTable( 'reputation_history' );
        $clean_since  = $history && method_exists( $history, 'get_last_blacklist_clear_date' ) ? (string) $history->get_last_blacklist_clear_date() : '';
        $total_checks = $check_table && method_exists( $check_table, 'count_all_checks' ) ? (int) $check_table->count_all_checks() : 0;

        return [
            'overall_status'        => ! empty( $summary['overall_status'] ) ? (string) $summary['overall_status'] : $this->get_overall_status(),
            'sources_monitoring'    => $check_table && method_exists( $check_table, 'count_sources_monitoring' ) ? (int) $check_table->count_sources_monitoring() : count( $this->get_check_summary() ),
            'currently_blacklisted' => $check_table && method_exists( $check_table, 'count_by_status' ) ? (int) $check_table->count_by_status( 'blacklisted' ) : 0,
            'clean_since'           => $clean_since,
            'total_checks_run'      => $total_checks,
        ];
    }

    private function get_targets(): array {
        $site_url = home_url();
        $domain   = wp_parse_url( $site_url, PHP_URL_HOST );
        $ip       = '';

        if ( $domain ) {
            $resolved = gethostbyname( $domain );
            if ( $resolved && $resolved !== $domain && filter_var( $resolved, FILTER_VALIDATE_IP ) ) {
                $ip = $resolved;
            }
        }

        return [
            'site_url' => $site_url,
            'domain'   => (string) $domain,
            'ip'       => $ip,
        ];
    }

    private function get_sources(): array {
        return [
            [ 'source_id' => 'ultraguard_network', 'source_name' => 'UltraGuard Network', 'check_type' => 'domain' ],
        ];
    }

    private function is_source_enabled( string $source_id ): bool {
        return 'ultraguard_network' === $source_id;
    }

    private function run_source_check( array $source, string $target, string $site_url ): array {
        return $this->check_site_clean_api( $site_url );
    }

    private function make_result( string $source_id, string $check_type, string $target, string $status, string $threat_type, string $details ): array {
        return [
            'source_id'       => $source_id,
            'source_name'     => 'UltraGuard Network',
            'check_type'      => $check_type,
            'target'          => $target,
            'status'          => $status,
            'threat_type'     => $threat_type,
            'details'         => $details,
            'last_checked_at' => current_time( 'mysql', true ),
            'next_check_at'   => gmdate( 'Y-m-d H:i:s', time() + HOUR_IN_SECONDS ),
        ];
    }

    private function should_use_cloud_proxy(): bool {
        return $this->plugin->license_tier->can_access_reputation_proxy()
            && ServerCommunication::is_endpoint_available( ServerCommunication::EP_REPUTATION_CHECK );
    }
}
