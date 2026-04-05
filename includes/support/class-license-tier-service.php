<?php
/**
 * LicenseTierService — single source of truth for plan and service access.
 *
 * Local security logic must not branch on plan. This service is only for
 * service-backed access, retention windows, and premium UX surfaces.
 *
 * @package UltraguardPro\support
 * @since   6.7.3
 */

namespace UltraguardPro\support;

use UltraguardPro\Plugin;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class LicenseTierService {

    private static ?self $instance = null;

    private Plugin $plugin;

    public static function init( Plugin $plugin ): self {
        if ( null === self::$instance ) {
            self::$instance = new self( $plugin );
        }

        return self::$instance;
    }

    public static function instance(): self {
        if ( null === self::$instance ) {
            throw new \RuntimeException( 'LicenseTierService not initialized.' );
        }

        return self::$instance;
    }

    private function __construct( Plugin $plugin ) {
        $this->plugin = $plugin;
    }

    public function can_access_cloud_feeds( string $feed_name ): bool {
        unset( $feed_name );

        return true;
    }

    public function can_access_cloud_scan(): bool {
        return $this->has_paid_plan();
    }

    public function can_access_external_monitoring(): bool {
        return $this->has_paid_plan();
    }

    public function can_schedule_scans(): bool {
        return $this->has_paid_plan();
    }

    public function can_export_logs(): bool {
        return $this->has_paid_plan();
    }

    public function can_access_reputation_proxy(): bool {
        return $this->has_paid_plan();
    }

    public function can_access_ip_proxy(): bool {
        return $this->has_paid_plan();
    }

    public function can_access_vulnerability_proxy(): bool {
        return $this->has_paid_plan();
    }

    public function can_manage_notification_rules(): bool {
        return $this->has_paid_plan();
    }

    public function can_manage_notification_channels(): bool {
        return $this->has_paid_plan();
    }

    public function can_use_notification_integrations(): bool {
        return $this->has_paid_plan();
    }

    public function can_use_notification_digest_controls(): bool {
        return $this->has_paid_plan();
    }

    public function can_generate_compliance_reports(): bool {
        return $this->has_paid_plan() && $this->can_access_cloud_compliance_reports();
    }

    public function can_customize_compliance_reports(): bool {
        return $this->has_paid_plan() && $this->can_access_cloud_compliance_reports();
    }

    public function can_schedule_compliance_reports(): bool {
        return $this->has_paid_plan() && $this->can_access_cloud_compliance_reports();
    }

    public function can_access_cloud_compliance_reports(): bool {
        return class_exists( ServerCommunication::class )
            && ServerCommunication::is_endpoint_available( ServerCommunication::EP_COMPLIANCE_GENERATE );
    }

    public function get_feed_delay_hours( string $feed_name ): int {
        if ( $this->has_paid_plan() ) {
            return 0;
        }

        $feed_name = sanitize_key( $feed_name );
        $map = [
            'blacklist'             => 24,
            'signatures'            => 24,
            'malware-signatures'    => 24,
            'firewall-rules'        => 24,
            'fw_rules'              => 24,
            'attack-patterns'       => 24,
            'db_patterns'           => 24,
            'db-malware-patterns'   => 24,
            'vulndb'                => 72,
            'htaccess'              => 168,
            'htaccess-rules'        => 168,
            'cloud_scan_hashes'     => 168,
        ];

        return (int) ( $map[ $feed_name ] ?? 24 );
    }

    public function get_log_retention_days(): int {
        return $this->has_paid_plan() ? 365 : 7;
    }

    public function is_agency(): bool {
        $status = $this->get_status();

        return $this->has_paid_plan()
            && (
                ! empty( $status['is_agency'] )
                || false !== strpos( strtolower( (string) ( $status['plan'] ?? '' ) ), 'agency' )
                || false !== strpos( strtolower( (string) ( $status['subscriber_plan'] ?? '' ) ), 'agency' )
            );
    }

    public function is_pro(): bool {
        return $this->has_paid_plan();
    }

    public function get_plan(): string {
        if ( $this->is_agency() ) {
            return 'agency';
        }

        return $this->has_paid_plan() ? 'pro' : 'free';
    }

    public function has_paid_plan(): bool {
        $status = $this->get_status();

        if ( empty( $status['is_valid'] ) ) {
            return false;
        }

        return ! empty( $status['is_pro'] ) || ! empty( $status['is_agency'] );
    }

    /**
     * @return array<string,mixed>
     */
    private function get_status(): array {
        return LicenseInfo::instance()->getStatus();
    }
}
