<?php

namespace UltraguardPro\modules\ip_intelligence;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\Plugin;
use UltraguardPro\core\MailManager;

class IpIntelligenceNotifications {

    private Plugin $plugin;

    public function __construct( Plugin $plugin ) {
        $this->plugin = $plugin;
    }

    public function register(): void {
        add_action( 'ultraguard_pro/ip_intelligence/high_confidence_added', [ $this, 'notify_high_confidence' ], 10, 1 );
    }

    public function notify_high_confidence( array $summary ): void {
        if ( ! $this->plugin->settings->get_option( 'ip_intelligence_alert_on_high_confidence', true ) ) {
            return;
        }

        $email = get_option( 'admin_email' );
        if ( ! is_email( $email ) ) {
            return;
        }

        $subject = __( 'UltraGuard IP Intelligence synced new high-confidence threats', 'ultraguard-pro' );
        MailManager::notification( [
            'to'        => $email,
            'subject'   => $subject,
            'title'     => __( 'New high-confidence threats added', 'ultraguard-pro' ),
            'message'   => __( 'UltraGuard synchronized new high-confidence threat intelligence records.', 'ultraguard-pro' ),
            'tone'      => 'danger',
            'details'   => [
                __( 'AbuseIPDB', 'ultraguard-pro' )          => (int) ( $summary['abuseipdb'] ?? 0 ),
                __( 'Spamhaus', 'ultraguard-pro' )           => (int) ( $summary['spamhaus'] ?? 0 ),
                __( 'UltraGuard Network', 'ultraguard-pro' ) => (int) ( $summary['ultraguard_network'] ?? 0 ),
                __( 'Total', 'ultraguard-pro' )              => (int) ( $summary['total'] ?? 0 ),
                __( 'Synced', 'ultraguard-pro' )             => (string) ( $summary['synced_at'] ?? current_time( 'mysql', true ) ),
            ],
            'cta_url'   => admin_url( 'admin.php?page=ultraguard-pro-dashboard&ug_page=ip-intelligence' ),
            'cta_label' => __( 'Open IP Intelligence', 'ultraguard-pro' ),
        ] );
    }
}
