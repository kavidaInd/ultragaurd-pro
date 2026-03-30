<?php

namespace UltraguardPro\modules\auto_updater;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\Plugin;
use UltraguardPro\core\MailManager;

class AutoUpdaterNotifications {

    private Plugin $plugin;

    public function __construct( Plugin $plugin ) {
        $this->plugin = $plugin;
    }

    public function register(): void {
        add_action( 'ultraguard_pro/auto_updater/batch_complete', [ $this, 'notify_batch_complete' ], 10, 1 );
        add_action( 'ultraguard_pro/auto_updater/update_failed', [ $this, 'notify_update_failed' ], 10, 1 );
    }

    public function notify_batch_complete( array $summary ): void {
        if ( ! $this->plugin->settings->get_option( 'auto_updater_email_summary', true ) ) {
            return;
        }

        $email = get_option( 'admin_email' );
        if ( ! is_email( $email ) ) {
            return;
        }

        $subject = __( 'UltraGuard Auto Updater summary', 'ultraguard-pro' );
        MailManager::notification( [
            'to'        => $email,
            'subject'   => $subject,
            'title'     => __( 'Automatic update batch completed', 'ultraguard-pro' ),
            'message'   => __( 'UltraGuard finished an automatic update run for your site.', 'ultraguard-pro' ),
            'tone'      => 'success',
            'details'   => [
                __( 'Applied', 'ultraguard-pro' )   => (int) ( $summary['applied'] ?? 0 ),
                __( 'Failed', 'ultraguard-pro' )    => (int) ( $summary['failed'] ?? 0 ),
                __( 'Skipped', 'ultraguard-pro' )   => (int) ( $summary['skipped'] ?? 0 ),
                __( 'Run type', 'ultraguard-pro' )  => (string) ( $summary['trigger_type'] ?? 'auto' ),
                __( 'Completed', 'ultraguard-pro' ) => current_time( 'mysql', true ),
            ],
            'cta_url'   => admin_url( 'admin.php?page=ultraguard-pro-dashboard&ug_page=auto-updater' ),
            'cta_label' => __( 'Review Update History', 'ultraguard-pro' ),
        ] );
    }

    public function notify_update_failed( array $entry ): void {
        if ( ! $this->plugin->settings->get_option( 'auto_updater_alert_on_failure', true ) ) {
            return;
        }

        $email = get_option( 'admin_email' );
        if ( ! is_email( $email ) ) {
            return;
        }

        /* translators: %s: string */
        $subject = sprintf( __( 'UltraGuard update failed: %s', 'ultraguard-pro' ), (string) ( $entry['component_name'] ?? $entry['component_slug'] ?? '' ) );
        MailManager::notification( [
            'to'        => $email,
            'subject'   => $subject,
            'title'     => __( 'Automatic update failed', 'ultraguard-pro' ),
            'message'   => __( 'UltraGuard could not complete one of the requested updates.', 'ultraguard-pro' ),
            'tone'      => 'danger',
            'details'   => [
                __( 'Component', 'ultraguard-pro' ) => (string) ( $entry['component_name'] ?? '' ),
                __( 'Type', 'ultraguard-pro' )      => (string) ( $entry['component_type'] ?? '' ),
                __( 'From', 'ultraguard-pro' )      => (string) ( $entry['old_version'] ?? '' ),
                __( 'To', 'ultraguard-pro' )        => (string) ( $entry['new_version'] ?? '' ),
                __( 'Error', 'ultraguard-pro' )     => (string) ( $entry['error_message'] ?? __( 'Unknown error', 'ultraguard-pro' ) ),
            ],
            'cta_url'   => admin_url( 'admin.php?page=ultraguard-pro-dashboard&ug_page=auto-updater' ),
            'cta_label' => __( 'Open Auto Updater', 'ultraguard-pro' ),
        ] );
    }
}
