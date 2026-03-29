<?php
/**
 * DeactivationAjax - AJAX handlers for the deactivation questionnaire.
 *
 * Registered wp_ajax_ actions:
 *   ultraguard_deactivation_submit   - save questionnaire response + optional data wipe
 *   ultraguard_deactivation_skip     - skip questionnaire, just deactivate
 *
 * Data removal levels (passed as remove_data param):
 *   none    - deactivate only, keep all data
 *   soft    - remove settings + transients, keep DB tables
 *   full    - remove everything (settings, tables, uploads, options)
 *
 * @package UltraguardPro\modules\onboarding\ajax
 */

namespace UltraguardPro\modules\onboarding\ajax;

use UltraguardPro\Plugin;
use UltraguardPro\modules\onboarding\OnboardingModule;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class DeactivationAjax {

    private Plugin $plugin;

    public function __construct( Plugin $plugin ) {
        $this->plugin = $plugin;
    }

    public function register(): void {
        add_action( 'wp_ajax_ultraguard_deactivation_submit', [ $this, 'handle_submit' ] );
        add_action( 'wp_ajax_ultraguard_deactivation_skip',   [ $this, 'handle_skip'   ] );
    }

    // -------------------------------------------------------------------------

    /**
     * Save the questionnaire and optionally wipe data before deactivating.
     */
    public function handle_submit(): void {
        $this->verify();

        $reason      = sanitize_text_field( wp_unslash( $_POST['reason']      ?? 'no_reason' ) );
        $details     = sanitize_textarea_field( wp_unslash( $_POST['details'] ?? '' ) );
        $remove_data = sanitize_key( wp_unslash( $_POST['remove_data']        ?? 'none' ) );

        // Persist the reason for product analytics.
        update_option( 'ultraguard_deactivation_reason', [
            'reason'     => $reason,
            'details'    => $details,
            'removed'    => $remove_data,
            'deactivated_at' => current_time( 'mysql', true ),
            'wp_version' => get_bloginfo( 'version' ),
            'site_url'   => get_site_url(),
        ] );

        do_action( 'ultraguard_pro/deactivation/questionnaire_submitted', $reason, $details );

        $cleanup_summary = \UltraguardPro\ultraguard_pro_cleanup_data( $remove_data );
        \UltraguardPro\ultraguard_pro_set_cleanup_mode( $remove_data );
        $removed_summary = $this->flatten_cleanup_summary( $cleanup_summary );

        wp_send_json_success( [
            'message'  => __( 'Thank you for your feedback. Deactivating now...', 'ultraguard-pro' ),
            'removed'  => $removed_summary,
            'redirect' => $this->deactivation_url(),
        ] );
    }

    /**
     * Skip questionnaire - just return the deactivation URL.
     */
    public function handle_skip(): void {
        $this->verify();

        \UltraguardPro\ultraguard_pro_set_cleanup_mode( 'none' );
        \UltraguardPro\ultraguard_pro_cleanup_runtime();

        wp_send_json_success( [
            'message'  => __( 'Deactivating...', 'ultraguard-pro' ),
            'redirect' => $this->deactivation_url(),
        ] );
    }

    private function flatten_cleanup_summary( array $summary ): array {
        $flattened = [];

        foreach ( $summary as $items ) {
            if ( ! is_array( $items ) ) {
                continue;
            }

            foreach ( $items as $item ) {
                if ( is_string( $item ) && '' !== $item ) {
                    $flattened[] = $item;
                }
            }
        }

        return array_values( array_unique( $flattened ) );
    }

    // -------------------------------------------------------------------------

    private function deactivation_url(): string {
        $basename = defined( 'ULTRAGUARD_PRO_BASENAME' ) ? ULTRAGUARD_PRO_BASENAME : 'ultraguard-pro/ultraguard-pro.php';

        return add_query_arg(
            [
                'action'   => 'deactivate',
                'plugin'   => $basename,
                '_wpnonce' => wp_create_nonce( 'deactivate-plugin_' . $basename ),
            ],
            admin_url( 'plugins.php' )
        );
    }

    private function verify(): void {
        if ( ! check_ajax_referer( OnboardingModule::NONCE_ACTION, 'nonce', false ) ) {
            wp_send_json_error( [ 'message' => __( 'Security check failed.', 'ultraguard-pro' ) ], 403 );
            wp_die();
        }
        if ( ! current_user_can( 'activate_plugins' ) ) {
            wp_send_json_error( [ 'message' => __( 'Permission denied.', 'ultraguard-pro' ) ], 403 );
            wp_die();
        }
    }
}
