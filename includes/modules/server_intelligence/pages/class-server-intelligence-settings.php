<?php

namespace UltraguardPro\modules\server_intelligence\pages;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\support\LicenseInfo;
use UltraguardPro\support\ServerCommunication;

class ServerIntelligenceSettings extends ServerIntelligencePage {

    public function get_scheme( $context ): array {
        $is_pro      = LicenseInfo::instance()->isPro();
        $free_delay  = LicenseInfo::instance()->getUpdateDelay();
        $last_pull   = (int) get_option( 'ultraguard_si_last_pull', 0 );
        $sync_config = $this->server_communication()->get_schedule_snapshot();
        $nonce       = $this->create_nonce( 'ultraguard_admin_nonce' );

        return [
            'type'      => 'page',
            'id'        => 'ultraguard-server-intelligence-settings',
            'page_slug' => 'server-intelligence-settings',
            'header'    => [
                'title'    => __( 'Server Intelligence Settings', 'ultraguard-pro' ),
                'subtitle' => __( 'Configure automatic cloud fetches, choose how often each feed runs, and manage testing actions from one dedicated settings page.', 'ultraguard-pro' ),
                'actions'  => [
                    $this->create_url_button( __( 'Back to Intelligence', 'ultraguard-pro' ), $this->get_page_url( 'server-intelligence' ), 'secondary', 'dashicons-arrow-left-alt' ),
                    $this->create_ajax_button( __( 'Pull All Now', 'ultraguard-pro' ), 'ultraguard_si_pull_all', [], 'primary', 'dashicons-update', __( 'Force-sync all intelligence sources from the server?', 'ultraguard-pro' ) ),
                ],
            ],
            'data'      => [
                [
                    'type'       => 'alert-box',
                    'alert_type' => $is_pro ? 'success' : 'warning',
                    'title'      => $is_pro ? __( 'Pro sync active', 'ultraguard-pro' ) : __( 'Free tier: updates within 24 hours', 'ultraguard-pro' ),
                    'message'    => $last_pull
                        /* translators: %s: string */
                        ? sprintf( __( 'Last full intelligence pull: %s ago.', 'ultraguard-pro' ), human_time_diff( $last_pull ) )
                        : __( 'No intelligence pull has completed yet.', 'ultraguard-pro' ),
                ],
                [
                    'type'  => 'card',
                    'title' => __( 'Automatic Fetch Controls', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-controls-repeat',
                    'data'  => array_merge(
                        [
                            [
                                'type'       => 'alert-box',
                                'alert_type' => 'info',
                                'title'      => __( 'Granular sync timing', 'ultraguard-pro' ),
                                'message'    => $is_pro
                                    ? __( 'Each intelligence feed can be enabled and scheduled independently. Faster intervals mean fresher data but more frequent remote checks.', 'ultraguard-pro' )
                                    : __( 'You can tune how often each feed checks for updates, but free-tier updates arrive within 24 hours of publication.', 'ultraguard-pro' ),
                            ],
                        ],
                        $this->build_sync_control_fields( $sync_config )
                    ),
                ],
                [
                    'type'  => 'card',
                    'title' => __( 'Current Schedule Snapshot', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-calendar-alt',
                    'data'  => [
                        [
                            'type'       => 'data-table',
                            'id'         => 'server-intelligence-settings-schedule-table',
                            'columns'    => [
                                'resource' => [ 'title' => __( 'Resource', 'ultraguard-pro' ) ],
                                'enabled'  => [ 'title' => __( 'Auto Fetch', 'ultraguard-pro' ) ],
                                'interval' => [ 'title' => __( 'Frequency', 'ultraguard-pro' ) ],
                                'next_run' => [ 'title' => __( 'Next Run', 'ultraguard-pro' ) ],
                                'status'   => [ 'title' => __( 'Status', 'ultraguard-pro' ) ],
                                'sync_now' => [ 'title' => __( 'Action', 'ultraguard-pro' ) ],
                            ],
                            'data'       => $this->build_schedule_rows( $nonce, $sync_config ),
                            'searchable' => false,
                            'pagination' => [ 'enabled' => false ],
                        ],
                    ],
                ],
            ],
            'form'      => [
                'enable' => true,
                'id'     => 'server-intelligence-settings-form',
                'ajax'   => true,
                'action' => 'ultraguard_si_save_settings',
                'nonce'  => $nonce,
                'submit' => [
                    'text'         => __( 'Save Sync Settings', 'ultraguard-pro' ),
                    'button_style' => 'primary',
                    'icon'         => 'dashicons-saved',
                ],
            ],
        ];
    }
}
