<?php

namespace UltraguardPro\modules\traffic_monitor\pages;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\Plugin;
use UltraguardPro\modules\core\BasePage;

class TrafficMonitorSettings extends BasePage {

    public function __construct( Plugin $plugin ) {
        parent::__construct( $plugin );
        $this->ajax_nonce_action = 'ultraguard_admin_nonce';
    }

    public function get_scheme( $context ): array {
        $settings = $this->settings->get_module_settings( 'traffic_monitor' );

        return [
            'type'      => 'page',
            'id'        => 'traffic-monitor-settings',
            'page_slug' => 'traffic-monitor-settings',
            'header'    => [
                'title'    => __( 'Traffic Monitor Settings', 'ultraguard-pro' ),
                'subtitle' => __( 'Configure request capture, retention, and optional auto-blocking rules.', 'ultraguard-pro' ),
                'actions'  => [
                    $this->create_url_button( __( 'Back to Traffic', 'ultraguard-pro' ), $this->get_page_url( 'traffic-monitor' ), 'secondary', 'dashicons-arrow-left-alt' ),
                ],
            ],
            'data'      => [
                [
                    'type'  => 'card',
                    'title' => __( 'Logging', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-chart-area',
                    'data'  => [
                        [ 'type' => 'toggle', 'name' => 'traffic_monitor_enabled', 'label' => __( 'Enable traffic logging', 'ultraguard-pro' ), 'value' => ! empty( $settings['traffic_monitor_enabled'] ) ],
                        [ 'type' => 'number', 'name' => 'traffic_monitor_retention_days', 'label' => __( 'Log retention days', 'ultraguard-pro' ), 'value' => (int) ( $settings['traffic_monitor_retention_days'] ?? 7 ), 'min' => 1, 'max' => 90 ],
                        [ 'type' => 'toggle', 'name' => 'traffic_monitor_ignore_logged_in', 'label' => __( 'Skip logged-in admins', 'ultraguard-pro' ), 'value' => ! empty( $settings['traffic_monitor_ignore_logged_in'] ) ],
                        [ 'type' => 'toggle', 'name' => 'traffic_monitor_skip_localhost', 'label' => __( 'Skip localhost / 127.0.0.1', 'ultraguard-pro' ), 'value' => ! empty( $settings['traffic_monitor_skip_localhost'] ) ],
                    ],
                ],
                [
                    'type'  => 'card',
                    'title' => __( 'Auto-Block', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-shield',
                    'data'  => [
                        [ 'type' => 'toggle', 'name' => 'traffic_monitor_auto_block_enabled', 'label' => __( 'Auto-block high-severity threats', 'ultraguard-pro' ), 'value' => ! empty( $settings['traffic_monitor_auto_block_enabled'] ) ],
                        [ 'type' => 'number', 'name' => 'traffic_monitor_auto_block_threshold', 'label' => __( 'Auto-block threshold per hour', 'ultraguard-pro' ), 'value' => (int) ( $settings['traffic_monitor_auto_block_threshold'] ?? 5 ), 'min' => 1, 'max' => 100 ],
                        [
                            'type'     => 'select',
                            'multiple' => true,
                            'size'     => 6,
                            'name'     => 'traffic_monitor_auto_block_types',
                            'label'    => __( 'Threat types to auto-block', 'ultraguard-pro' ),
                            'value'    => (array) ( $settings['traffic_monitor_auto_block_types'] ?? [ 'sqli', 'xss', 'scanner', 'brute_force' ] ),
                            'options'  => [
                                [ 'value' => 'brute_force', 'label' => __( 'Brute Force', 'ultraguard-pro' ) ],
                                [ 'value' => 'sqli', 'label' => __( 'SQL Injection', 'ultraguard-pro' ) ],
                                [ 'value' => 'xss', 'label' => __( 'XSS', 'ultraguard-pro' ) ],
                                [ 'value' => 'scanner', 'label' => __( 'Scanner', 'ultraguard-pro' ) ],
                                [ 'value' => 'spam', 'label' => __( 'Spam', 'ultraguard-pro' ) ],
                                [ 'value' => 'clean', 'label' => __( 'Clean', 'ultraguard-pro' ) ],
                            ],
                        ],
                    ],
                ],
                [
                    'type'  => 'card',
                    'title' => __( 'Ignore Rules', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-filter',
                    'data'  => [
                        [ 'type' => 'textarea', 'name' => 'traffic_monitor_ignore_user_agents', 'label' => __( 'Ignored user-agent patterns', 'ultraguard-pro' ), 'value' => (string) ( $settings['traffic_monitor_ignore_user_agents'] ?? '' ) ],
                        [ 'type' => 'textarea', 'name' => 'traffic_monitor_ignore_uri_patterns', 'label' => __( 'Ignored URI patterns', 'ultraguard-pro' ), 'value' => (string) ( $settings['traffic_monitor_ignore_uri_patterns'] ?? '' ) ],
                    ],
                ],
            ],
            'form'      => [
                'enable' => true,
                'id'     => 'traffic-monitor-settings-form',
                'ajax'   => true,
                'action' => 'ultraguard_save_traffic_monitor_settings',
                'nonce'  => $this->create_nonce( 'ultraguard_admin_nonce' ),
                'submit' => [
                    'text'         => __( 'Save Settings', 'ultraguard-pro' ),
                    'button_style' => 'primary',
                    'icon'         => 'dashicons-saved',
                ],
            ],
        ];
    }
}
