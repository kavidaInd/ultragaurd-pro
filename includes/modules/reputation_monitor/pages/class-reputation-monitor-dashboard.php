<?php

namespace UltraguardPro\modules\reputation_monitor\pages;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\Plugin;
use UltraguardPro\modules\core\BasePage;
use UltraguardPro\modules\reputation_monitor\ReputationCheckEngine;

class ReputationMonitorDashboard extends BasePage {

    private ?ReputationCheckEngine $engine = null;

    public function __construct( Plugin $plugin ) {
        parent::__construct( $plugin );
        $this->ajax_nonce_action = 'ultraguard_admin_nonce';
    }

    public function get_scheme( $context ): array {
        $is_pro = \UltraguardPro\support\LicenseInfo::instance()->isPro();

        $engine   = $this->engine();
        $nonce    = $this->create_nonce( 'ultraguard_admin_nonce' );
        $summary  = $engine->run_quick_summary();
        $results  = $engine->get_check_summary();
        $history  = $engine->get_history( 50 );
        $stats    = $engine->get_stats();
        $overall  = (string) $summary['overall_status'];
        $banner   = 'clean' === $overall ? __( 'Your site is CLEAN', 'ultraguard-pro' ) : sprintf( __( 'Blacklist attention needed on %d source(s)', 'ultraguard-pro' ), (int) $summary['currently_blacklisted'] );

        return [
            'type'      => 'page',
            'id'        => 'reputation-monitor-dashboard',
            'page_slug' => 'reputation-monitor',
            'header'    => [
                'title'    => __( 'Blacklist & Reputation Monitor', 'ultraguard-pro' ),
                'subtitle' => __( 'Track domain and IP reputation, watch blacklist changes, and act quickly when a listing appears.', 'ultraguard-pro' ),
                'actions'  => [
                    $this->create_url_button( __( 'Settings', 'ultraguard-pro' ), $this->get_page_url( 'reputation-monitor-settings' ), 'secondary', 'dashicons-admin-settings' ),
                    $this->create_ajax_button( __( 'Check Now', 'ultraguard-pro' ), 'ultraguard_reputation_check_now', [], 'primary', 'dashicons-update' ),
                ],
            ],
            'data'      => [
                // Pro upsell card — shown only to free users, auto-hidden for Pro
                ! $is_pro ? $this->pro_upsell_card( 'reputation_monitor' ) : [],

                [
                    'type'  => 'card',
                    'title' => __( 'Overall Status', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-search',
                    'data'  => [
                        [
                            'type'    => 'html',
                            'content' => sprintf(
                                '<div class="ultraguard-reputation-status-banner is-%1$s"><h2>%2$s</h2><p>%3$s</p></div>',
                                esc_attr( 'danger' === $overall ? 'danger' : ( 'warning' === $overall ? 'warning' : 'clean' ) ),
                                esc_html( $banner ),
                                esc_html__( 'Use the source cards below to review the latest status and jump directly to delisting or manual review pages when needed.', 'ultraguard-pro' )
                            ),
                        ],
                    ],
                ],
                [
                    'type'    => 'grid',
                    'columns' => 12,
                    'gap'     => '16px',
                    'items'   => [
                        [ 'span' => 3, 'component' => [ 'type' => 'stat-card', 'title' => __( 'Sources Monitoring', 'ultraguard-pro' ), 'value' => (int) $summary['sources_monitoring'], 'format' => 'number', 'icon' => 'dashicons-search', 'class' => 'info' ] ],
                        [ 'span' => 3, 'component' => [ 'type' => 'stat-card', 'title' => __( 'Currently Blacklisted', 'ultraguard-pro' ), 'value' => (int) $summary['currently_blacklisted'], 'format' => 'number', 'icon' => 'dashicons-warning', 'class' => (int) $summary['currently_blacklisted'] > 0 ? 'danger' : 'success' ] ],
                        [ 'span' => 3, 'component' => [ 'type' => 'stat-card', 'title' => __( 'Clean Since', 'ultraguard-pro' ), 'value' => ! empty( $summary['clean_since'] ) ? $this->format_date_time( (string) $summary['clean_since'] ) : __( 'Unknown', 'ultraguard-pro' ), 'format' => 'text', 'icon' => 'dashicons-yes-alt', 'class' => 'success' ] ],
                        [ 'span' => 3, 'component' => [ 'type' => 'stat-card', 'title' => __( 'Total Checks Run', 'ultraguard-pro' ), 'value' => (int) $summary['total_checks_run'], 'format' => 'number', 'icon' => 'dashicons-chart-line', 'class' => 'info' ] ],
                    ],
                ],
                [
                    'type'  => 'card',
                    'title' => __( 'Source Status', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-admin-site',
                    'data'  => [
                        [
                            'type'    => 'grid',
                            'columns' => 12,
                            'gap'     => '16px',
                            'items'   => $this->build_source_grid_items( $results ),
                        ],
                    ],
                ],
                [
                    'type'    => 'grid',
                    'columns' => 12,
                    'gap'     => '18px',
                    'items'   => [
                        [
                            'span'      => 7,
                            'component' => [
                                'type'  => 'card',
                                'title' => __( 'Status Trend (90 Days)', 'ultraguard-pro' ),
                                'data'  => [
                                    [
                                        'type'       => 'chart',
                                        'chart_type' => 'line',
                                        'height'     => '250px',
                                        'labels'     => $stats['labels'],
                                        'datasets'   => [
                                            [ 'label' => __( 'Clean Changes', 'ultraguard-pro' ), 'data' => $stats['clean'], 'borderColor' => '#157347', 'backgroundColor' => 'rgba(21,115,71,0.10)', 'fill' => true ],
                                            [ 'label' => __( 'Blacklisted Changes', 'ultraguard-pro' ), 'data' => $stats['blacklisted'], 'borderColor' => '#b42318', 'backgroundColor' => 'rgba(180,35,24,0.08)', 'fill' => true ],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        [
                            'span'      => 5,
                            'component' => [
                                'type'  => 'card',
                                'title' => __( 'Quick Actions', 'ultraguard-pro' ),
                                'data'  => [
                                    [ 'type' => 'paragraph', 'content' => __( 'Run an immediate check whenever your domain changes, DNS updates, or you want to verify a cleanup/delisting request.', 'ultraguard-pro' ) ],
                                    [
                                        'type'      => 'button-group',
                                        'alignment' => 'left',
                                        'buttons'   => [
                                            [
                                                'type'         => 'button',
                                                'text'         => __( 'Run Full Check', 'ultraguard-pro' ),
                                                'button_style' => 'primary',
                                                'icon'         => 'dashicons-update',
                                                'ajax'         => [
                                                    'action' => 'ultraguard_reputation_check_now',
                                                    'nonce'  => $nonce,
                                                ],
                                            ],
                                            [
                                                'type'         => 'button',
                                                'text'         => __( 'Review Settings', 'ultraguard-pro' ),
                                                'button_style' => 'secondary',
                                                'icon'         => 'dashicons-admin-settings',
                                                'url'          => $this->get_page_url( 'reputation-monitor-settings' ),
                                            ],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
                [
                    'type'  => 'card',
                    'title' => __( 'Status Change History', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-backup',
                    'data'  => [
                        [
                            'type'       => 'data-table',
                            'id'         => 'reputation-monitor-history',
                            'columns'    => [
                                'source'    => [ 'title' => __( 'Source', 'ultraguard-pro' ) ],
                                'target'    => [ 'title' => __( 'Target', 'ultraguard-pro' ) ],
                                'change'    => [ 'title' => __( 'Old Status → New Status', 'ultraguard-pro' ) ],
                                'threat'    => [ 'title' => __( 'Threat Type', 'ultraguard-pro' ) ],
                                'datetime'  => [ 'title' => __( 'Date / Time', 'ultraguard-pro' ), 'sortable' => true ],
                            ],
                            'data'       => $this->build_history_rows( $history ),
                            'searchable' => true,
                            'pagination' => [ 'enabled' => true, 'page_size' => 20 ],
                        ],
                    ],
                ],
            ],
            'form'      => [ 'enable' => false ],
            'nonce'     => $nonce,
        ];
    }

    private function build_source_grid_items( array $results ): array {
        if ( empty( $results ) ) {
            return [
                [
                    'span'      => 12,
                    'component' => [
                        'type'       => 'alert-box',
                        'alert_type' => 'info',
                        'title'      => __( 'No reputation checks yet', 'ultraguard-pro' ),
                        'message'    => __( 'Run a reputation check to populate source cards.', 'ultraguard-pro' ),
                    ],
                ],
            ];
        }

        $engine = $this->engine();
        $items  = [];

        foreach ( $results as $row ) {
            $status = (string) ( $row['status'] ?? 'pending' );
            $badge_type = 'secondary';
            if ( 'blacklisted' === $status ) {
                $badge_type = 'danger';
            } elseif ( 'suspicious' === $status ) {
                $badge_type = 'warning';
            } elseif ( 'clean' === $status ) {
                $badge_type = 'success';
            }
            $items[] = [
                'span'       => 4,
                'responsive' => [ 'md' => 6, 'sm' => 12 ],
                'component'  => [
                    'type'  => 'card',
                    'title' => (string) ( $row['source_name'] ?? $row['source_id'] ?? '' ),
                    'badge' => [
                        'text'       => strtoupper( $status ),
                        'badge_type' => $badge_type,
                    ],
                    'data'  => [
                        [ 'type' => 'paragraph', 'content' => sprintf( __( 'Last checked: %s', 'ultraguard-pro' ), ! empty( $row['last_checked_at'] ) ? $this->format_date_time( (string) $row['last_checked_at'] ) : __( 'Never', 'ultraguard-pro' ) ) ],
                        [ 'type' => 'paragraph', 'content' => sprintf( __( 'Target: %s', 'ultraguard-pro' ), (string) ( $row['target'] ?? '' ) ) ],
                        [ 'type' => 'paragraph', 'content' => (string) ( $row['details'] ?? '' ) ],
                        [
                            'type'      => 'button-group',
                            'alignment' => 'left',
                            'buttons'   => [
                                [
                                    'type'         => 'button',
                                    'text'         => __( 'Check Now', 'ultraguard-pro' ),
                                    'button_style' => 'secondary',
                                    'icon'         => 'dashicons-update',
                                    'ajax'         => [
                                        'action' => 'ultraguard_reputation_check_now',
                                        'nonce'  => $this->create_nonce( 'ultraguard_admin_nonce' ),
                                    ],
                                ],
                                [
                                    'type'         => 'button',
                                    'text'         => __( 'Request Delisting', 'ultraguard-pro' ),
                                    'button_style' => 'primary',
                                    'icon'         => 'dashicons-external',
                                    'url'          => $engine->get_delisting_url( (string) ( $row['source_id'] ?? '' ) ),
                                    'target'       => '_blank',
                                ],
                            ],
                        ],
                    ],
                ],
            ];
        }

        return $items;
    }

    private function build_history_rows( array $history ): array {
        $rows = [];

        foreach ( $history as $index => $row ) {
            $rows[] = [
                'id'       => 'reputation-history-' . $index,
                'source'   => esc_html( (string) ( $row['source_id'] ?? '' ) ),
                'target'   => esc_html( (string) ( $row['target'] ?? '' ) ),
                'change'   => esc_html( (string) ( $row['old_status'] ?? __( 'unknown', 'ultraguard-pro' ) ) . ' → ' . (string) ( $row['new_status'] ?? '' ) ),
                'threat'   => esc_html( (string) ( $row['threat_type'] ?? '' ) ),
                'datetime' => esc_html( $this->format_date_time( (string) ( $row['created_at'] ?? '' ) ) ),
            ];
        }

        return $rows;
    }

    private function engine(): ReputationCheckEngine {
        if ( null === $this->engine ) {
            $this->engine = new ReputationCheckEngine( $this->plugin );
        }

        return $this->engine;
    }
}
