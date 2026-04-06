<?php

namespace UltraguardPro\modules\upgrade_manager\pages;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class UpgradeManagerDashboard extends UpgradeManagerPage {

    public function get_scheme( $context ): array {
        unset( $context );

        $status = $this->license_status();

        return [
            'type'      => 'page',
            'id'        => 'ultraguard-upgrade-manager-dashboard',
            'page_slug' => 'upgrade-manager',
            'header'    => [
                'title'    => __( 'UltraGuard Plan Comparison', 'ultraguard-security-suite' ),
                'subtitle' => __( 'Compare Free and Cloud protection levels. Free gives you local security tools. Cloud adds hosted scanning, monitoring, intelligence, and response services.', 'ultraguard-security-suite' ),
                'badge'    => $this->status_badge( $status ),
                'actions'  => [
                    $this->create_url_button( __( 'License Activation', 'ultraguard-security-suite' ), $this->get_page_url( 'upgrade-manager-free' ), 'secondary', 'dashicons-unlock' ),
                    $this->create_ajax_button( __( 'Refresh License Status', 'ultraguard-security-suite' ), 'ultraguard_upgrade_manager_refresh_status', [], 'primary', 'dashicons-update' ),
                ],
            ],
            'data'      => [
                [
                    'type'       => 'alert-box',
                    'alert_type' => $status['is_pro'] ? 'success' : 'info',
                    'title'      => $status['is_pro']
                        ? __( 'Your cloud plan is active on this site', 'ultraguard-security-suite' )
                        : __( 'You are using Free local protection', 'ultraguard-security-suite' ),
                    'message'    => $status['is_pro']
                        ? __( 'Use this page to see the full hosted security capabilities available with your cloud plan.', 'ultraguard-security-suite' )
                        : __( 'This page shows which features are Free (local) and which require a Cloud plan. All core security modules are available locally at no cost.', 'ultraguard-security-suite' ),
                ],
                [
                    'type'    => 'grid',
                    'columns' => 12,
                    'gap'     => '16px',
                    'items'   => $this->build_plan_cards( $status ),
                ],
                [
                    'type'    => 'grid',
                    'columns' => 12,
                    'gap'     => '20px',
                    'items'   => [
                        [
                            'span'       => 5,
                            'responsive' => [ 'lg' => 12 ],
                            'component'  => $this->build_status_card( $status ),
                        ],
                        [
                            'span'       => 7,
                            'responsive' => [ 'lg' => 12 ],
                            'component'  => $this->build_next_step_card( $status ),
                        ],
                    ],
                ],
                [
                    'type'  => 'card',
                    'title' => __( 'Complete Feature Comparison', 'ultraguard-security-suite' ),
                    'icon'  => 'dashicons-list-view',
                    'data'  => [
                        [
                            'type'       => 'alert-box',
                            'alert_type' => 'info',
                            'title'      => __( 'All UltraGuard Features', 'ultraguard-security-suite' ),
                            'message'    => __( 'Free = available locally at no cost. Cloud = requires a connected UltraGuard Cloud plan for hosted services. Update Delay shows how quickly threat intelligence updates are received.', 'ultraguard-security-suite' ),
                        ],
                        [
                            'type'       => 'data-table',
                            'id'         => 'ultraguard-full-feature-comparison',
                            'columns'    => [
                                'feature'      => [ 'title' => __( 'Feature', 'ultraguard-security-suite' ) ],
                                'module'       => [ 'title' => __( 'Module', 'ultraguard-security-suite' ), 'width' => '130px' ],
                                'availability' => [ 'title' => __( 'Availability', 'ultraguard-security-suite' ), 'width' => '100px' ],
                                'update_delay' => [ 'title' => __( 'Update Delay', 'ultraguard-security-suite' ), 'width' => '120px' ],
                                'access'       => [ 'title' => __( 'Your Access', 'ultraguard-security-suite' ), 'width' => '130px' ],
                            ],
                            'data'       => $this->build_full_feature_rows( $status ),
                            'searchable' => true,
                            'pagination'  => [ 'enabled' => true, 'per_page' => 25 ],
                        ],
                    ],
                ],
            ],
            'form'      => [ 'enable' => false ],
        ];
    }
}
