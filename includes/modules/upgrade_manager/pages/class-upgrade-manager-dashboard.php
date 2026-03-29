<?php

namespace UltraguardPro\modules\upgrade_manager\pages;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class UpgradeManagerDashboard extends UpgradeManagerPage {

    public function get_scheme( $context ): array {
        $status         = $this->license_status();
        $locked_modules = $this->free_locked_modules();

        return [
            'type'      => 'page',
            'id'        => 'ultraguard-upgrade-manager-dashboard',
            'page_slug' => 'upgrade-manager',
            'header'    => [
                'title'    => __( 'License & Upgrade Center', 'ultraguard-pro' ),
                'subtitle' => $status['is_pro']
                    ? __( 'Manage your current subscription, review protected features, and move to a higher plan when you need more capacity.', 'ultraguard-pro' )
                    : __( 'See exactly what your current plan includes, what is still locked, and activate a Pro license whenever you are ready.', 'ultraguard-pro' ),
                'badge'    => $this->status_badge( $status ),
                'actions'  => [
                    $this->create_url_button( __( 'Free Plan Page', 'ultraguard-pro' ), $this->get_page_url( 'upgrade-manager-free' ), 'secondary', 'dashicons-unlock' ),
                    $this->create_url_button( __( 'Subscription Page', 'ultraguard-pro' ), $this->get_page_url( 'upgrade-manager-paid' ), 'secondary', 'dashicons-admin-network' ),
                    $this->create_ajax_button( __( 'Refresh License Status', 'ultraguard-pro' ), 'ultraguard_upgrade_manager_refresh_status', [], 'primary', 'dashicons-update' ),
                ],
            ],
            'data'      => [
                [
                    'type'    => 'grid',
                    'columns' => 12,
                    'gap'     => '16px',
                    'items'   => [
                        [ 'span' => 3, 'responsive' => [ 'md' => 6, 'sm' => 12 ], 'component' => [ 'type' => 'stat-card', 'title' => __( 'Current Plan', 'ultraguard-pro' ), 'value' => $status['plan_label'], 'format' => 'string', 'icon' => 'dashicons-awards', 'class' => $status['is_pro'] ? 'success' : 'warning' ] ],
                        [ 'span' => 3, 'responsive' => [ 'md' => 6, 'sm' => 12 ], 'component' => [ 'type' => 'stat-card', 'title' => __( 'Included Modules', 'ultraguard-pro' ), 'value' => count( $this->current_plan_modules() ), 'format' => 'number', 'icon' => 'dashicons-admin-plugins', 'class' => 'info' ] ],
                        [ 'span' => 3, 'responsive' => [ 'md' => 6, 'sm' => 12 ], 'component' => [ 'type' => 'stat-card', 'title' => __( 'Locked Pro Modules', 'ultraguard-pro' ), 'value' => $status['is_pro'] ? 0 : count( $locked_modules ), 'format' => 'number', 'icon' => 'dashicons-lock', 'class' => $status['is_pro'] ? 'success' : 'warning' ] ],
                        [ 'span' => 3, 'responsive' => [ 'md' => 6, 'sm' => 12 ], 'component' => [ 'type' => 'stat-card', 'title' => __( 'Update Delay', 'ultraguard-pro' ), 'value' => $status['is_pro'] ? __( 'Instant', 'ultraguard-pro' ) : sprintf( __( '%d Days', 'ultraguard-pro' ), $status['update_delay'] ), 'format' => 'string', 'icon' => 'dashicons-clock', 'class' => $status['is_pro'] ? 'success' : 'warning' ] ],
                    ],
                ],
                [
                    'type'       => 'alert-box',
                    'alert_type' => $status['is_pro'] ? 'success' : 'warning',
                    'title'      => $status['is_pro']
                        ? __( 'Your Pro entitlements are active', 'ultraguard-pro' )
                        : __( 'Free plan protection is active, but advanced modules remain locked', 'ultraguard-pro' ),
                    'message'    => $status['is_pro']
                        ? __( 'Your subscription unlocks the advanced protection and management modules in UltraGuard. Use the Subscription page to review the current plan, expiry date, and available upgrade paths.', 'ultraguard-pro' )
                        : sprintf(
                            __( 'You currently have access to %1$d modules, while %2$d advanced modules still require Pro. The biggest trade-off is delayed intelligence updates and no access to advanced monitoring, reporting, or WooCommerce security tooling.', 'ultraguard-pro' ),
                            count( $this->current_plan_modules() ),
                            count( $locked_modules )
                        ),
                    'actions'    => [
                        [
                            'type'         => 'button',
                            'text'         => $status['is_pro'] ? __( 'Open Subscription Details', 'ultraguard-pro' ) : __( 'See Pro Plans', 'ultraguard-pro' ),
                            'button_style' => 'primary',
                            'url'          => $status['is_pro'] ? $this->get_page_url( 'upgrade-manager-paid' ) : $status['upgrade_url'],
                            'target'       => $status['is_pro'] ? '' : '_blank',
                        ],
                    ],
                ],
                [
                    'type'    => 'grid',
                    'columns' => 12,
                    'gap'     => '20px',
                    'items'   => [
                        [
                            'span'       => 5,
                            'responsive' => [ 'lg' => 12 ],
                            'component'  => [
                                'type'  => 'card',
                                'title' => __( 'Current License Snapshot', 'ultraguard-pro' ),
                                'icon'  => 'dashicons-admin-network',
                                'data'  => [
                                    [
                                        'type'       => 'data-table',
                                        'id'         => 'ultraguard-license-overview',
                                        'columns'    => [
                                            'item'  => [ 'title' => __( 'Item', 'ultraguard-pro' ) ],
                                            'value' => [ 'title' => __( 'Value', 'ultraguard-pro' ) ],
                                        ],
                                        'data'       => $this->plan_overview_rows( $status ),
                                        'searchable' => false,
                                        'pagination' => [ 'enabled' => false ],
                                    ],
                                ],
                            ],
                        ],
                        [
                            'span'       => 7,
                            'responsive' => [ 'lg' => 12 ],
                            'component'  => [
                                'type'  => 'card',
                                'title' => __( 'Plan Coverage by Module', 'ultraguard-pro' ),
                                'icon'  => 'dashicons-list-view',
                                'data'  => [
                                    [
                                        'type'       => 'data-table',
                                        'id'         => 'ultraguard-license-feature-matrix',
                                        'columns'    => [
                                            'module'      => [ 'title' => __( 'Module', 'ultraguard-pro' ) ],
                                            'group'       => [ 'title' => __( 'Group', 'ultraguard-pro' ), 'width' => '130px' ],
                                            'license'     => [ 'title' => __( 'Plan', 'ultraguard-pro' ), 'width' => '90px' ],
                                            'status'      => [ 'title' => __( 'Current Access', 'ultraguard-pro' ), 'width' => '140px' ],
                                            'description' => [ 'title' => __( 'Why It Matters', 'ultraguard-pro' ) ],
                                        ],
                                        'data'       => $this->build_module_rows(),
                                        'searchable' => true,
                                        'pagination' => [ 'enabled' => false ],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
                ! $status['is_pro'] ? [
                    'type'    => 'grid',
                    'columns' => 12,
                    'gap'     => '20px',
                    'items'   => $this->benefit_cards( $locked_modules, __( 'Upgrade For This Feature', 'ultraguard-pro' ) ),
                ] : [
                    'type'  => 'card',
                    'title' => __( 'Ready for a higher tier?', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-chart-line',
                    'data'  => [
                        [
                            'type'       => 'alert-box',
                            'alert_type' => 'info',
                            'title'      => __( 'Scale your license when your site or client footprint grows', 'ultraguard-pro' ),
                            'message'    => __( 'If you need more sites, agency-style usage, or a higher plan tier, use the upgrade path below. Your current status remains visible on the Subscription page.', 'ultraguard-pro' ),
                            'actions'    => [
                                [
                                    'type'         => 'button',
                                    'text'         => __( 'See Higher Plans', 'ultraguard-pro' ),
                                    'button_style' => 'primary',
                                    'url'          => $status['upgrade_url'],
                                    'target'       => '_blank',
                                ],
                            ],
                        ],
                    ],
                ],
            ],
            'form'      => [ 'enable' => false ],
        ];
    }
}
