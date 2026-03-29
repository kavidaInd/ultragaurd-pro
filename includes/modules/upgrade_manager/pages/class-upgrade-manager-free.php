<?php

namespace UltraguardPro\modules\upgrade_manager\pages;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class UpgradeManagerFree extends UpgradeManagerPage {

    public function get_scheme( $context ): array {
        $status         = $this->license_status();
        $locked_modules = $this->free_locked_modules();
        $nonce          = $this->create_nonce( 'ultraguard_admin_nonce' );

        return [
            'type'      => 'page',
            'id'        => 'ultraguard-upgrade-manager-free',
            'page_slug' => 'upgrade-manager-free',
            'header'    => [
                'title'    => __( 'Plan & License Activation', 'ultraguard-pro' ),
                'subtitle' => __( 'Understand the Free plan, see what paid tiers unlock, and activate an existing license from one place.', 'ultraguard-pro' ),
                'badge'    => $this->status_badge( $status ),
                'actions'  => [
                    $this->create_url_button( __( 'License Dashboard', 'ultraguard-pro' ), $this->get_page_url( 'upgrade-manager' ), 'secondary', 'dashicons-awards' ),
                    $this->create_ajax_button( __( 'Refresh Status', 'ultraguard-pro' ), 'ultraguard_upgrade_manager_refresh_status', [], 'secondary', 'dashicons-update' ),
                    $this->create_url_button( __( 'View Plans', 'ultraguard-pro' ), $status['upgrade_url'], 'primary', 'dashicons-external' ),
                ],
            ],
            'data'      => [
                [
                    'type'       => 'alert-box',
                    'alert_type' => $status['is_pro'] ? 'success' : 'warning',
                    'title'      => $status['is_pro']
                        ? __( 'A paid license is already active on this site', 'ultraguard-pro' )
                        : sprintf( __( 'Free plan: %d advanced modules are still locked', 'ultraguard-pro' ), count( $locked_modules ) ),
                    'message'    => $status['is_pro']
                        ? sprintf(
                            /* translators: %s: active plan label */
                            __( 'This page remains useful if you want to activate a replacement key later, but your current site is already covered by the %s plan.', 'ultraguard-pro' ),
                            $status['plan_label']
                        )
                        : __( 'Free protection remains active, but advanced monitoring, reporting, reputation, uptime, WooCommerce security, and premium intelligence modules require a paid plan. Activating a license here validates it and unlocks the paid tier immediately.', 'ultraguard-pro' ),
                ],
                [
                    'type'  => 'card',
                    'title' => __( 'Activate Existing License', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-admin-network',
                    'data'  => [
                        [
                            'type'        => 'text',
                            'name'        => 'license_key',
                            'label'       => __( 'License key', 'ultraguard-pro' ),
                            'value'       => '',
                            'placeholder' => __( 'UGP-XXXX-XXXX-XXXX', 'ultraguard-pro' ),
                            'help_text'   => __( 'Paste the license key exactly as provided in your UltraGuard account.', 'ultraguard-pro' ),
                        ],
                        [
                            'type'        => 'text',
                            'name'        => 'license_email',
                            'label'       => __( 'License email', 'ultraguard-pro' ),
                            'value'       => $status['email'],
                            'placeholder' => __( 'name@example.com', 'ultraguard-pro' ),
                            'help_text'   => __( 'Use the email address associated with the subscription so activation can be validated correctly.', 'ultraguard-pro' ),
                        ],
                    ],
                ],
                [
                    'type'    => 'grid',
                    'columns' => 12,
                    'gap'     => '20px',
                    'items'   => $this->benefit_cards( $locked_modules, __( 'Unlock With Paid Plan', 'ultraguard-pro' ) ),
                ],
                [
                    'type'  => 'card',
                    'title' => __( 'Locked Premium Modules', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-lock',
                    'data'  => [
                        [
                            'type'       => 'data-table',
                            'id'         => 'ultraguard-upgrade-manager-free-modules',
                            'columns'    => [
                                'module'      => [ 'title' => __( 'Module', 'ultraguard-pro' ) ],
                                'group'       => [ 'title' => __( 'Group', 'ultraguard-pro' ), 'width' => '130px' ],
                                'description' => [ 'title' => __( 'Benefit You Unlock', 'ultraguard-pro' ) ],
                            ],
                            'data'       => array_map( static function ( array $row ): array {
                                unset( $row['license'], $row['status'] );
                                return $row;
                            }, $this->build_module_rows( true ) ),
                            'searchable' => true,
                            'pagination' => [ 'enabled' => false ],
                        ],
                    ],
                ],
            ],
            'form'      => [
                'enable' => true,
                'id'     => 'upgrade-manager-activate-form',
                'ajax'   => true,
                'action' => 'ultraguard_upgrade_manager_activate_license',
                'nonce'  => $nonce,
                'submit' => [
                    'text'         => __( 'Activate & Validate License', 'ultraguard-pro' ),
                    'button_style' => 'primary',
                    'icon'         => 'dashicons-saved',
                ],
            ],
        ];
    }
}
