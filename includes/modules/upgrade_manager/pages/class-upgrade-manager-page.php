<?php

namespace UltraguardPro\modules\upgrade_manager\pages;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\modules\core\BasePage;
use UltraguardPro\support\LicenseInfo;
use UltraguardPro\support\UpgradeManager;

abstract class UpgradeManagerPage extends BasePage {

    protected function feature_plan_keys( array $feature ): array {
        $plans = array_values( array_unique( array_filter( array_map( 'sanitize_key', (array) ( $feature['plans'] ?? [ 'pro', 'agency' ] ) ) ) ) );

        if ( empty( $plans ) ) {
            return [ 'pro', 'agency' ];
        }

        return $plans;
    }

    protected function feature_section_title( string $module, array $module_features, array $module_meta ): string {
        if ( isset( $module_meta[ $module ]['name'] ) ) {
            return (string) $module_meta[ $module ]['name'];
        }

        $first_feature = reset( $module_features );
        if ( is_array( $first_feature ) && ! empty( $first_feature['group_label'] ) ) {
            return (string) $first_feature['group_label'];
        }

        return ucwords( str_replace( '_', ' ', $module ) );
    }

    protected function feature_section_icon( string $module, array $module_features, array $module_meta ): string {
        if ( isset( $module_meta[ $module ]['icon'] ) ) {
            return (string) $module_meta[ $module ]['icon'];
        }

        $first_feature = reset( $module_features );
        if ( is_array( $first_feature ) && ! empty( $first_feature['icon'] ) ) {
            return (string) $first_feature['icon'];
        }

        return 'dashicons-star-filled';
    }

    protected function license_status(): array {
        $status = LicenseInfo::make()->force( true )->getStatus();
        $data   = is_array( $status['data'] ?? null ) ? $status['data'] : [];

        $expiry_raw  = (string) ( $status['expires_at'] ?? '' );
        $manage_url  = (string) ( $status['manage_url'] ?? '' );
        $upgrade_url = (string) ( $status['upgrade_url'] ?? '' );
        $plan_slug   = sanitize_key( (string) ( $status['plan'] ?? 'free' ) );

        $default_label = __( 'Free', 'ultraguard-security-suite' );
        if ( $status['is_pro'] ?? false ) {
            $default_label = (string) ( $data['plan_label'] ?? $data['plan_name'] ?? $data['tier_name'] ?? $data['license_type_label'] ?? __( 'Cloud', 'ultraguard-security-suite' ) );
        }
        $plan_label  = (string) ( $data['plan_label'] ?? $data['plan_name'] ?? $data['tier_name'] ?? $data['license_type_label'] ?? $default_label );

        return [
            'status'             => (string) ( $status['status'] ?? 'free' ),
            'plan'               => $plan_slug ?: 'free',
            'plan_label'         => $plan_label,
            'is_pro'             => (bool) ( $status['is_pro'] ?? false ),
            'is_valid'           => (bool) ( $status['is_valid'] ?? false ),
            'license_key'        => (string) ( $status['license_key'] ?? '' ),
            'license_key_masked' => (string) ( $status['key_masked'] ?? $data['key_masked'] ?? $status['license_key'] ?? '' ),
            'email'              => (string) ( $status['email'] ?? '' ),
            'expires_at'         => $expiry_raw,
            'expires_label'      => $this->format_date_value( $expiry_raw ),
            'manage_url'         => $manage_url ?: UpgradeManager::billing_portal_url(),
            'upgrade_url'        => $upgrade_url ?: UpgradeManager::external_upgrade_url(),
            'data'               => $data,
            'update_delay'       => (int) ( $status['update_delay'] ?? LicenseInfo::FREE_UPDATE_DELAY ),
        ];
    }

    protected function feature_modules(): array {
        $manager = $this->plugin->modules->get_module_manager();
        if ( ! $manager ) {
            return [];
        }

        $exclude = [ 'dashboard', 'settings', 'db_tables', 'onboarding', 'login_protect', 'upgrade_manager' ];
        $modules = [];

        foreach ( $manager->get_all_modules() as $id => $module ) {
            if ( in_array( $id, $exclude, true ) ) {
                continue;
            }

            $modules[ $id ] = $module;
        }

        uasort( $modules, static function ( array $left, array $right ): int {
            $left_group  = (string) ( $left['group'] ?? '' );
            $right_group = (string) ( $right['group'] ?? '' );

            if ( $left_group === $right_group ) {
                return strcasecmp( (string) ( $left['name'] ?? $left['id'] ?? '' ), (string) ( $right['name'] ?? $right['id'] ?? '' ) );
            }

            return strcasecmp( $left_group, $right_group );
        } );

        return $modules;
    }

    protected function free_locked_modules(): array {
        return array_filter( $this->feature_modules(), static function ( array $module ): bool {
            return ( $module['license_required'] ?? 'free' ) === 'pro';
        } );
    }

    protected function current_plan_modules(): array {
        $status = $this->license_status();

        return array_filter( $this->feature_modules(), static function ( array $module ) use ( $status ): bool {
            return 'free' === ( $module['license_required'] ?? 'free' ) || $status['is_pro'];
        } );
    }

    protected function build_module_rows( bool $only_pro = false ): array {
        $rows = [];

        foreach ( $this->feature_modules() as $module ) {
            $required = (string) ( $module['license_required'] ?? 'free' );
            if ( $only_pro && 'pro' !== $required ) {
                continue;
            }

            $rows[] = [
                'module'      => esc_html( (string) ( $module['name'] ?? $module['id'] ?? '' ) ),
                'group'       => esc_html( (string) ( $module['group'] ?? 'General' ) ),
                'license'     => [
                    'content' => [
                        'type'       => 'badge',
                        'content'    => 'pro' === $required ? __( 'Licensed', 'ultraguard-security-suite' ) : __( 'Free', 'ultraguard-security-suite' ),
                        'badge_type' => 'pro' === $required ? 'info' : 'secondary',
                    ],
                    'class'   => 'ultraguard-license-plan-cell',
                ],
                'description' => esc_html( (string) ( $module['description'] ?? '' ) ),
                'status'      => [
                    'content' => [
                        'type'       => 'badge',
                        'content'    => ! empty( $module['license_ok'] ) ? __( 'Available', 'ultraguard-security-suite' ) : __( 'License Required', 'ultraguard-security-suite' ),
                        'badge_type' => ! empty( $module['license_ok'] ) ? 'success' : 'warning',
                    ],
                    'class'   => ! empty( $module['license_ok'] )
                        ? 'ultraguard-license-access-cell ultraguard-license-access-cell--available'
                        : 'ultraguard-license-access-cell ultraguard-license-access-cell--locked',
                ],
            ];
        }

        return $rows;
    }

    protected function status_badge( array $status ): array {
        if ( $status['is_pro'] && $status['is_valid'] ) {
            return [
                /* translators: %s: string */
                'text'       => sprintf( __( '%s Active', 'ultraguard-security-suite' ), $status['plan_label'] ),
                'badge_type' => 'success',
            ];
        }

        if ( ! empty( $status['license_key'] ) && ! $status['is_valid'] ) {
            return [
                'text'       => __( 'License Needs Attention', 'ultraguard-security-suite' ),
                'badge_type' => 'warning',
            ];
        }

        return [
            'text'       => __( 'Free Mode', 'ultraguard-security-suite' ),
            'badge_type' => 'info',
        ];
    }

    protected function plan_overview_rows( array $status ): array {
        $rows = [
            [ 'item' => __( 'Plan', 'ultraguard-security-suite' ), 'value' => esc_html( $status['plan_label'] ) ],
            [ 'item' => __( 'Status', 'ultraguard-security-suite' ), 'value' => esc_html( ucfirst( $status['status'] ?: 'free' ) ) ],
            [ 'item' => __( 'License Key', 'ultraguard-security-suite' ), 'value' => esc_html( $status['license_key_masked'] ?: __( 'Not activated', 'ultraguard-security-suite' ) ) ],
            [ 'item' => __( 'Account Email', 'ultraguard-security-suite' ), 'value' => esc_html( $status['email'] ?: __( 'Not set', 'ultraguard-security-suite' ) ) ],
        ];

        if ( '' !== $status['expires_label'] ) {
            $rows[] = [ 'item' => __( 'Expires', 'ultraguard-security-suite' ), 'value' => esc_html( $status['expires_label'] ) ];
        }

        if ( isset( $status['data']['sites_used'] ) || isset( $status['data']['site_limit'] ) ) {
            $rows[] = [
                'item'  => __( 'Sites', 'ultraguard-security-suite' ),
                'value' => esc_html(
                    sprintf(
                        '%s / %s',
                        (string) ( $status['data']['sites_used'] ?? $status['data']['site_count'] ?? 0 ),
                        (string) ( $status['data']['site_limit'] ?? $status['data']['sites_allowed'] ?? '∞' )
                    )
                ),
            ];
        }

        return $rows;
    }

    protected function current_plan_key( array $status ): string {
        $plan = sanitize_key( (string) ( $status['plan'] ?? 'free' ) );

        if ( in_array( $plan, [ 'agency', 'agency_pro', 'agency-plan', 'agency_plan' ], true ) ) {
            return 'agency';
        }

        if ( $status['is_pro'] ) {
            return 'pro';
        }

        return 'free';
    }

    protected function build_plan_cards( array $status ): array {
        $current_plan = $this->current_plan_key( $status );
        $cloud_count = count( $this->free_locked_modules() );

        $plans = [
            'free' => [
                'title'    => __( 'Free', 'ultraguard-security-suite' ),
                'price'    => __( '$0', 'ultraguard-security-suite' ),
                'subtitle' => __( 'Full local security protection at no cost. All core security modules run on your server.', 'ultraguard-security-suite' ),
                'features' => [
                    __( 'Core firewall, login protection, audit logging, and malware defense', 'ultraguard-security-suite' ),
                    __( 'File integrity scanning, vulnerability scanning, database malware checks', 'ultraguard-security-suite' ),
                    __( 'Notifications, compliance reports, and more — all running locally', 'ultraguard-security-suite' ),
                    __( 'Everything you need for solid baseline security on one site', 'ultraguard-security-suite' ),
                ],
                'class'    => 'info',
            ],
            'cloud' => [
                'title'    => __( 'Cloud', 'ultraguard-security-suite' ),
                'price'    => __( '$149 / year', 'ultraguard-security-suite' ),
                'subtitle' => __( 'Connect to UltraGuard Cloud for hosted scanning, monitoring, and response services.', 'ultraguard-security-suite' ),
                'features' => [
                    __( 'Real-time threat intelligence updates — no delay', 'ultraguard-security-suite' ),
                    __( 'IP reputation lookups from abuse databases', 'ultraguard-security-suite' ),
                    __( 'Uptime and SSL monitoring with alerts', 'ultraguard-security-suite' ),
                    __( 'Hosted compliance reports and extended scan history', 'ultraguard-security-suite' ),
                ],
                'class'    => 'success',
                'badge'    => __( 'Add Cloud Services', 'ultraguard-security-suite' ),
            ],
        ];

        $items = [];

        foreach ( $plans as $plan_key => $plan ) {
            $list_items = [];

            foreach ( $plan['features'] as $feature ) {
                $list_items[] = [
                    'icon' => 'dashicons-yes-alt',
                    'text' => $feature,
                ];
            }

            $card_data = [
                [
                    'type'       => 'alert-box',
                    'alert_type' => $current_plan === $plan_key ? 'success' : 'info',
                    'title'      => $plan['price'],
                    'message'    => $plan['subtitle'],
                ],
                [
                    'type'  => 'list',
                    'items' => $list_items,
                ],
            ];

            if ( ! empty( $plan['badge'] ) ) {
                array_unshift(
                    $card_data,
                    [
                        'type'       => 'alert-box',
                        'alert_type' => 'info',
                        'title'      => (string) $plan['badge'],
                        'message'    => __( 'Add hosted services to your existing free protection.', 'ultraguard-security-suite' ),
                    ]
                );
            }

            $items[] = [
                'span'       => 6,
                'responsive' => [ 'lg' => 12 ],
                'component'  => [
                    'type'  => 'card',
                    'title' => $plan['title'],
                    'icon'  => 'dashicons-awards',
                    'class' => 'ultraguard-plan-card-' . $plan['class'],
                    'data'  => $card_data,
                ],
            ];
        }

        return $items;
    }

    protected function build_status_card( array $status ): array {
        $plan_key = $this->current_plan_key( $status );

        $message = __( 'You are using Free local protection. All core security modules are available on your server.', 'ultraguard-security-suite' );
        $type    = 'info';

        if ( 'pro' === $plan_key && $status['is_valid'] ) {
            $message = __( 'Your UltraGuard Cloud plan is active. This site has access to both free local modules and hosted cloud services.', 'ultraguard-security-suite' );
            $type    = 'success';
        } elseif ( 'agency' === $plan_key && $status['is_valid'] ) {
            $message = __( 'Your Agency plan is active. You can use all UltraGuard features across multiple sites.', 'ultraguard-security-suite' );
            $type    = 'success';
        } elseif ( ! empty( $status['license_key'] ) && ! $status['is_valid'] ) {
            $message = __( 'A license key is stored but needs attention. Refresh or reconnect to restore cloud services.', 'ultraguard-security-suite' );
            $type    = 'warning';
        }

        return [
            'type'  => 'card',
            'title' => __( 'Current Status', 'ultraguard-security-suite' ),
            'icon'  => 'dashicons-admin-network',
            'data'  => [
                [
                    'type'       => 'alert-box',
                    'alert_type' => $type,
                    'title'      => $this->status_badge( $status )['text'],
                    'message'    => $message,
                ],
                [
                    'type'       => 'data-table',
                    'id'         => 'ultraguard-upgrade-license-status',
                    'columns'    => [
                        'item'  => [ 'title' => __( 'Item', 'ultraguard-security-suite' ) ],
                        'value' => [ 'title' => __( 'Value', 'ultraguard-security-suite' ) ],
                    ],
                    'data'       => $this->plan_overview_rows( $status ),
                    'searchable' => false,
                    'pagination' => [ 'enabled' => false ],
                ],
            ],
        ];
    }

    protected function build_next_step_card( array $status ): array {
        $plan_key      = $this->current_plan_key( $status );
        $primary_label = __( 'Add Cloud Services', 'ultraguard-security-suite' );
        $message       = __( 'You already have full local protection. Connect to UltraGuard Cloud for hosted services like real-time threat intel, IP reputation lookups, uptime monitoring, and compliance reports.', 'ultraguard-security-suite' );
        $buttons       = [
            $this->create_url_button( $primary_label, $status['upgrade_url'], 'primary', 'dashicons-cloud' ),
            $this->create_url_button( __( 'Activate License Key', 'ultraguard-security-suite' ), $this->get_page_url( 'upgrade-manager-free' ), 'secondary', 'dashicons-admin-network' ),
        ];

        if ( 'pro' === $plan_key && $status['is_valid'] ) {
            $message = __( 'Your Cloud plan is active. You have access to both free local modules and hosted cloud services.', 'ultraguard-security-suite' );
            $buttons = array_values( array_filter( [
                $status['manage_url'] ? $this->create_url_button( __( 'Manage Billing', 'ultraguard-security-suite' ), $status['manage_url'], 'secondary', 'dashicons-admin-links' ) : null,
            ] ) );
        } elseif ( 'agency' === $plan_key && $status['is_valid'] ) {
            $message = __( 'Your Agency plan is active. You have full access to all UltraGuard features across up to 20 sites.', 'ultraguard-security-suite' );
            $buttons = array_values( array_filter( [
                $status['manage_url'] ? $this->create_url_button( __( 'Billing Portal', 'ultraguard-security-suite' ), $status['manage_url'], 'primary', 'dashicons-admin-links' ) : null,
                $this->create_url_button( __( 'View Details', 'ultraguard-security-suite' ), $this->get_page_url( 'upgrade-manager-paid' ), 'secondary', 'dashicons-visibility' ),
            ] ) );
        }

        return [
            'type'  => 'card',
            'title' => __( 'Next Steps', 'ultraguard-security-suite' ),
            'icon'  => 'dashicons-arrow-right-alt',
            'data'  => [
                [
                    'type'       => 'alert-box',
                    'alert_type' => 'info',
                    'title'      => __( 'Enhance with Cloud Services', 'ultraguard-security-suite' ),
                    'message'    => $message,
                ],
                [
                    'type'  => 'list',
                    'items' => [
                        [
                            'icon' => 'dashicons-yes-alt',
                            'text' => __( 'Free gives you local security tools — firewall, scans, reports, notifications.', 'ultraguard-security-suite' ),
                        ],
                        [
                            'icon' => 'dashicons-yes-alt',
                            'text' => __( 'Cloud adds hosted services — real-time intel, uptime monitoring, compliance reports.', 'ultraguard-security-suite' ),
                        ],
                        [
                            'icon' => 'dashicons-yes-alt',
                            'text' => __( 'You can activate a cloud plan anytime without losing your configured settings.', 'ultraguard-security-suite' ),
                        ],
                    ],
                ],
            ],
            'footer' => [
                'type'      => 'button-group',
                'alignment' => 'left',
                'buttons'   => $buttons,
            ],
        ];
    }

    protected function build_module_compare_rows(): array {
        $status = $this->license_status();
        $rows   = [];

        foreach ( $this->feature_modules() as $module ) {
            $required = (string) ( $module['license_required'] ?? 'free' );
            $included = ! empty( $module['license_ok'] );

            $rows[] = [
                'module'      => esc_html( (string) ( $module['name'] ?? $module['id'] ?? '' ) ),
                'group'       => esc_html( (string) ( $module['group'] ?? 'General' ) ),
                'free'        => [
                    'content' => [
                        'type'       => 'badge',
                        'content'    => 'pro' === $required ? __( 'Local', 'ultraguard-security-suite' ) : __( 'Included', 'ultraguard-security-suite' ),
                        'badge_type' => 'pro' === $required ? 'info' : 'success',
                    ],
                    'class'   => 'ultraguard-license-plan-cell',
                ],
                'cloud'       => [
                    'content' => [
                        'type'       => 'badge',
                        'content'    => 'pro' === $required ? __( 'Hosted', 'ultraguard-security-suite' ) : __( 'Included', 'ultraguard-security-suite' ),
                        'badge_type' => 'pro' === $required ? 'warning' : 'success',
                    ],
                    'class'   => 'ultraguard-license-plan-cell',
                ],
                'description' => esc_html( (string) ( $module['description'] ?? '' ) ),
                'access'      => [
                    'content' => [
                        'type'       => 'badge',
                        'content'    => $included ? __( 'Available', 'ultraguard-security-suite' ) : ( $status['is_pro'] ? __( 'Needs Attention', 'ultraguard-security-suite' ) : __( 'Available (Free)', 'ultraguard-security-suite' ) ),
                        'badge_type' => $included ? 'success' : ( $status['is_pro'] ? 'warning' : 'info' ),
                    ],
                    'class'   => $included
                        ? 'ultraguard-license-access-cell ultraguard-license-access-cell--available'
                        : 'ultraguard-license-access-cell ultraguard-license-access-cell--locked',
                ],
            ];
        }

        return $rows;
    }

    protected function build_full_feature_rows( array $status ): array {
        $features = UpgradeManager::features();
        $plan_key = $this->current_plan_key( $status );
        $is_valid = $status['is_valid'] ?? false;
        $is_pro   = $status['is_pro'] ?? false;
        $rows     = [];

        foreach ( $features as $feature_key => $feature ) {
            $plans       = $this->feature_plan_keys( $feature );
            $has_free    = in_array( 'free', $plans, true );
            $has_cloud   = in_array( 'cloud', $plans, true );
            $module_id   = (string) ( $feature['module'] ?? 'general' );
            $module_meta = $this->feature_modules();
            $module_name = isset( $module_meta[ $module_id ]['name'] )
                ? (string) $module_meta[ $module_id ]['name']
                : ucwords( str_replace( '_', ' ', $module_id ) );

            $feature_label = (string) ( $feature['label'] ?? $feature_key );
            $headline      = (string) ( $feature['headline'] ?? '' );

            $availability_text = '';
            $availability_type = 'info';
            if ( $has_free && $has_cloud ) {
                $availability_text = __( 'Free & Cloud', 'ultraguard-security-suite' );
                $availability_type = 'info';
            } elseif ( $has_free ) {
                $availability_text = __( 'Free', 'ultraguard-security-suite' );
                $availability_type = 'success';
            } else {
                $availability_text = __( 'Cloud Only', 'ultraguard-security-suite' );
                $availability_type = 'warning';
            }

            $update_delay_text = '—';
            if ( $has_cloud && ! $has_free ) {
                $update_delay_text = __( 'Real-time', 'ultraguard-security-suite' );
            } elseif ( $has_free ) {
                $update_delay_text = sprintf(
                    /* translators: %d: number of days */
                    _n( '%d day delay', '%d days delay', $status['update_delay'] ?? 1, 'ultraguard-security-suite' ),
                    $status['update_delay'] ?? 1
                );
            }

            $access_text = '';
            $access_type = 'info';
            if ( $has_free && 'free' === $plan_key ) {
                $access_text = __( 'Available (Free)', 'ultraguard-security-suite' );
                $access_type = 'success';
            } elseif ( $has_cloud && in_array( $plan_key, [ 'pro', 'agency' ], true ) && $is_valid ) {
                $access_text = __( 'Available (Cloud)', 'ultraguard-security-suite' );
                $access_type = 'success';
            } elseif ( $has_cloud && ( empty( $plan_key ) || 'free' === $plan_key ) ) {
                $access_text = __( 'Cloud Required', 'ultraguard-security-suite' );
                $access_type = 'warning';
            } elseif ( $has_free && in_array( $plan_key, [ 'pro', 'agency' ], true ) && $is_valid ) {
                $access_text = __( 'Included', 'ultraguard-security-suite' );
                $access_type = 'success';
            } elseif ( ! $is_valid && ! empty( $status['license_key'] ) ) {
                $access_text = __( 'Needs Attention', 'ultraguard-security-suite' );
                $access_type = 'warning';
            } else {
                $access_text = __( 'Available', 'ultraguard-security-suite' );
                $access_type = 'info';
            }

            $rows[] = [
                'feature'      => esc_html( $feature_label ),
                'module'       => esc_html( $module_name ),
                'availability' => [
                    'content'    => $availability_text,
                    'badge_type' => $availability_type,
                ],
                'update_delay' => esc_html( $update_delay_text ),
                'access'       => [
                    'content'    => $access_text,
                    'badge_type' => $access_type,
                ],
            ];
        }

        return $rows;
    }

    protected function build_feature_sections( array $status ): array {
        return [];
    }

    protected function format_date_value( string $value ): string {
        if ( '' === trim( $value ) ) {
            return '';
        }

        $timestamp = strtotime( $value );
        if ( false === $timestamp ) {
            return $value;
        }

        return wp_date(
            (string) get_option( 'date_format', 'Y-m-d' ) . ' ' . (string) get_option( 'time_format', 'g:i a' ),
            $timestamp
        );
    }

    protected function benefit_cards( array $modules, string $button_text ): array {
        $items = [];
        $count = 0;

        foreach ( $modules as $module ) {
            $items[] = [
                'span'       => 4,
                'responsive' => [ 'md' => 6, 'sm' => 12 ],
                'component'  => [
                    'type'  => 'card',
                    'title' => esc_html( (string) ( $module['name'] ?? $module['id'] ?? '' ) ),
                    'icon'  => (string) ( $module['icon'] ?? 'dashicons-awards' ),
                    'data'  => [
                        [
                            'type'       => 'alert-box',
                            'alert_type' => 'info',
                            'title'      => esc_html( (string) ( $module['group'] ?? __( 'Feature', 'ultraguard-security-suite' ) ) ),
                            'message'    => esc_html( (string) ( $module['description'] ?? '' ) ),
                        ],
                        [
                            'type'    => 'button-group',
                            'buttons' => [
                                $this->create_url_button( $button_text, $this->license_status()['upgrade_url'], 'primary', 'dashicons-external' ),
                            ],
                        ],
                    ],
                ],
            ];
            $count++;
            if ( $count >= 6 ) {
                break;
            }
        }

        return $items;
    }

    protected function agency_upsell_cards(): array {
        $cards = [
            [
                'title'       => __( 'Protect Up To 20 Sites', 'ultraguard-security-suite' ),
                'icon'        => 'dashicons-admin-multisite',
                'headline'    => __( 'Turn one proven Pro setup into a portfolio-wide security standard.', 'ultraguard-security-suite' ),
                'description' => __( 'Agency expands the same UltraGuard Cloud stack you already trust on this site across up to 20 installs, so you do not need to buy and track separate subscriptions one by one.', 'ultraguard-security-suite' ),
                'benefits'    => [
                    __( 'One subscription for client sites, staging stacks, or managed portfolios', 'ultraguard-security-suite' ),
                    __( 'Simpler renewals and easier entitlement management', 'ultraguard-security-suite' ),
                    __( 'Ideal when you maintain multiple WordPress environments', 'ultraguard-security-suite' ),
                ],
            ],
            [
                'title'       => __( 'Standardize Every Rollout', 'ultraguard-security-suite' ),
                'icon'        => 'dashicons-shield-alt',
                'headline'    => __( 'Keep the same cloud-backed protection baseline everywhere you deploy.', 'ultraguard-security-suite' ),
                'description' => __( 'Agency helps teams repeat the same hardened UltraGuard playbook across stores, marketing sites, client projects, and multisite estates without feature compromises.', 'ultraguard-security-suite' ),
                'benefits'    => [
                    __( 'Use the same advanced scanning, monitoring, and response workflow on every site', 'ultraguard-security-suite' ),
                    __( 'Reduce missed modules and inconsistent client security setups', 'ultraguard-security-suite' ),
                    __( 'Scale faster when onboarding new installs', 'ultraguard-security-suite' ),
                ],
            ],
            [
                'title'       => __( 'Grow Without Reworking Licensing', 'ultraguard-security-suite' ),
                'icon'        => 'dashicons-chart-line',
                'headline'    => __( 'Upgrade once now instead of re-solving licensing every time you add another site.', 'ultraguard-security-suite' ),
                'description' => __( 'If you are already seeing value from UltraGuard Cloud, Agency gives you room to add more protected installs immediately while keeping the same hosted experience for every project you manage.', 'ultraguard-security-suite' ),
                'benefits'    => [
                    __( 'Support new client launches without waiting on another purchase decision', 'ultraguard-security-suite' ),
                    __( 'Keep Agency ready for incident response across multiple properties', 'ultraguard-security-suite' ),
                    __( 'A cleaner path for freelancers, agencies, and hosting teams', 'ultraguard-security-suite' ),
                ],
            ],
        ];

        $items = [];

        foreach ( $cards as $card ) {
            $benefits = [];

            foreach ( $card['benefits'] as $benefit ) {
                $benefits[] = [
                    'icon' => 'dashicons-yes-alt',
                    'text' => $benefit,
                ];
            }

            $items[] = [
                'span'       => 4,
                'responsive' => [ 'md' => 6, 'sm' => 12 ],
                'component'  => [
                    'type'   => 'card',
                    'title'  => $card['title'],
                    'icon'   => $card['icon'],
                    'data'   => [
                        [
                            'type'       => 'alert-box',
                            'alert_type' => 'info',
                            'title'      => $card['headline'],
                            'message'    => $card['description'],
                        ],
                        [
                            'type'  => 'list',
                            'items' => $benefits,
                        ],
                    ],
                    'footer' => [
                        'type'      => 'button-group',
                        'alignment' => 'left',
                        'buttons'   => [
                            $this->create_url_button( __( 'Upgrade To Agency', 'ultraguard-security-suite' ), $this->license_status()['upgrade_url'], 'primary', 'dashicons-chart-line' ),
                        ],
                    ],
                ],
            ];
        }

        return $items;
    }

    protected function agency_upsell_summary_card(): array {
        return [
            'type'  => 'card',
            'title' => __( 'Why Move From Pro To Agency', 'ultraguard-security-suite' ),
            'icon'  => 'dashicons-groups',
            'data'  => [
                [
                    'type'       => 'alert-box',
                    'alert_type' => 'info',
                    'title'      => __( 'Agency keeps the cloud stack you already use and scales the subscription around it.', 'ultraguard-security-suite' ),
                    'message'    => __( 'This is the right next step when UltraGuard is working well on one site and you want the same advanced coverage across more projects, clients, or managed WordPress properties.', 'ultraguard-security-suite' ),
                ],
                [
                    'type'  => 'list',
                    'items' => [
                        [
                            'icon' => 'dashicons-yes-alt',
                            'text' => __( 'Cover up to 20 sites under one plan.', 'ultraguard-security-suite' ),
                        ],
                        [
                            'icon' => 'dashicons-yes-alt',
                            'text' => __( 'Keep the same Pro-grade modules and operational workflow everywhere.', 'ultraguard-security-suite' ),
                        ],
                        [
                            'icon' => 'dashicons-yes-alt',
                            'text' => __( 'Reduce per-site purchasing friction when your portfolio grows.', 'ultraguard-security-suite' ),
                        ],
                    ],
                ],
            ],
            'footer' => [
                'type'      => 'button-group',
                'alignment' => 'left',
                'buttons'   => [
                    $this->create_url_button( __( 'See Agency Pricing', 'ultraguard-security-suite' ), $this->license_status()['upgrade_url'], 'primary', 'dashicons-external' ),
                ],
            ],
        ];
    }
}
