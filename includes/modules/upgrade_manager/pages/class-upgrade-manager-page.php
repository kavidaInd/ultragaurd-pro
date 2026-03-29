<?php

namespace UltraguardPro\modules\upgrade_manager\pages;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\modules\core\BasePage;
use UltraguardPro\support\LicenseInfo;
use UltraguardPro\support\UpgradeManager;

abstract class UpgradeManagerPage extends BasePage {

    protected function license_status(): array {
        $status = LicenseInfo::make()->force( true )->getStatus();
        $data   = is_array( $status['data'] ?? null ) ? $status['data'] : [];

        $expiry_raw  = (string) ( $status['expires_at'] ?? '' );
        $manage_url  = (string) ( $status['manage_url'] ?? '' );
        $upgrade_url = (string) ( $status['upgrade_url'] ?? '' );
        $plan_slug   = sanitize_key( (string) ( $status['plan'] ?? 'free' ) );
        $plan_label  = (string) ( $data['plan_label'] ?? $data['plan_name'] ?? $data['tier_name'] ?? $data['license_type_label'] ?? ucwords( str_replace( '_', ' ', $plan_slug ?: 'free' ) ) );

        return [
            'status'        => (string) ( $status['status'] ?? 'free' ),
            'plan'          => $plan_slug ?: 'free',
            'plan_label'    => $plan_label ?: __( 'Free', 'ultraguard-pro' ),
            'is_pro'        => (bool) ( $status['is_pro'] ?? false ),
            'is_valid'      => (bool) ( $status['is_valid'] ?? false ),
            'license_key'   => (string) ( $status['license_key'] ?? '' ),
            'email'         => (string) ( $status['email'] ?? '' ),
            'expires_at'    => $expiry_raw,
            'expires_label' => $this->format_date_value( $expiry_raw ),
            'manage_url'    => $manage_url ?: (string) $this->settings->get_option( 'upgrade_manager_billing_portal_url', '' ),
            'upgrade_url'   => $upgrade_url ?: (string) $this->settings->get_option( 'upgrade_manager_external_upgrade_url', UpgradeManager::EXTERNAL_UPGRADE_URL ),
            'data'          => $data,
            'update_delay'  => (int) ( $status['update_delay'] ?? LicenseInfo::FREE_UPDATE_DELAY ),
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
                'license'     => 'pro' === $required ? __( 'Pro', 'ultraguard-pro' ) : __( 'Free', 'ultraguard-pro' ),
                'description' => esc_html( (string) ( $module['description'] ?? '' ) ),
                'status'      => ! empty( $module['license_ok'] ) ? __( 'Available', 'ultraguard-pro' ) : __( 'Upgrade Required', 'ultraguard-pro' ),
            ];
        }

        return $rows;
    }

    protected function status_badge( array $status ): array {
        if ( $status['is_pro'] && $status['is_valid'] ) {
            return [
                'text'       => sprintf( __( '%s Active', 'ultraguard-pro' ), $status['plan_label'] ),
                'badge_type' => 'success',
            ];
        }

        if ( ! empty( $status['license_key'] ) && ! $status['is_valid'] ) {
            return [
                'text'       => __( 'Attention Needed', 'ultraguard-pro' ),
                'badge_type' => 'warning',
            ];
        }

        return [
            'text'       => __( 'Free Plan', 'ultraguard-pro' ),
            'badge_type' => 'warning',
        ];
    }

    protected function plan_overview_rows( array $status ): array {
        $rows = [
            [ 'item' => __( 'Plan', 'ultraguard-pro' ), 'value' => esc_html( $status['plan_label'] ) ],
            [ 'item' => __( 'Status', 'ultraguard-pro' ), 'value' => esc_html( ucfirst( $status['status'] ?: 'free' ) ) ],
            [ 'item' => __( 'License Key', 'ultraguard-pro' ), 'value' => esc_html( $status['license_key'] ?: __( 'Not activated', 'ultraguard-pro' ) ) ],
            [ 'item' => __( 'Account Email', 'ultraguard-pro' ), 'value' => esc_html( $status['email'] ?: __( 'Not set', 'ultraguard-pro' ) ) ],
        ];

        if ( '' !== $status['expires_label'] ) {
            $rows[] = [ 'item' => __( 'Expires', 'ultraguard-pro' ), 'value' => esc_html( $status['expires_label'] ) ];
        }

        if ( isset( $status['data']['sites_used'] ) || isset( $status['data']['site_limit'] ) ) {
            $rows[] = [
                'item'  => __( 'Sites', 'ultraguard-pro' ),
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
                            'title'      => esc_html( (string) ( $module['group'] ?? __( 'Feature', 'ultraguard-pro' ) ) ),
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
}
