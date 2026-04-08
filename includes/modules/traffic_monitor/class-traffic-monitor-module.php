<?php

namespace UltraguardPro\modules\traffic_monitor;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\Plugin;
use UltraguardPro\modules\core\AbstractModule;
use UltraguardPro\modules\core\traits\SseChannelRegistration;

class TrafficMonitorModule extends AbstractModule {

    use SseChannelRegistration;

    public function __construct( Plugin $plugin ) {
        parent::__construct( $plugin );
        $this->plugin->settings->register_module_prefix( 'traffic_monitor_', 'traffic_monitor' );
    }

    public function get_id(): string {
        return 'traffic_monitor';
    }

    protected function requires_pro(): bool {
        return false;
    }

    public function boot(): void {
        $_db_tables = $this->plugin->modules->get_db_tables();
        if ( $_db_tables ) {
            $_db_tables->register_schema( new schema\TrafficMonitorSchema() );
        }

        if ( method_exists( $this->plugin->settings, 'register_settings_schema' ) ) {
            $this->plugin->settings->register_settings_schema( 'traffic_monitor', 'traffic_monitor_', [
                'traffic_monitor_enabled'              => [ 'type' => 'bool', 'default' => true ],
                'traffic_monitor_retention_days'       => [ 'type' => 'int', 'default' => 7 ],
                'traffic_monitor_ignore_logged_in'     => [ 'type' => 'bool', 'default' => true ],
                'traffic_monitor_skip_localhost'       => [ 'type' => 'bool', 'default' => true ],
                'traffic_monitor_auto_block_enabled'   => [ 'type' => 'bool', 'default' => false ],
                'traffic_monitor_auto_block_threshold' => [ 'type' => 'int', 'default' => 5 ],
                'traffic_monitor_auto_block_types'     => [ 'type' => 'array', 'default' => [ 'sqli', 'xss', 'scanner', 'brute_force' ] ],
                'traffic_monitor_ignore_user_agents'   => [ 'type' => 'textarea', 'default' => '' ],
                'traffic_monitor_ignore_uri_patterns'  => [ 'type' => 'textarea', 'default' => '' ],
            ] );
        }

        ( new ajax\TrafficMonitorAjax( $this->plugin ) )->register();

        add_action( 'init', [ $this, 'maybe_log_request' ], 1 );
        add_action( 'ultraguard_traffic_log_insert', [ $this, 'insert_traffic_log' ], 10, 1 );
        add_action( 'ultraguard_register_admin_pages', [ $this, 'register_pages' ], 65, 1 );
        ( new TrafficMonitorDashboardContributor( $this->plugin ) )->register();
        add_action( 'wp_loaded', [ $this, 'maybe_setup_schedule' ] );
        add_action( 'ultraguard_traffic_monitor_prune', [ $this, 'run_prune' ] );
        add_action( 'ultraguard_after_enqueue_assets', [ $this, 'enqueue_assets' ] );
        add_action( 'ultraguard_pro_register_sse_channels', [ $this, 'register_sse_channels' ] );

        do_action( 'ultraguard_pro/traffic_monitor/booted', $this );
    }

    /**
     * Register SSE channels for real-time traffic monitoring.
     * Called via 'ultraguard_pro_register_sse_channels' hook.
     */
    public function register_sse_channels(): void {
        $this->register_sse_channel( 'traffic_stats', function() {
            $table = $this->get_table( 'traffic_logs' );
            $stats = [
                'is_enabled'      => (bool) $this->option( 'traffic_monitor_enabled', true ),
                'requests_today' => 0,
                'blocked_today'  => 0,
            ];

            if ( $table ) {
                $today = gmdate( 'Y-m-d 00:00:00' );
                $stats['requests_today'] = (int) $table->count( [ 'created_at >=' => $today ] );
                $stats['blocked_today'] = (int) $table->count( [
                    'created_at >=' => $today,
                    'was_blocked'  => 1,
                ] );
            }

            return $stats;
        }, 15 );
    }

    public function maybe_log_request(): void {
        if ( ! $this->plugin || ! $this->plugin->settings->get_option( 'traffic_monitor_enabled', true ) ) {
            return;
        }

        $uri = sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) );
        if ( $uri ) {
            $extension = strtolower( pathinfo( parse_url( $uri, PHP_URL_PATH ), PATHINFO_EXTENSION ) );
            $static_extensions = [ 'css', 'js', 'jpg', 'jpeg', 'png', 'gif', 'ico', 'svg', 'woff', 'woff2', 'ttf', 'eot', 'otf', 'mp4', 'webm', 'pdf', 'zip', 'gz' ];
            if ( in_array( $extension, $static_extensions, true ) ) { return; }
        }

        ( new TrafficCaptureEngine( $this->plugin ) )->maybe_log_request();
    }

    public function insert_traffic_log( array $payload ): void {
        ( new TrafficCaptureEngine( $this->plugin ) )->insert_log( $payload );
    }

    public function register_pages( $admin ): void {
        $admin->register_page( [
            'id'              => 'traffic-monitor',
            'page_title'      => __( 'Live Traffic Monitor', 'ultraguard-security-suite' ),
            'menu_title'      => __( 'Traffic Monitor', 'ultraguard-security-suite' ),
            'capability'      => 'manage_options',
            'scheme_callback' => [ new pages\TrafficMonitorDashboard( $this->plugin ), 'get_scheme' ],
            'parent_id'       => '',
            'priority'        => 65,
            'group'           => 'Monitoring',
            'icon'            => 'dashicons-chart-area',
        ] );

        $admin->register_page( [
            'id'              => 'traffic-monitor-settings',
            'page_title'      => __( 'Traffic Monitor Settings', 'ultraguard-security-suite' ),
            'menu_title'      => __( 'Settings', 'ultraguard-security-suite' ),
            'capability'      => 'manage_options',
            'scheme_callback' => [ new pages\TrafficMonitorSettings( $this->plugin ), 'get_scheme' ],
            'parent_id'       => 'traffic-monitor',
            'priority'        => 66,
            'group'           => 'Monitoring',
            'icon'            => 'dashicons-admin-settings',
        ] );
    }

    public function maybe_setup_schedule(): void {
        if ( ! wp_next_scheduled( 'ultraguard_traffic_monitor_prune' ) ) {
            wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'ultraguard_traffic_monitor_prune' );
        }
    }

    public function run_prune(): void {
        ( new TrafficCaptureEngine( $this->plugin ) )->prune_old_logs();
    }

    public function enqueue_assets(): void {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin screen detection.
        $ug_page = sanitize_key( wp_unslash( $_GET['ug_page'] ?? ''  ) );
        if ( ! in_array( $ug_page, [ 'traffic-monitor', 'traffic-monitor-settings' ], true ) ) {
            return;
        }

        $module_url = plugin_dir_url( __FILE__ );
        $version    = defined( 'ULTRAGUARD_PRO_VERSION' ) ? ULTRAGUARD_PRO_VERSION : '1.0.0';

        wp_enqueue_style( 'ultraguard-traffic-monitor-page', $module_url . 'assets/css/traffic-monitor-page.css', [ 'ultraguard-admin-base', 'ultraguard-admin-components' ], $version );
        wp_enqueue_script( 'ultraguard-traffic-monitor-page', $module_url . 'assets/js/traffic-monitor-page.js', [ 'jquery', 'ultraguard-core', 'ultraguard-managers' ], $version, true );

        wp_localize_script( 'ultraguard-traffic-monitor-page', 'ultraguardTrafficMonitor', [
            'nonce'         => wp_create_nonce( 'ultraguard_admin_nonce' ),
            'ajaxUrl'       => self_admin_url( 'admin-ajax.php' ),
            'refreshEvery'  => 10000,
            'i18n'          => [
                'blocked'     => __( 'IP blocked.', 'ultraguard-security-suite' ),
                'whitelisted' => __( 'IP whitelisted.', 'ultraguard-security-suite' ),
            ],
        ] );
    }

}
