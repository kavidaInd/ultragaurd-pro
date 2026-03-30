<?php
/**
 * AntivirusSettings — Scanner settings page.
 *
 * Tabs:
 *   Scanning       — scan targets, depth, file types, auto-quarantine
 *   Schedule       — scheduled scan frequency and next-run info
 *   Notifications  — email alerts per event type
 *   Integrations   — API keys, signature counts, signature updates
 *
 * @package UltraguardPro\modules\antivirus\pages
 */

namespace UltraguardPro\modules\antivirus\pages;

use UltraguardPro\Plugin;
use UltraguardPro\modules\antivirus\AntivirusEngine;
use UltraguardPro\modules\core\BasePage;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class AntivirusSettings extends BasePage {

    public function __construct( Plugin $plugin ) {
        parent::__construct( $plugin );
        $this->ajax_nonce_action = 'ultraguard_admin_nonce';
    }

    public function get_scheme( $context ): array {
        $s         = fn( string $k, $d = '' ) => $this->get_setting( $k, $d );
        $nonce     = $this->create_nonce( 'ultraguard_admin_nonce' );
        $sig_t     = $this->plugin->modules->get_db_tables()->get_table( 'malware_signatures' );
        $sig_count = $sig_t  ? $sig_t->count( [ 'is_active' => 1 ] ) : 0;
        $last_seed = get_option( 'ultraguard_antivirus_signatures_seeded', 0 );
        $next_cron = wp_next_scheduled( 'ultraguard_antivirus_scheduled_scan' );

        $last_seed_str = $last_seed
            ? get_date_from_gmt( gmdate( 'Y-m-d H:i:s', (int) $last_seed ), 'Y-m-d H:i:s' )
            : __( 'Never', 'ultraguard-pro' );

        $next_cron_str = $next_cron
            ? get_date_from_gmt( gmdate( 'Y-m-d H:i:s', $next_cron ), 'Y-m-d H:i:s' )
            : __( 'Not scheduled', 'ultraguard-pro' );

        $is_enabled = (bool) $s( 'antivirus_enabled', true );
        $internal_allowlist = array_map(
            static fn( string $reason, string $path ): array => [
                'icon' => 'dashicons-shield-alt',
                'text' => sprintf( '%s — %s', $path, $reason ),
            ],
            AntivirusEngine::get_internal_allowlisted_files(),
            array_keys( AntivirusEngine::get_internal_allowlisted_files() )
        );

        return apply_filters( 'ultraguard_antivirus_settings_scheme', [
            'type'      => 'page',
            'id'        => 'ultraguard-scanner-settings',
            'page_slug' => 'scanner-settings',
            'class'     => 'ultraguard-scanner-settings-page ultraguard-page-no-sidebar',

            'header' => [
                'title'    => __( 'Antivirus Settings', 'ultraguard-pro' ),
                'subtitle' => __( 'Configure scanning behaviour, scheduling, notifications and integrations.', 'ultraguard-pro' ),
                'icon'     => 'dashicons-admin-settings',
                'badge'    => [
                    'text'       => $is_enabled ? __( 'Enabled', 'ultraguard-pro' ) : __( 'Disabled', 'ultraguard-pro' ),
                    'badge_type' => $is_enabled ? 'success' : 'secondary',
                ],
            ],

            'data' => [ [
                'type' => 'tabs',
                'id'   => 'antivirus-settings-tabs',
                'tabs' => [

                    // ── Tab 1: Scanning ──────────────────────────────────
                    [
                        'id'    => 'scanning',
                        'title' => __( 'Scanning', 'ultraguard-pro' ),
                        'icon'  => 'dashicons-admin-settings',
                        'data'  => [ [
                            'type'    => 'grid',
                            'columns' => 12,
                            'gap'     => '20px',
                            'items'   => [
                                [ 'span' => 12, 'component' => [
                                    'type'  => 'card',
                                    'title' => __( 'General', 'ultraguard-pro' ),
                                    'icon'  => 'dashicons-admin-settings',
                                    'data'  => [
                                        [ 'type' => 'toggle',   'name' => 'antivirus_enabled',          'label' => __( 'Enable Antivirus Module',     'ultraguard-pro' ), 'description' => __( 'Master switch for the entire antivirus system.',           'ultraguard-pro' ), 'default' => $is_enabled ],
                                        [ 'type' => 'toggle',   'name' => 'antivirus_scan_php',          'label' => __( 'Scan PHP Files',              'ultraguard-pro' ), 'description' => __( 'Inspect PHP files for malicious code and web shells.',     'ultraguard-pro' ), 'default' => (bool) $s( 'antivirus_scan_php',   true ) ],
                                        [ 'type' => 'toggle',   'name' => 'antivirus_scan_js',           'label' => __( 'Scan JavaScript Files',       'ultraguard-pro' ), 'description' => __( 'Inspect JS for obfuscated code, miners and skimmers.',    'ultraguard-pro' ), 'default' => (bool) $s( 'antivirus_scan_js',    true ) ],
                                        [ 'type' => 'toggle',   'name' => 'antivirus_scan_html',         'label' => __( 'Scan HTML Files',             'ultraguard-pro' ), 'description' => __( 'Inspect HTML for iframe and script injections.',           'ultraguard-pro' ), 'default' => (bool) $s( 'antivirus_scan_html',  true ) ],
                                        [ 'type' => 'toggle',   'name' => 'antivirus_scan_uploads',      'label' => __( 'Scan Uploads Directory',      'ultraguard-pro' ), 'description' => __( 'Also scan wp-content/uploads for executables (slow).',     'ultraguard-pro' ), 'default' => (bool) $s( 'antivirus_scan_uploads', false ) ],
                                        [ 'type' => 'toggle',   'name' => 'antivirus_auto_quarantine',   'label' => __( 'Auto-Quarantine Critical',    'ultraguard-pro' ), 'description' => __( 'Automatically isolate files rated Critical after scan.',   'ultraguard-pro' ), 'default' => (bool) $s( 'antivirus_auto_quarantine', false ) ],
                                        [ 'type' => 'select',   'name' => 'antivirus_scan_depth',        'label' => __( 'Scan Depth',                  'ultraguard-pro' ),
                                          'options' => [
                                              'shallow' => __( 'Shallow — faster, plugins & themes root only', 'ultraguard-pro' ),
                                              'normal'  => __( 'Normal — recommended', 'ultraguard-pro' ),
                                              'deep'    => __( 'Deep — full recursive scan', 'ultraguard-pro' ),
                                          ],
                                          'default' => $s( 'antivirus_scan_depth', 'normal' ),
                                        ],
                                        [ 'type' => 'number',   'name' => 'antivirus_max_file_size_mb',  'label' => __( 'Max File Size to Scan (MB)', 'ultraguard-pro' ), 'min' => 1, 'max' => 100, 'description' => __( 'Files larger than this limit are skipped.', 'ultraguard-pro' ), 'default' => (int) $s( 'antivirus_max_file_size_mb', 10 ) ],
                                        [ 'type' => 'textarea', 'name' => 'antivirus_exclude_paths',     'label' => __( 'Excluded Paths',             'ultraguard-pro' ), 'rows' => 4, 'placeholder' => "wp-content/uploads\nwp-content/cache", 'description' => __( 'One path per line, relative to ABSPATH. These directories will be skipped. UltraGuard also auto-skips its own internal signature and cleaner files to prevent self-detection.', 'ultraguard-pro' ), 'default' => $s( 'antivirus_exclude_paths', '' ) ],
                                        [
                                            'type'       => 'alert-box',
                                            'alert_type' => 'info',
                                            'title'      => __( 'Automatic Internal Allowlist', 'ultraguard-pro' ),
                                            'message'    => __( 'UltraGuard automatically skips its own antivirus engine, signature seeder, and malware cleaner source files because they intentionally contain detection patterns and malicious-code references used by the scanner.', 'ultraguard-pro' ),
                                        ],
                                        [
                                            'type'  => 'list',
                                            'items' => $internal_allowlist,
                                        ],
                                    ],
                                ] ],
                            ],
                        ] ],
                    ],

                    // ── Tab 2: Schedule ──────────────────────────────────
                    [
                        'id'    => 'schedule',
                        'title' => __( 'Schedule', 'ultraguard-pro' ),
                        'icon'  => 'dashicons-clock',
                        'data'  => [ [
                            'type'    => 'grid',
                            'columns' => 12,
                            'gap'     => '20px',
                            'items'   => [
                                [ 'span' => 12, 'component' => [
                                    'type'  => 'card',
                                    'title' => __( 'Scheduled Scanning', 'ultraguard-pro' ),
                                    'icon'  => 'dashicons-clock',
                                    'data'  => [
                                        [ 'type' => 'toggle', 'name' => 'antivirus_scheduled_scan',  'label' => __( 'Enable Scheduled Scans', 'ultraguard-pro' ), 'description' => __( 'Automatically run scans at the configured interval.', 'ultraguard-pro' ), 'default' => (bool) $s( 'antivirus_scheduled_scan', true ) ],
                                        [ 'type' => 'select', 'name' => 'antivirus_scan_frequency',  'label' => __( 'Scan Frequency',         'ultraguard-pro' ),
                                          'options' => [
                                              'daily'       => __( 'Daily',       'ultraguard-pro' ),
                                              'twicedaily'  => __( 'Twice Daily', 'ultraguard-pro' ),
                                              'weekly'      => __( 'Weekly',      'ultraguard-pro' ),
                                          ],
                                          'default' => $s( 'antivirus_scan_frequency', 'daily' ),
                                        ],
                                        [
                                            'type'    => 'paragraph',
                                            'content' => sprintf(
                                                /* translators: Placeholder values are inserted into this string. */
                                                __( 'Next scheduled scan: %s', 'ultraguard-pro' ),
                                                '<strong>' . esc_html( $next_cron_str ) . '</strong>'
                                            ),
                                        ],
                                    ],
                                ] ],
                            ],
                        ] ],
                    ],

                    // ── Tab 3: Notifications ─────────────────────────────
                    [
                        'id'    => 'notifications',
                        'title' => __( 'Notifications', 'ultraguard-pro' ),
                        'icon'  => 'dashicons-email',
                        'data'  => [ [
                            'type'    => 'grid',
                            'columns' => 12,
                            'gap'     => '20px',
                            'items'   => [
                                [ 'span' => 12, 'component' => [
                                    'type'  => 'card',
                                    'title' => __( 'Email Notifications', 'ultraguard-pro' ),
                                    'icon'  => 'dashicons-email',
                                    'data'  => [
                                        [ 'type' => 'toggle', 'name' => 'antivirus_notify_on_threat',        'label' => __( 'Email on Threat Detected',       'ultraguard-pro' ), 'description' => __( 'Send an email alert when a scan finds malware.',         'ultraguard-pro' ), 'default' => (bool) $s( 'antivirus_notify_on_threat', true ) ],
                                        [ 'type' => 'toggle', 'name' => 'antivirus_notify_on_quarantine',    'label' => __( 'Email on File Quarantined',       'ultraguard-pro' ), 'description' => __( 'Send an email when a file is moved to quarantine.',     'ultraguard-pro' ), 'default' => (bool) $s( 'antivirus_notify_on_quarantine', true ) ],
                                        [ 'type' => 'toggle', 'name' => 'antivirus_notify_on_vulnerability', 'label' => __( 'Email on Critical Vulnerability', 'ultraguard-pro' ), 'description' => __( 'Send an email when a critical CVE is discovered.',       'ultraguard-pro' ), 'default' => (bool) $s( 'antivirus_notify_on_vulnerability', true ) ],
                                        [ 'type' => 'text',   'name' => 'antivirus_notify_email',            'label' => __( 'Alert Email Address',            'ultraguard-pro' ), 'placeholder' => get_option( 'admin_email' ), 'description' => __( 'Leave blank to use the site admin email.', 'ultraguard-pro' ), 'default' => $s( 'antivirus_notify_email', '' ) ],
                                    ],
                                ] ],
                            ],
                        ] ],
                    ],

                    // ── Tab 4: Integrations ──────────────────────────────
                    [
                        'id'    => 'integrations',
                        'title' => __( 'Integrations', 'ultraguard-pro' ),
                        'icon'  => 'dashicons-admin-network',
                        'data'  => [ [
                            'type'    => 'grid',
                            'columns' => 12,
                            'gap'     => '20px',
                            'items'   => [
                                [ 'span' => 12, 'component' => [
                                    'type'  => 'card',
                                    'title' => __( 'Integrations & Signatures', 'ultraguard-pro' ),
                                    'icon'  => 'dashicons-admin-network',
                                    'data'  => [
                                        [ 'type' => 'text', 'name' => 'antivirus_wpvulndb_api_key',
                                          'label'       => __( 'WPVulnDB / WPScan API Key', 'ultraguard-pro' ),
                                          'placeholder' => __( 'Optional — for live CVE data', 'ultraguard-pro' ),
                                          'description' => __( 'Get a free key at wpvulndb.com. Enables real-time vulnerability data for plugins and themes.', 'ultraguard-pro' ),
                                          'default'     => $s( 'antivirus_wpvulndb_api_key', '' ),
                                        ],
                                        [
                                            'type'    => 'paragraph',
                                            'content' => sprintf(
                                                /* translators: Placeholder values are inserted into this string. */
                                                __( 'Active signatures: <strong>%1$d</strong> &nbsp;·&nbsp; Last updated: <strong>%2$s</strong>', 'ultraguard-pro' ),
                                                $sig_count,
                                                esc_html( $last_seed_str )
                                            ),
                                        ],
                                    ],
                                    'footer' => [
                                        'type'      => 'button-group',
                                        'alignment' => 'left',
                                        'buttons'   => [
                                            $this->create_ajax_button(
                                                __( 'Update Signatures Now', 'ultraguard-pro' ),
                                                'ultraguard_antivirus_update_signatures',
                                                [ 'nonce' => $nonce ],
                                                'secondary',
                                                'dashicons-update'
                                            ),
                                        ],
                                    ],
                                ] ],
                            ],
                        ] ],
                    ],

                ],
            ] ],

            'form' => [
                'enable' => true,
                'id'     => 'antivirus-settings-form',
                'ajax'   => true,
                'action' => 'ultraguard_save_antivirus_settings',
                'nonce'  => $nonce,
                'submit' => [
                    'text'         => __( 'Save Settings', 'ultraguard-pro' ),
                    'button_style' => 'primary',
                ],
            ],

        ], $context );
    }
}
