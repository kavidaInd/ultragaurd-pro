<?php
/**
 * HtaccessSettings — .htaccess settings subpage.
 *
 * Tabs:
 *   Editor    — syntax highlighting, line numbers, validation, change tracking
 *   Backups   — auto-backup, backup-before-save, retention count
 *   File Info — live status list and file management actions
 *
 * @package UltraguardPro\modules\htaccess\pages
 */

namespace UltraguardPro\modules\htaccess\pages;

use UltraguardPro\Plugin;
use UltraguardPro\modules\core\BasePage;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class HtaccessSettings extends BasePage {

    public function __construct( Plugin $plugin ) {
        parent::__construct( $plugin );
    }

    public function get_scheme( $context ): array {
        $s     = fn( $k, $d = '' ) => $this->get_setting( $k, $d );
        $nonce = $this->create_nonce( 'ultraguard_admin_nonce' );
        $path  = ABSPATH . '.htaccess';

        return apply_filters( 'ultraguard_htaccess_settings_scheme', [
            'type'      => 'page',
            'id'        => 'ultraguard-htaccess-settings',
            'page_slug' => 'htaccess-settings',
            'class'     => 'ultraguard-htaccess-settings-page',

            'header' => [
                'title'    => __( '.htaccess Settings', 'ultraguard-pro' ),
                'subtitle' => __( 'Configure .htaccess editor behaviour, backup preferences and file management', 'ultraguard-pro' ),
                'badge'    => [
                    'text'       => file_exists( $path ) ? __( 'File Found', 'ultraguard-pro' ) : __( 'File Missing', 'ultraguard-pro' ),
                    'badge_type' => file_exists( $path ) ? 'success' : 'danger',
                ],
                'actions' => [
                    $this->create_ajax_button( __( 'Test .htaccess',   'ultraguard-pro' ), 'ultraguard_test_htaccess',  [], 'secondary', 'dashicons-yes'        ),
                    $this->create_ajax_button( __( 'View File',         'ultraguard-pro' ), 'ultraguard_view_htaccess',  [], 'secondary', 'dashicons-visibility' ),
                    $this->create_ajax_button( __( 'Reset to Default', 'ultraguard-pro' ), 'ultraguard_reset_htaccess', [], 'danger',    'dashicons-undo',       __( 'Reset .htaccess to WordPress default? A backup will be created first.', 'ultraguard-pro' ) ),
                ],
            ],

            'data' => [ [
                'type' => 'tabs',
                'id'   => 'htaccess-settings-tabs',
                'tabs' => [

                    // ── Tab 1: Editor ────────────────────────────────────
                    [
                        'id'    => 'editor',
                        'title' => __( 'Editor', 'ultraguard-pro' ),
                        'icon'  => 'dashicons-editor-code',
                        'data'  => [ [
                            'type'    => 'grid',
                            'columns' => 12,
                            'gap'     => '20px',
                            'items'   => [
                                [ 'span' => 12, 'component' => [
                                    'type'  => 'card',
                                    'title' => __( 'Editor Settings', 'ultraguard-pro' ),
                                    'icon'  => 'dashicons-editor-code',
                                    'data'  => [
                                        [ 'type' => 'toggle', 'name' => 'htaccess_syntax_highlight', 'label' => __( 'Syntax Highlighting',  'ultraguard-pro' ), 'description' => __( 'Colour-code the .htaccess editor', 'ultraguard-pro' ),    'default' => $s( 'htaccess_syntax_highlight', true  ) ],
                                        [ 'type' => 'toggle', 'name' => 'htaccess_line_numbers',     'label' => __( 'Show Line Numbers',    'ultraguard-pro' ), 'description' => __( 'Display line numbers in the editor', 'ultraguard-pro' ),   'default' => $s( 'htaccess_line_numbers',     true  ) ],
                                        [ 'type' => 'toggle', 'name' => 'htaccess_validate_on_save', 'label' => __( 'Validate on Save',     'ultraguard-pro' ), 'description' => __( 'Run syntax check before writing file', 'ultraguard-pro' ), 'default' => $s( 'htaccess_validate_on_save', true  ) ],
                                        [ 'type' => 'toggle', 'name' => 'htaccess_track_changes',    'label' => __( 'Track Changes',        'ultraguard-pro' ), 'description' => __( 'Log every modification to the file', 'ultraguard-pro' ),   'default' => $s( 'htaccess_track_changes',    false ) ],
                                    ],
                                ] ],
                            ],
                        ] ],
                    ],

                    // ── Tab 2: Backups ───────────────────────────────────
                    [
                        'id'    => 'backups',
                        'title' => __( 'Backups', 'ultraguard-pro' ),
                        'icon'  => 'dashicons-backup',
                        'data'  => [ [
                            'type'    => 'grid',
                            'columns' => 12,
                            'gap'     => '20px',
                            'items'   => [
                                [ 'span' => 12, 'component' => [
                                    'type'  => 'card',
                                    'title' => __( 'Backup Settings', 'ultraguard-pro' ),
                                    'icon'  => 'dashicons-backup',
                                    'data'  => [
                                        [ 'type' => 'toggle', 'name' => 'htaccess_auto_backup',    'label' => __( 'Auto Backup',           'ultraguard-pro' ), 'description' => __( 'Create backup automatically on modification', 'ultraguard-pro' ), 'default' => $s( 'htaccess_auto_backup', true ) ],
                                        [ 'type' => 'toggle', 'name' => 'htaccess_backup_on_save', 'label' => __( 'Backup Before Save',    'ultraguard-pro' ), 'description' => __( 'Always backup before writing changes', 'ultraguard-pro' ),      'default' => $s( 'htaccess_backup_on_save', true ) ],
                                        [ 'type' => 'number', 'name' => 'htaccess_backup_keep',    'label' => __( 'Backups to Keep',       'ultraguard-pro' ), 'min' => 1, 'max' => 100, 'description' => __( 'Maximum number of backup files to retain', 'ultraguard-pro' ), 'default' => $s( 'htaccess_backup_keep', 10 ) ],
                                    ],
                                ] ],
                            ],
                        ] ],
                    ],

                    // ── Tab 3: File Info ─────────────────────────────────
                    [
                        'id'    => 'file-info',
                        'title' => __( 'File Info', 'ultraguard-pro' ),
                        'icon'  => 'dashicons-media-code',
                        'data'  => [ [
                            'type'    => 'grid',
                            'columns' => 12,
                            'gap'     => '20px',
                            'items'   => [
                                [ 'span' => 12, 'component' => [
                                    'type'  => 'card',
                                    'title' => __( 'File Management', 'ultraguard-pro' ),
                                    'icon'  => 'dashicons-media-code',
                                    'data'  => [ [
                                        'type'  => 'list',
                                        'items' => [
                                            [ 'text' => __( 'File Path',       'ultraguard-pro' ), 'badge' => [ 'text' => ABSPATH . '.htaccess',                                                                                        'badge_type' => 'secondary' ] ],
                                            [ 'text' => __( 'File Exists',     'ultraguard-pro' ), 'badge' => [ 'text' => file_exists( $path )   ? __( 'Yes', 'ultraguard-pro' ) : __( 'No', 'ultraguard-pro' ),  'badge_type' => file_exists( $path )   ? 'success' : 'danger'   ] ],
                                            [ 'text' => __( 'Writable',        'ultraguard-pro' ), 'badge' => [ 'text' => /* phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- direct writability check for page diagnostics. */ is_writable( $path )   ? __( 'Yes', 'ultraguard-pro' ) : __( 'No', 'ultraguard-pro' ),  'badge_type' => is_writable( $path )   ? 'success' : 'warning'  ] ],
                                            [ 'text' => __( 'Apache Version',  'ultraguard-pro' ), 'badge' => [ 'text' => function_exists( 'apache_get_version' ) ? apache_get_version() : __( 'Unknown', 'ultraguard-pro' ),            'badge_type' => 'info'      ] ],
                                        ],
                                    ] ],
                                    'footer' => [
                                        'type'      => 'button-group',
                                        'alignment' => 'center',
                                        'buttons'   => [
                                            $this->create_ajax_button( __( 'Download .htaccess', 'ultraguard-pro' ), 'ultraguard_download_htaccess_backup', [], 'secondary', 'dashicons-download' ),
                                            $this->create_ajax_button( __( 'Restore Backup',     'ultraguard-pro' ), 'ultraguard_restore_htaccess_backup',  [], 'secondary', 'dashicons-undo',     __( 'Restore the most recent backup?', 'ultraguard-pro' ) ),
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
                'id'     => 'htaccess-settings-form',
                'ajax'   => true,
                'action' => 'ultraguard_save_htaccess_settings',
                'nonce'  => $nonce,
                'submit' => [ 'text' => __( 'Save Settings', 'ultraguard-pro' ), 'button_style' => 'primary' ],
            ],
        ], $context );
    }
}
