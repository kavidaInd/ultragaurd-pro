<?php
/**
 * NotificationsSettings — Notification configuration settings page.
 *
 * Tabs:
 *   General        — master switch, admin-login notification
 *   Email          — from address/name, default recipient
 *   Integrations   — webhook URL/format/secret, Slack incoming webhook
 *   Throttling     — digest mode, cooldown, max-per-hour
 *   Logs           — log enabled, retention period, retry-failed
 *
 * @package UltraguardPro\modules\notifications\pages
 */

namespace UltraguardPro\modules\notifications\pages;

use UltraguardPro\Plugin;
use UltraguardPro\modules\core\BasePage;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class NotificationsSettings extends BasePage {

    public function __construct( Plugin $plugin ) {
        parent::__construct( $plugin );
        $this->ajax_nonce_action = 'ultraguard_admin_nonce';
    }

    public function get_scheme( $context ): array {
        $s     = fn( string $k, $d = '' ) => $this->get_setting( $k, $d );
        $nonce = $this->create_nonce( 'ultraguard_admin_nonce' );

        $email_on   = (bool) $s( 'notifications_email_enabled',   true  );
        $webhook_on = (bool) $s( 'notifications_webhook_enabled', false );
        $slack_on   = (bool) $s( 'notifications_slack_enabled',   false );
        $any_on     = $email_on || $webhook_on || $slack_on;

        return apply_filters( 'ultraguard_notifications_settings_scheme', [
            'type'      => 'page',
            'id'        => 'ultraguard-notifications-settings',
            'page_slug' => 'notifications-settings',
            'class'     => 'ultraguard-notifications-settings-page',

            'header' => [
                'title'    => __( 'Notification Settings', 'ultraguard-pro' ),
                'subtitle' => __( 'Configure email, webhook and Slack delivery channels, throttling and log retention.', 'ultraguard-pro' ),
                'badge'    => [
                    'text'       => $any_on ? __( 'Channels Active', 'ultraguard-pro' ) : __( 'All Channels Off', 'ultraguard-pro' ),
                    'badge_type' => $any_on ? 'success' : 'secondary',
                ],
                'actions' => [
                    $this->create_ajax_button( __( 'Send Test Email', 'ultraguard-pro' ), 'ultraguard_notif_send_test',
                        [ 'channel' => 'email',   'recipient' => get_option( 'admin_email' ) ], 'secondary', 'dashicons-email-alt'  ),
                    $this->create_ajax_button( __( 'Test Webhook',    'ultraguard-pro' ), 'ultraguard_notif_send_test',
                        [ 'channel' => 'webhook', 'recipient' => $s( 'notifications_webhook_url', '' ) ], 'secondary', 'dashicons-admin-links' ),
                    $this->create_ajax_button( __( 'Test Slack',      'ultraguard-pro' ), 'ultraguard_notif_send_test',
                        [ 'channel' => 'slack',   'recipient' => $s( 'notifications_slack_webhook', '' ) ], 'secondary', 'dashicons-format-chat' ),
                ],
            ],

            'data' => [ [
                'type' => 'tabs',
                'id'   => 'notifications-settings-tabs',
                'tabs' => [

                    // ── Tab 1: General ───────────────────────────────────
                    [
                        'id'    => 'general',
                        'title' => __( 'General', 'ultraguard-pro' ),
                        'icon'  => 'dashicons-bell',
                        'data'  => [ [
                            'type'    => 'grid',
                            'columns' => 12,
                            'gap'     => '20px',
                            'items'   => [
                                [ 'span' => 12, 'component' => [
                                    'type'  => 'card',
                                    'title' => __( 'Global Settings', 'ultraguard-pro' ),
                                    'icon'  => 'dashicons-bell',
                                    'data'  => [
                                        [ 'type' => 'toggle', 'name' => 'notifications_enabled',        'label' => __( 'Enable Notifications',  'ultraguard-pro' ), 'description' => __( 'Master switch — turn off to silence all notifications.', 'ultraguard-pro' ), 'default' => (bool) $s( 'notifications_enabled', true ) ],
                                        [ 'type' => 'toggle', 'name' => 'notifications_notify_on_login', 'label' => __( 'Notify on Admin Login', 'ultraguard-pro' ), 'description' => __( 'Send an info-level notification when an admin logs in.',    'ultraguard-pro' ), 'default' => (bool) $s( 'notifications_notify_on_login', false ) ],
                                    ],
                                ] ],
                            ],
                        ] ],
                    ],

                    // ── Tab 2: Email ─────────────────────────────────────
                    [
                        'id'    => 'email',
                        'title' => __( 'Email', 'ultraguard-pro' ),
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
                                    'badge' => [ 'text' => $email_on ? __( 'Enabled', 'ultraguard-pro' ) : __( 'Disabled', 'ultraguard-pro' ), 'badge_type' => $email_on ? 'success' : 'secondary' ],
                                    'data'  => [
                                        [ 'type' => 'toggle', 'name' => 'notifications_email_enabled', 'label' => __( 'Enable Email Alerts',       'ultraguard-pro' ), 'default' => $email_on ],
                                        [ 'type' => 'text',   'name' => 'notifications_from_email',    'label' => __( 'From Email Address',         'ultraguard-pro' ), 'placeholder' => 'no-reply@' . preg_replace( '/^www\./i', '', (string) wp_parse_url( home_url(), PHP_URL_HOST ) ), 'description' => __( 'Notification emails should use a same-domain sender address.', 'ultraguard-pro' ), 'default' => $s( 'notifications_from_email'  ) ],
                                        [ 'type' => 'text',   'name' => 'notifications_from_name',     'label' => __( 'From Display Name',          'ultraguard-pro' ), 'placeholder' => get_bloginfo( 'name' ), 'description' => __( 'Display name shown in email clients for notification emails.', 'ultraguard-pro' ), 'default' => $s( 'notifications_from_name'   ) ],
                                        [ 'type' => 'text',   'name' => 'notifications_admin_email',   'label' => __( 'Default Alert Recipient',    'ultraguard-pro' ), 'placeholder' => get_option( 'admin_email' ),              'description' => __( 'Default recipient when a rule has no specific recipient.', 'ultraguard-pro' ), 'default' => $s( 'notifications_admin_email' ) ],
                                    ],
                                ] ],
                            ],
                        ] ],
                    ],

                    // ── Tab 3: Integrations ──────────────────────────────
                    [
                        'id'    => 'integrations',
                        'title' => __( 'Integrations', 'ultraguard-pro' ),
                        'icon'  => 'dashicons-admin-links',
                        'data'  => [ [
                            'type'    => 'grid',
                            'columns' => 12,
                            'gap'     => '20px',
                            'items'   => [
                                [ 'span' => 12, 'component' => [
                                    'type'  => 'card',
                                    'title' => __( 'Webhook & Slack', 'ultraguard-pro' ),
                                    'icon'  => 'dashicons-admin-links',
                                    'data'  => [
                                        [ 'type' => 'toggle', 'name' => 'notifications_webhook_enabled', 'label' => __( 'Enable Webhook Delivery',     'ultraguard-pro' ), 'default' => $webhook_on ],
                                        [ 'type' => 'text',   'name' => 'notifications_webhook_url',     'label' => __( 'Default Webhook URL',         'ultraguard-pro' ), 'placeholder' => 'https://your-endpoint.com/hook', 'default' => $s( 'notifications_webhook_url' ) ],
                                        [
                                            'type'    => 'select',
                                            'name'    => 'notifications_webhook_format',
                                            'label'   => __( 'Payload Format', 'ultraguard-pro' ),
                                            'options' => [ 'json' => 'JSON', 'slack' => 'Slack (Block Kit)', 'form' => 'Form Encoded' ],
                                            'default' => $s( 'notifications_webhook_format', 'json' ),
                                        ],
                                        [ 'type' => 'text',   'name' => 'notifications_webhook_secret',  'label' => __( 'Webhook Signing Secret',      'ultraguard-pro' ), 'placeholder' => __( 'Optional HMAC-SHA256 key', 'ultraguard-pro' ), 'description' => __( 'Adds X-UltraGuard-Signature header to all webhook POSTs.', 'ultraguard-pro' ), 'default' => $s( 'notifications_webhook_secret' ) ],
                                        [ 'type' => 'toggle', 'name' => 'notifications_slack_enabled',   'label' => __( 'Enable Slack Integration',    'ultraguard-pro' ), 'default' => $slack_on ],
                                        [ 'type' => 'text',   'name' => 'notifications_slack_webhook',   'label' => __( 'Slack Incoming Webhook URL',  'ultraguard-pro' ), 'placeholder' => 'https://hooks.slack.com/services/…', 'default' => $s( 'notifications_slack_webhook' ) ],
                                    ],
                                ] ],
                            ],
                        ] ],
                    ],

                    // ── Tab 4: Throttling ────────────────────────────────
                    [
                        'id'    => 'throttling',
                        'title' => __( 'Throttling', 'ultraguard-pro' ),
                        'icon'  => 'dashicons-clock',
                        'data'  => [ [
                            'type'    => 'grid',
                            'columns' => 12,
                            'gap'     => '20px',
                            'items'   => [
                                [ 'span' => 12, 'component' => [
                                    'type'  => 'card',
                                    'title' => __( 'Throttling & Digest', 'ultraguard-pro' ),
                                    'icon'  => 'dashicons-clock',
                                    'data'  => [
                                        [ 'type' => 'toggle', 'name' => 'notifications_digest_mode',      'label' => __( 'Digest Mode',              'ultraguard-pro' ), 'description' => __( 'Bundle non-critical notifications into periodic summaries.', 'ultraguard-pro' ), 'default' => (bool) $s( 'notifications_digest_mode', false ) ],
                                        [
                                            'type'    => 'select',
                                            'name'    => 'notifications_digest_frequency',
                                            'label'   => __( 'Digest Frequency', 'ultraguard-pro' ),
                                            'options' => [ 'hourly' => __( 'Hourly', 'ultraguard-pro' ), 'twicedaily' => __( 'Twice Daily', 'ultraguard-pro' ), 'daily' => __( 'Daily', 'ultraguard-pro' ), 'weekly' => __( 'Weekly', 'ultraguard-pro' ) ],
                                            'default' => $s( 'notifications_digest_frequency', 'daily' ),
                                        ],
                                        [ 'type' => 'number', 'name' => 'notifications_global_cooldown',  'label' => __( 'Global Cooldown (minutes)', 'ultraguard-pro' ), 'min' => 0, 'max' => 1440, 'description' => __( 'Minimum gap between same-type alerts (0 = off).', 'ultraguard-pro' ), 'default' => (int) $s( 'notifications_global_cooldown', 60 ) ],
                                        [ 'type' => 'number', 'name' => 'notifications_max_per_hour',     'label' => __( 'Max Alerts / Hour',         'ultraguard-pro' ), 'min' => 1, 'max' => 1000, 'description' => __( 'Rate limit — excess alerts are silently dropped.', 'ultraguard-pro' ), 'default' => (int) $s( 'notifications_max_per_hour', 50 ) ],
                                    ],
                                ] ],
                            ],
                        ] ],
                    ],

                    // ── Tab 5: Logs ──────────────────────────────────────
                    [
                        'id'    => 'logs',
                        'title' => __( 'Logs', 'ultraguard-pro' ),
                        'icon'  => 'dashicons-list-view',
                        'data'  => [ [
                            'type'    => 'grid',
                            'columns' => 12,
                            'gap'     => '20px',
                            'items'   => [
                                [ 'span' => 12, 'component' => [
                                    'type'  => 'card',
                                    'title' => __( 'Log & Retention', 'ultraguard-pro' ),
                                    'icon'  => 'dashicons-list-view',
                                    'data'  => [
                                        [ 'type' => 'toggle', 'name' => 'notifications_log_enabled',   'label' => __( 'Enable Notification Log',   'ultraguard-pro' ), 'description' => __( 'Store a record of every notification sent or failed.', 'ultraguard-pro' ), 'default' => (bool) $s( 'notifications_log_enabled',  true  ) ],
                                        [ 'type' => 'number', 'name' => 'notifications_log_retention', 'label' => __( 'Log Retention (days)',       'ultraguard-pro' ), 'min' => 1, 'max' => 365, 'description' => __( 'Automatically remove entries older than N days.', 'ultraguard-pro' ), 'default' => (int) $s( 'notifications_log_retention', 90   ) ],
                                        [ 'type' => 'toggle', 'name' => 'notifications_retry_failed',  'label' => __( 'Auto-Retry Failed (10 min)', 'ultraguard-pro' ), 'description' => __( 'Automatically retry failed notifications once after 10 minutes.', 'ultraguard-pro' ), 'default' => (bool) $s( 'notifications_retry_failed', true  ) ],
                                    ],
                                ] ],
                            ],
                        ] ],
                    ],

                ],
            ] ],

            'form' => [
                'enable'     => true,
                'id'         => 'notifications-settings-form',
                'ajax'       => true,
                'action'     => 'ultraguard_notif_save_settings',
                'nonce'      => $nonce,
                'submit'     => [
                    'text'         => __( 'Save Notification Settings', 'ultraguard-pro' ),
                    'button_style' => 'primary',
                ],
            ],
        ], $context );
    }
}
