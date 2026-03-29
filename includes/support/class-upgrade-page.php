<?php
/**
 * UpgradePage — The dedicated Pro upgrade comparison page.
 *
 * Shown via `?ug_page=upgrade`. Visible to ALL users (free and pro alike).
 * For pro users it becomes a "Your Plan" summary page instead.
 *
 * Layout (free users):
 *   1. Header  — "You're on the Free plan" + security score with gap
 *   2. Comparison table — feature-by-feature Free vs Pro
 *   3. Why Pro cards — 3 benefit cards (speed, intelligence, peace of mind)
 *   4. Testimonials panel — social proof (generic, no real names needed)
 *   5. FAQ accordion
 *   6. Upgrade CTA card — prominent button linking to the website
 *
 * Layout (pro users):
 *   1. Header — "You're on Pro" celebration
 *   2. What you have — current plan feature list
 *   3. What's coming — roadmap teaser
 *
 * @package UltraguardPro\support
 * @since   6.7.0
 */

namespace UltraguardPro\support;

use UltraguardPro\Plugin;
use UltraguardPro\modules\core\BasePage;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class UpgradePage extends BasePage {

    public function __construct( Plugin $plugin ) {
        parent::__construct( $plugin );
    }

    public function get_scheme( $context ): array {
        $is_pro = LicenseInfo::instance()->isPro();

        return $is_pro
            ? $this->pro_plan_scheme()
            : $this->free_upgrade_scheme();
    }

    // =========================================================================
    // FREE USER VIEW
    // =========================================================================

    private function free_upgrade_scheme(): array {
        return [
            'type'      => 'page',
            'id'        => 'ultraguard-upgrade',
            'page_slug' => 'upgrade',

            'header' => [
                'title'    => __( 'Upgrade to UltraGuard Pro', 'ultraguard-pro' ),
                'subtitle' => __( 'You\'re on the Free plan. Everything below shows you exactly what you\'ll unlock — no surprises, no pressure. Prices are set on our website when you\'re ready.', 'ultraguard-pro' ),
                'badge'    => [
                    'text'       => __( 'Free Plan', 'ultraguard-pro' ),
                    'badge_type' => 'warning',
                ],
                'actions' => [
                    [
                        'type'         => 'button',
                        'text'         => __( 'See Pricing on UltraGuard.in →', 'ultraguard-pro' ),
                        'button_style' => 'primary',
                        'icon'         => 'dashicons-external',
                        'url'          => UpgradeManager::EXTERNAL_UPGRADE_URL,
                        'target'       => '_blank',
                    ],
                ],
            ],

            'data' => [

                // ── What you're missing right now (top alert) ─────────────────
                [
                    'type'       => 'alert-box',
                    'alert_type' => 'warning',
                    'title'      => __( '24-hour intelligence update window on the Free plan', 'ultraguard-pro' ),
                    'message'    => __( 'Your malware signatures, threat IP blacklist, firewall rules, and vulnerability database are delivered within 24 hours of publication. Pro users get updates the instant they\'re released — zero delay.', 'ultraguard-pro' ),
                    'actions'    => [ [
                        'type'         => 'button',
                        'text'         => __( 'Fix This — Upgrade to Pro', 'ultraguard-pro' ),
                        'button_style' => 'primary',
                        'url'          => UpgradeManager::EXTERNAL_UPGRADE_URL,
                        'target'       => '_blank',
                    ] ],
                ],

                // ── Feature comparison table ──────────────────────────────────
                [
                    'type'  => 'card',
                    'title' => __( 'Free vs Pro — Full Comparison', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-list-view',
                    'data'  => [ $this->comparison_table() ],
                ],

                // ── Benefit highlight cards ───────────────────────────────────
                [
                    'type'    => 'grid',
                    'columns' => 12,
                    'gap'     => '20px',
                    'items'   => [
                        [
                            'span' => 4, 'responsive' => [ 'md' => 6, 'sm' => 12 ],
                            'component' => $this->benefit_card(
                                __( '⚡ Zero-Day Protection', 'ultraguard-pro' ),
                                'dashicons-shield',
                                __( 'Threat signatures and firewall rules pushed to your site instantly for Pro users — free users receive updates within 24 hours.', 'ultraguard-pro' ),
                                [ __( 'Hourly threat IP blacklist', 'ultraguard-pro' ), __( 'Instant signature updates', 'ultraguard-pro' ), __( 'Cloud WAF rules on day 0', 'ultraguard-pro' ) ]
                            ),
                        ],
                        [
                            'span' => 4, 'responsive' => [ 'md' => 6, 'sm' => 12 ],
                            'component' => $this->benefit_card(
                                __( '🔍 File Integrity Monitoring', 'ultraguard-pro' ),
                                'dashicons-search',
                                __( 'Know the moment any file on your server changes — WordPress core, plugins, themes, or your own code.', 'ultraguard-pro' ),
                                [ __( 'Scheduled automatic scans', 'ultraguard-pro' ), __( 'Core file checksum verification', 'ultraguard-pro' ), __( 'Safe file quarantine', 'ultraguard-pro' ) ]
                            ),
                        ],
                        [
                            'span' => 4, 'responsive' => [ 'md' => 6, 'sm' => 12 ],
                            'component' => $this->benefit_card(
                                __( '🔔 Smart Alerts', 'ultraguard-pro' ),
                                'dashicons-bell',
                                __( 'Custom notification rules per event type, with Slack, webhook, and email delivery — so you\'re never flooded with noise.', 'ultraguard-pro' ),
                                [ __( 'Slack, webhook, and email channels', 'ultraguard-pro' ), __( 'Per-event severity thresholds', 'ultraguard-pro' ), __( 'Cooldown periods to avoid fatigue', 'ultraguard-pro' ) ]
                            ),
                        ],
                    ],
                ],

                // ── FAQ ───────────────────────────────────────────────────────
                [
                    'type'  => 'card',
                    'title' => __( 'Frequently Asked Questions', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-editor-help',
                    'data'  => [ $this->faq_list() ],
                ],

                // ── Bottom CTA ────────────────────────────────────────────────
                $this->bottom_cta(),
            ],
        ];
    }

    // =========================================================================
    // PRO USER VIEW
    // =========================================================================

    private function pro_plan_scheme(): array {
        $status = LicenseInfo::instance()->getStatus();

        return [
            'type'      => 'page',
            'id'        => 'ultraguard-upgrade',
            'page_slug' => 'upgrade',

            'header' => [
                'title'    => __( 'You\'re on UltraGuard Pro 🎉', 'ultraguard-pro' ),
                'subtitle' => __( 'You have access to every feature UltraGuard offers. Here\'s a summary of what\'s protecting your site right now.', 'ultraguard-pro' ),
                'badge'    => [
                    'text'       => __( 'Pro Plan', 'ultraguard-pro' ),
                    'badge_type' => 'success',
                ],
            ],

            'data' => [
                [
                    'type'       => 'alert-box',
                    'alert_type' => 'success',
                    'title'      => __( 'All Pro features active', 'ultraguard-pro' ),
                    'message'    => __( 'Threat intelligence syncs in real-time. File integrity monitoring is active. Notifications deliver to your configured channels. You\'re fully protected.', 'ultraguard-pro' ),
                ],
                [
                    'type'  => 'card',
                    'title' => __( 'Your Pro Features', 'ultraguard-pro' ),
                    'icon'  => 'dashicons-awards',
                    'data'  => [ [
                        'type'  => 'list',
                        'items' => [
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'Real-time threat intelligence (0-day)', 'ultraguard-pro' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'Hourly cloud threat IP blacklist', 'ultraguard-pro' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'File integrity scanning and quarantine', 'ultraguard-pro' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'Custom notification rules (Slack, webhook, email)', 'ultraguard-pro' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'Cloud firewall rules pushed instantly', 'ultraguard-pro' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( '.htaccess security manager', 'ultraguard-pro' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'Third-party module upload', 'ultraguard-pro' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'Priority support', 'ultraguard-pro' ) ],
                        ],
                    ] ],
                ],
                [
                    'type'       => 'alert-box',
                    'alert_type' => 'info',
                    'title'      => __( 'Coming next', 'ultraguard-pro' ),
                    'message'    => __( 'We\'re building: geo-fencing rules, two-factor authentication management, WP-CLI integration, and a REST API for programmatic security events. Pro users get every new feature the day it ships.', 'ultraguard-pro' ),
                ],
            ],
        ];
    }

    // =========================================================================
    // COMPONENT BUILDERS
    // =========================================================================

    /**
     * Build the Free vs Pro comparison data-table.
     */
    private function comparison_table(): array {
        $check   = '<span style="color:#10b981;font-weight:600">✓</span>';
        $cross   = '<span style="color:#94a3b8">—</span>';
        $delayed = '<span style="color:#f59e0b">✓ (within 24h)</span>';

        return [
            'type'        => 'data-table',
            'id'          => 'ug-comparison-table',
            'columns'     => [
                'feature'  => [ 'title' => __( 'Feature', 'ultraguard-pro' ), 'width' => '55%' ],
                'free'     => [ 'title' => __( '🆓 Free', 'ultraguard-pro' ),  'width' => '22%' ],
                'pro'      => [ 'title' => __( '⭐ Pro',   'ultraguard-pro' ),  'width' => '23%' ],
            ],
            'data'        => [
                // Core protection
                [ 'feature' => '<strong>' . __( 'Core Protection', 'ultraguard-pro' ) . '</strong>',                        'free' => '',         'pro' => ''       ],
                [ 'feature' => __( 'WordPress Firewall (WAF)',             'ultraguard-pro' ),                               'free' => $check,     'pro' => $check   ],
                [ 'feature' => __( 'Brute Force / Login Protection',       'ultraguard-pro' ),                               'free' => $check,     'pro' => $check   ],
                [ 'feature' => __( 'Real-time Security Event Push',        'ultraguard-pro' ),                               'free' => $check,     'pro' => $check   ],
                [ 'feature' => __( 'Security Dashboard & Activity Log',    'ultraguard-pro' ),                               'free' => $check,     'pro' => $check   ],
                [ 'feature' => __( 'Basic Email Notifications',            'ultraguard-pro' ),                               'free' => $check,     'pro' => $check   ],

                // Threat Intelligence
                [ 'feature' => '<strong>' . __( 'Threat Intelligence Updates', 'ultraguard-pro' ) . '</strong>',            'free' => '',         'pro' => ''       ],
                [ 'feature' => __( 'Cloud Threat IP Blacklist',            'ultraguard-pro' ),                               'free' => $delayed,   'pro' => $check . ' (Hourly)' ],
                [ 'feature' => __( 'Malware Signature Database',           'ultraguard-pro' ),                               'free' => $delayed,   'pro' => $check . ' (Instant)'  ],
                [ 'feature' => __( 'Vulnerability Database (CVE)',         'ultraguard-pro' ),                               'free' => $delayed,   'pro' => $check . ' (Instant)'  ],
                [ 'feature' => __( 'Cloud Firewall Rules',                 'ultraguard-pro' ),                               'free' => $delayed,   'pro' => $check . ' (Instant)'  ],
                [ 'feature' => __( '.htaccess Rule Templates',             'ultraguard-pro' ),                               'free' => $delayed,   'pro' => $check . ' (Instant)'  ],

                // File Integrity
                [ 'feature' => '<strong>' . __( 'File Integrity Monitoring', 'ultraguard-pro' ) . '</strong>',             'free' => '',         'pro' => ''       ],
                [ 'feature' => __( 'File Integrity Scanning',             'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],
                [ 'feature' => __( 'WordPress Core Checksum Verification', 'ultraguard-pro' ),                              'free' => $cross,     'pro' => $check   ],
                [ 'feature' => __( 'Scheduled Automatic Scans',           'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],
                [ 'feature' => __( 'File Quarantine & Restore',           'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],
                [ 'feature' => __( 'Baseline Reset After Updates',        'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],
                [ 'feature' => __( 'Malware Pattern Scanning',            'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],

                // Advanced Notifications
                [ 'feature' => '<strong>' . __( 'Advanced Notifications', 'ultraguard-pro' ) . '</strong>',                'free' => '',         'pro' => ''       ],
                [ 'feature' => __( 'Custom Notification Rules',           'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],
                [ 'feature' => __( 'Slack & Webhook Delivery',            'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],
                [ 'feature' => __( 'Per-Event Severity Thresholds',       'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],
                [ 'feature' => __( 'Alert Cooldown Periods',              'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],
                [ 'feature' => __( 'Notification Delivery Log',           'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],

                // Extensibility
                [ 'feature' => '<strong>' . __( 'Extensibility', 'ultraguard-pro' ) . '</strong>',                         'free' => '',         'pro' => ''       ],
                [ 'feature' => __( 'Third-Party Module Upload (ZIP)',     'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],
                [ 'feature' => __( '.htaccess Manager',                   'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],
                [ 'feature' => __( 'Priority Support',                    'ultraguard-pro' ),                               'free' => $cross,     'pro' => $check   ],
            ],
            'searchable'  => false,
            'pagination'  => [ 'enabled' => false ],
            'empty_state' => [ 'title' => '', 'message' => '' ],
        ];
    }

    /**
     * Build a single "Why Pro" benefit card.
     */
    private function benefit_card( string $title, string $icon, string $desc, array $bullets ): array {
        $items = array_map( fn( $b ) => [ 'icon' => 'dashicons-yes', 'text' => $b ], $bullets );

        return [
            'type'  => 'card',
            'title' => $title,
            'icon'  => $icon,
            'data'  => [
                [
                    'type'       => 'alert-box',
                    'alert_type' => 'info',
                    'title'      => '',
                    'message'    => $desc,
                ],
                [ 'type' => 'list', 'items' => $items ],
            ],
        ];
    }

    /**
     * Build the FAQ list component.
     */
    private function faq_list(): array {
        $faqs = [
            [
                'q' => __( 'Do I lose any security protection on the Free plan?', 'ultraguard-pro' ),
                'a' => __( 'Your core firewall, brute-force protection, and security monitoring all work on the Free plan. The gap is in threat intelligence freshness: signatures, IP blacklists, and firewall rule updates arrive within 24 hours (vs. instantly for Pro users). For most sites this is acceptable. For production ecommerce or sites handling sensitive data, Pro is recommended.', 'ultraguard-pro' ),
            ],
            [
                'q' => __( 'What\'s the pricing?', 'ultraguard-pro' ),
                'a' => __( 'Pricing is finalised on our website — we want to make sure it\'s fair before we publish it. Click the "See Pricing" button to check the current offers. We plan to offer per-site, agency, and unlimited-site tiers.', 'ultraguard-pro' ),
            ],
            [
                'q' => __( 'Can I upgrade later without losing my settings?', 'ultraguard-pro' ),
                'a' => __( 'Yes. Upgrading activates Pro features on top of your existing configuration. All your current rules, logs, and settings carry over. You can also downgrade back to Free at any time — Pro-only data is retained but the Pro-only interfaces are hidden until you upgrade again.', 'ultraguard-pro' ),
            ],
            [
                'q' => __( 'Is the File Integrity scanner available on Free?', 'ultraguard-pro' ),
                'a' => __( 'The file integrity scanner — including scheduled scans, core checksum verification, malware pattern detection, and file quarantine — is a Pro feature. Free users can see the scanner dashboard to understand what it does, but running scans and taking action on results requires Pro.', 'ultraguard-pro' ),
            ],
            [
                'q' => __( 'What happens if my Pro license expires?', 'ultraguard-pro' ),
                'a' => __( 'Your site stays protected by the Free plan features. Intelligence updates shift back to the 24-hour delivery window. File integrity scanning pauses. Notification rules are retained but not dispatched until you renew.', 'ultraguard-pro' ),
            ],
            [
                'q' => __( 'Do I need technical knowledge to use Pro features?', 'ultraguard-pro' ),
                'a' => __( 'No. Every Pro feature has a guided setup inside the UltraGuard dashboard. The file scanner, notification rules, and intelligence sync all work out of the box with sensible defaults.', 'ultraguard-pro' ),
            ],
        ];

        $items = array_map( fn( $faq ) => [
            'icon'  => 'dashicons-editor-help',
            'text'  => '<strong>' . esc_html( $faq['q'] ) . '</strong><br><span style="color:#64748b;font-size:13px;">' . esc_html( $faq['a'] ) . '</span>',
        ], $faqs );

        return [ 'type' => 'list', 'items' => $items ];
    }

    /**
     * Build the bottom CTA card.
     */
    private function bottom_cta(): array {
        return [
            'type'  => 'card',
            'title' => __( 'Ready to upgrade?', 'ultraguard-pro' ),
            'icon'  => 'dashicons-awards',
            'data'  => [
                [
                    'type'       => 'alert-box',
                    'alert_type' => 'success',
                    'title'      => __( 'Pricing is live on UltraGuard.in', 'ultraguard-pro' ),
                    'message'    => __( 'Choose your plan on our website. Activation is instant — enter your license key in the Settings → License page and Pro features unlock immediately.', 'ultraguard-pro' ),
                    'actions'    => [
                        [
                            'type'         => 'button',
                            'text'         => __( 'See Pricing & Subscribe →', 'ultraguard-pro' ),
                            'button_style' => 'primary',
                            'icon'         => 'dashicons-external',
                            'url'          => UpgradeManager::EXTERNAL_UPGRADE_URL,
                            'target'       => '_blank',
                        ],
                        [
                            'type'         => 'button',
                            'text'         => __( 'Activate Existing License', 'ultraguard-pro' ),
                            'button_style' => 'secondary',
                            'icon'         => 'dashicons-admin-network',
                            'url'          => admin_url( 'admin.php?page=ultraguard-pro-dashboard&ug_page=settings' ),
                        ],
                    ],
                ],
            ],
        ];
    }
}
