<?php
/**
 * UpgradePage — The dedicated cloud-plan comparison page.
 *
 * Shown via `?ug_page=upgrade`. Visible to ALL users (free and pro alike).
 * For connected sites it becomes a "Your Plan" summary page instead.
 *
 * Layout (free users):
 *   1. Header  — local plan summary + security score with gap
 *   2. Comparison table — feature-by-feature local vs cloud plans
 *   3. Why upgrade cards — 3 benefit cards (speed, intelligence, peace of mind)
 *   4. Testimonials panel — social proof (generic, no real names needed)
 *   5. FAQ accordion
 *   6. Upgrade CTA card — prominent button linking to the website
 *
 * Layout (connected sites):
 *   1. Header — "You're on a cloud plan" celebration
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
                'title'    => __( 'Explore UltraGuard Cloud Plans', 'ultraguard-security-suite' ),
                'subtitle' => __( 'You\'re on the local plan. Everything below shows you exactly what hosted intelligence, automation, and saved history add on top of the protections already running on your site.', 'ultraguard-security-suite' ),
                'badge'    => [
                    'text'       => __( 'Local Plan', 'ultraguard-security-suite' ),
                    'badge_type' => 'warning',
                ],
                'actions' => [
                    [
                        'type'         => 'button',
                        'text'         => __( 'See Pricing on UltraGuard.in →', 'ultraguard-security-suite' ),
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
                    'title'      => __( '24-hour intelligence update window on the local plan', 'ultraguard-security-suite' ),
                    'message'    => __( 'Your malware signatures, threat IP blacklist, firewall rules, and vulnerability database are delivered within 24 hours of publication. Connected cloud plans receive the same feeds as soon as they are published.', 'ultraguard-security-suite' ),
                    'actions'    => [ [
                        'type'         => 'button',
                        'text'         => __( 'Explore Cloud Plans', 'ultraguard-security-suite' ),
                        'button_style' => 'primary',
                        'url'          => UpgradeManager::EXTERNAL_UPGRADE_URL,
                        'target'       => '_blank',
                    ] ],
                ],

                // ── Feature comparison table ──────────────────────────────────
                [
                    'type'  => 'card',
                    'title' => __( 'Local vs Cloud — Full Comparison', 'ultraguard-security-suite' ),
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
                                __( '⚡ Zero-Day Protection', 'ultraguard-security-suite' ),
                                'dashicons-shield',
                                __( 'Threat signatures and firewall rules are pushed to connected cloud sites as soon as they are published. Local-plan sites receive the same updates within 24 hours.', 'ultraguard-security-suite' ),
                                [ __( 'Hourly threat IP blacklist', 'ultraguard-security-suite' ), __( 'Instant signature updates', 'ultraguard-security-suite' ), __( 'Cloud WAF rules on day 0', 'ultraguard-security-suite' ) ]
                            ),
                        ],
                        [
                            'span' => 4, 'responsive' => [ 'md' => 6, 'sm' => 12 ],
                            'component' => $this->benefit_card(
                                __( '🔍 File Integrity Monitoring', 'ultraguard-security-suite' ),
                                'dashicons-search',
                                __( 'Add scheduled verification, hosted intelligence, and deeper validation on top of the local file checker that already runs in the plugin.', 'ultraguard-security-suite' ),
                                [ __( 'Scheduled automatic scans', 'ultraguard-security-suite' ), __( 'Core file checksum verification', 'ultraguard-security-suite' ), __( 'Faster cloud pattern freshness', 'ultraguard-security-suite' ) ]
                            ),
                        ],
                        [
                            'span' => 4, 'responsive' => [ 'md' => 6, 'sm' => 12 ],
                            'component' => $this->benefit_card(
                                __( '🔔 Smart Alerts', 'ultraguard-security-suite' ),
                                'dashicons-bell',
                                __( 'Custom notification rules per event type, with Slack, webhook, and email delivery — so you\'re never flooded with noise.', 'ultraguard-security-suite' ),
                                [ __( 'Slack, webhook, and email channels', 'ultraguard-security-suite' ), __( 'Per-event severity thresholds', 'ultraguard-security-suite' ), __( 'Cooldown periods to avoid fatigue', 'ultraguard-security-suite' ) ]
                            ),
                        ],
                    ],
                ],

                // ── FAQ ───────────────────────────────────────────────────────
                [
                    'type'  => 'card',
                    'title' => __( 'Frequently Asked Questions', 'ultraguard-security-suite' ),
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
                'title'    => __( 'Your UltraGuard Cloud Plan Is Active', 'ultraguard-security-suite' ),
                'subtitle' => __( 'Your site is connected to UltraGuard Cloud services. Here\'s a summary of what is active right now.', 'ultraguard-security-suite' ),
                'badge'    => [
                    'text'       => __( 'Cloud Plan', 'ultraguard-security-suite' ),
                    'badge_type' => 'success',
                ],
            ],

            'data' => [
                [
                    'type'       => 'alert-box',
                    'alert_type' => 'success',
                    'title'      => __( 'Cloud Services Active', 'ultraguard-security-suite' ),
                    'message'    => __( 'Threat intelligence syncs in real-time. File integrity monitoring is active. Notifications deliver to your configured channels. You\'re fully protected.', 'ultraguard-security-suite' ),
                ],
                [
                    'type'  => 'card',
                    'title' => __( 'Your Active Cloud Features', 'ultraguard-security-suite' ),
                    'icon'  => 'dashicons-awards',
                    'data'  => [ [
                        'type'  => 'list',
                        'items' => [
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'Real-time threat intelligence (0-day)', 'ultraguard-security-suite' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'Hourly cloud threat IP blacklist', 'ultraguard-security-suite' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'File integrity scanning and quarantine', 'ultraguard-security-suite' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'Custom notification rules (Slack, webhook, email)', 'ultraguard-security-suite' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'Cloud firewall rules pushed instantly', 'ultraguard-security-suite' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( '.htaccess security manager', 'ultraguard-security-suite' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'Third-party module upload', 'ultraguard-security-suite' ) ],
                            [ 'icon' => 'dashicons-yes', 'text' => __( 'Priority support', 'ultraguard-security-suite' ) ],
                        ],
                    ] ],
                ],
                [
                    'type'       => 'alert-box',
                    'alert_type' => 'info',
                    'title'      => __( 'Coming next', 'ultraguard-security-suite' ),
                    'message'    => __( 'We\'re building: geo-fencing rules, two-factor authentication management, WP-CLI integration, and a REST API for programmatic security events. Cloud subscribers get every new hosted feature the day it ships.', 'ultraguard-security-suite' ),
                ],
            ],
        ];
    }

    // =========================================================================
    // COMPONENT BUILDERS
    // =========================================================================

    /**
     * Build the Local vs Cloud comparison data-table.
     */
    private function comparison_table(): array {
        $check         = '<span style="color:#10b981;font-weight:600">✓</span>';
        $cross         = '<span style="color:#94a3b8">—</span>';
        $daily_delay   = '<span style="color:#f59e0b">✓ (daily delayed)</span>';
        $day_24_delay  = '<span style="color:#f59e0b">✓ (within 24h)</span>';
        $day_72_delay  = '<span style="color:#f59e0b">✓ (within 72h)</span>';
        $manual_only   = '<span style="color:#0f172a;font-weight:600">Manual only</span>';
        $local_only    = '<span style="color:#0f172a;font-weight:600">Local only</span>';
        $user_keys     = '<span style="color:#0f172a;font-weight:600">User API keys</span>';
        $sample_output = '<span style="color:#0f172a;font-weight:600">Sample output</span>';

        return [
            'type'        => 'data-table',
            'id'          => 'ug-comparison-table',
            'columns'     => [
                'feature'  => [ 'title' => __( 'Feature', 'ultraguard-security-suite' ), 'width' => '55%' ],
                'free'     => [ 'title' => __( 'Local', 'ultraguard-security-suite' ), 'width' => '22%' ],
                'pro'      => [ 'title' => __( 'Cloud', 'ultraguard-security-suite' ), 'width' => '23%' ],
            ],
            'data'        => [
                [ 'feature' => '<strong>' . __( 'Local Protection For Every Site', 'ultraguard-security-suite' ) . '</strong>',          'free' => '', 'pro' => '' ],
                [ 'feature' => __( 'Firewall / WAF blocking and custom rules', 'ultraguard-security-suite' ),                            'free' => $check, 'pro' => $check ],
                [ 'feature' => __( 'Login protection, TOTP, backup codes, and passkeys', 'ultraguard-security-suite' ),                'free' => $check, 'pro' => $check ],
                [ 'feature' => __( 'Local malware scanning and quarantine', 'ultraguard-security-suite' ),                              'free' => $check, 'pro' => $check ],
                [ 'feature' => __( 'File change detection and baseline reset', 'ultraguard-security-suite' ),                           'free' => $check, 'pro' => $check ],
                [ 'feature' => __( 'Database malware scanning', 'ultraguard-security-suite' ),                                         'free' => $check, 'pro' => $check ],
                [ 'feature' => __( 'Local vulnerability matching and virtual patches', 'ultraguard-security-suite' ),                  'free' => $check, 'pro' => $check ],
                [ 'feature' => __( 'Audit log capture and local admin dashboard', 'ultraguard-security-suite' ),                        'free' => $check, 'pro' => $check ],

                [ 'feature' => '<strong>' . __( 'Threat Intelligence And Cloud Services', 'ultraguard-security-suite' ) . '</strong>',  'free' => '', 'pro' => '' ],
                [ 'feature' => __( 'Threat IP blacklist feed', 'ultraguard-security-suite' ),                                          'free' => $daily_delay,  'pro' => $check . ' (hourly)' ],
                [ 'feature' => __( 'Malware signature feed', 'ultraguard-security-suite' ),                                            'free' => $day_24_delay, 'pro' => $check . ' (hourly)' ],
                [ 'feature' => __( 'Vulnerability feed (bundled/proxied)', 'ultraguard-security-suite' ),                              'free' => $day_72_delay, 'pro' => $check . ' (real-time)' ],
                [ 'feature' => __( 'Cloud firewall and attack-pattern feeds', 'ultraguard-security-suite' ),                           'free' => $day_24_delay, 'pro' => $check . ' (hourly)' ],
                [ 'feature' => __( 'Shared brute-force and reputation feeds', 'ultraguard-security-suite' ),                           'free' => $daily_delay,  'pro' => $check . ' (hourly)' ],
                [ 'feature' => __( 'Cloud hash verification for suspicious files', 'ultraguard-security-suite' ),                      'free' => $cross,        'pro' => $check ],
                [ 'feature' => __( 'Reputation provider proxy checks', 'ultraguard-security-suite' ),                                  'free' => $user_keys,    'pro' => $check . ' (no extra keys)' ],
                [ 'feature' => __( 'Hosted dashboard and cloud event history', 'ultraguard-security-suite' ),                          'free' => $cross,        'pro' => $check ],
                [ 'feature' => __( 'External uptime and SSL monitoring', 'ultraguard-security-suite' ),                                'free' => $local_only,   'pro' => $check . ' (5 min checks)' ],

                [ 'feature' => '<strong>' . __( 'Automation, History, And Delivery', 'ultraguard-security-suite' ) . '</strong>',     'free' => '', 'pro' => '' ],
                [ 'feature' => __( 'Scheduled scans and scheduled monitoring', 'ultraguard-security-suite' ),                          'free' => $manual_only,  'pro' => $check ],
                [ 'feature' => __( 'WordPress core checksum verification', 'ultraguard-security-suite' ),                              'free' => $cross,        'pro' => $check ],
                [ 'feature' => __( 'Audit log retention', 'ultraguard-security-suite' ),                                               'free' => __( '7 days', 'ultraguard-security-suite' ), 'pro' => __( '1 year', 'ultraguard-security-suite' ) ],
                [ 'feature' => __( 'CSV audit export', 'ultraguard-security-suite' ),                                                  'free' => $cross,        'pro' => $check ],
                [ 'feature' => __( 'Custom notification rules and Slack/webhooks', 'ultraguard-security-suite' ),                     'free' => __( 'Default email only', 'ultraguard-security-suite' ), 'pro' => $check ],
                [ 'feature' => __( 'Compliance reports', 'ultraguard-security-suite' ),                                                'free' => $sample_output, 'pro' => __( 'Hosted generation', 'ultraguard-security-suite' ) ],

                [ 'feature' => '<strong>' . __( 'Local Utilities And Support', 'ultraguard-security-suite' ) . '</strong>',           'free' => '', 'pro' => '' ],
                [ 'feature' => __( 'Third-party module upload (ZIP)', 'ultraguard-security-suite' ),                                   'free' => $check, 'pro' => $check ],
                [ 'feature' => __( '.htaccess manager', 'ultraguard-security-suite' ),                                                 'free' => $check, 'pro' => $check ],
                [ 'feature' => __( 'Priority support', 'ultraguard-security-suite' ),                                                  'free' => $cross, 'pro' => $check ],
            ],
            'searchable'  => false,
            'pagination'  => [ 'enabled' => false ],
            'empty_state' => [ 'title' => '', 'message' => '' ],
        ];
    }

    /**
     * Build a single cloud-plan benefit card.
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
                'q' => __( 'Do I lose any security protection on the local plan?', 'ultraguard-security-suite' ),
                'a' => __( 'Your core firewall, brute-force protection, and security monitoring all work on the local plan. The main difference is threat intelligence freshness: signatures, IP blacklists, and firewall rule updates arrive within 24 hours instead of immediately from the cloud service. For most sites this is acceptable. For production ecommerce or sites handling sensitive data, a connected cloud plan is recommended.', 'ultraguard-security-suite' ),
            ],
            [
                'q' => __( 'What\'s the pricing?', 'ultraguard-security-suite' ),
                'a' => __( 'UltraGuard Cloud pricing is managed on ultraguard.net. Use the pricing button to choose a single-site or agency subscription and connect your site to the hosted services you need.', 'ultraguard-security-suite' ),
            ],
            [
                'q' => __( 'Can I upgrade later without losing my settings?', 'ultraguard-security-suite' ),
                'a' => __( 'Yes. Moving to an UltraGuard Cloud plan keeps your current rules, logs, and settings in place. If your cloud subscription later expires, your local protection settings remain on the site and cloud-backed extras simply stop refreshing until service is restored.', 'ultraguard-security-suite' ),
            ],
            [
                'q' => __( 'Is the File Integrity scanner available on the local plan?', 'ultraguard-security-suite' ),
                'a' => __( 'Yes. The plugin\'s file integrity and malware scanning tools run locally in the plugin. Some cloud-backed intelligence feeds and faster service tiers may improve freshness or add external processing, but the scanner itself is not controlled by a local license gate in the WordPress.org package.', 'ultraguard-security-suite' ),
            ],
            [
                'q' => __( 'What happens if my cloud subscription expires?', 'ultraguard-security-suite' ),
                'a' => __( 'Your local protection continues running in WordPress. If you were using an UltraGuard Cloud plan, any cloud-backed services fall back to the default service level or stop refreshing until the subscription is restored.', 'ultraguard-security-suite' ),
            ],
            [
                'q' => __( 'Do I need technical knowledge to use cloud features?', 'ultraguard-security-suite' ),
                'a' => __( 'No. Every hosted feature has a guided setup inside the UltraGuard dashboard. The file scanner, notification rules, and intelligence sync all work out of the box with sensible defaults.', 'ultraguard-security-suite' ),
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
            'title' => __( 'Ready to upgrade?', 'ultraguard-security-suite' ),
            'icon'  => 'dashicons-awards',
            'data'  => [
                [
                    'type'       => 'alert-box',
                    'alert_type' => 'success',
                    'title'      => __( 'Single-site and agency cloud plans are available.', 'ultraguard-security-suite' ),
                    'message'    => __( 'Choose the plan that fits your rollout. When your site is connected, UltraGuard Cloud services begin syncing to this dashboard without changing the local protections already running in WordPress.', 'ultraguard-security-suite' ),
                    'actions'    => [
                        [
                            'type'         => 'button',
                            'text'         => __( 'See Pricing & Subscribe →', 'ultraguard-security-suite' ),
                            'button_style' => 'primary',
                            'icon'         => 'dashicons-external',
                            'url'          => UpgradeManager::EXTERNAL_UPGRADE_URL,
                            'target'       => '_blank',
                        ],
                        [
                            'type'         => 'button',
                            'text'         => __( 'Activate Existing License', 'ultraguard-security-suite' ),
                            'button_style' => 'secondary',
                            'icon'         => 'dashicons-admin-network',
                            'url'          => self_admin_url( 'admin.php?page=ultraguard-security-suite-dashboard&ug_page=settings' ),
                        ],
                    ],
                ],
            ],
        ];
    }
}
