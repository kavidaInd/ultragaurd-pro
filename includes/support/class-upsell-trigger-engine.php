<?php
/**
 * UpsellTriggerEngine — records contextual upgrade triggers and renders hints.
 *
 * Dismissals are stored per-user and expire after 3 days so prompts can return
 * when the underlying condition is still relevant.
 *
 * @package UltraguardPro\support
 * @since   6.7.3
 */

namespace UltraguardPro\support;

use UltraguardPro\Plugin;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class UpsellTriggerEngine {

    private const OPTION_EVENTS      = 'ultraguard_upsell_events';
    private const USER_META_PREFIX   = 'ultraguard_upsell_dismissed_';
    private const DISMISS_TTL        = 3 * DAY_IN_SECONDS;
    private const STALENESS_THRESHOLD = 2 * HOUR_IN_SECONDS;

    private static ?self $instance = null;

    private Plugin $plugin;

    public static function init( Plugin $plugin ): self {
        if ( null === self::$instance ) {
            self::$instance = new self( $plugin );
        }

        return self::$instance;
    }

    public static function instance(): self {
        if ( null === self::$instance ) {
            throw new \RuntimeException( 'UpsellTriggerEngine not initialized.' );
        }

        return self::$instance;
    }

    private function __construct( Plugin $plugin ) {
        $this->plugin = $plugin;
    }

    public function register(): void {
        add_action( 'ultraguard_upsell_trigger', [ $this, 'record_event' ], 10, 2 );
        add_action( 'ultraguard_si/pull_complete', [ $this, 'record_feed_pull' ], 10, 3 );
    }

    public function should_show( string $trigger_key ): bool {
        if ( $this->plugin->license_tier->is_pro() ) {
            return false;
        }

        if ( ! \UltraguardPro\ultraguard_current_user_can_manage() ) {
            return false;
        }

        $dismissed_at = (int) get_user_meta( get_current_user_id(), self::USER_META_PREFIX . sanitize_key( $trigger_key ), true );
        if ( $dismissed_at > 0 && ( time() - $dismissed_at ) < self::DISMISS_TTL ) {
            return false;
        }

        $events = $this->get_events();
        if ( empty( $events[ $trigger_key ] ) || ! is_array( $events[ $trigger_key ] ) ) {
            return false;
        }

        $event = $events[ $trigger_key ];

        if ( ! empty( $event['type'] ) && 'feed_pull' === $event['type'] ) {
            $updated_at = strtotime( (string) ( $event['last_updated'] ?? '' ) );
            if ( false === $updated_at || $updated_at <= 0 ) {
                return false;
            }

            return ( time() - $updated_at ) >= self::STALENESS_THRESHOLD;
        }

        return true;
    }

    public function dismiss( string $trigger_key ): void {
        if ( ! ultraguard_current_user_can_manage() ) {
            return;
        }

        update_user_meta( get_current_user_id(), self::USER_META_PREFIX . sanitize_key( $trigger_key ), time() );
    }

    public function record_event( string $trigger_key, array $context = [] ): void {
        $events = $this->get_events();
        $events[ sanitize_key( $trigger_key ) ] = [
            'recorded_at' => time(),
            'context'     => $context,
            'type'        => 'event',
        ];

        update_option( self::OPTION_EVENTS, $events, false );
    }

    public function record_feed_pull( string $resource_name, string $last_updated, bool $is_pro ): void {
        if ( $is_pro ) {
            return;
        }

        $this->record_event( 'feed_stale_' . sanitize_key( $resource_name ), [
            'resource'     => sanitize_key( $resource_name ),
            'last_updated' => sanitize_text_field( $last_updated ),
            'type'         => 'feed_pull',
        ] );
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function get_pending_hints(): array {
        $hints = [];

        foreach ( array_keys( $this->get_events() ) as $trigger_key ) {
            $hint = $this->get_hint( (string) $trigger_key );
            if ( ! empty( $hint ) ) {
                $hints[] = $hint;
            }
        }

        return $hints;
    }

    /**
     * @return array<string,mixed>
     */
    public function get_hint( string $trigger_key ): array {
        if ( ! $this->should_show( $trigger_key ) ) {
            return [];
        }

        $event   = $this->get_events()[ $trigger_key ] ?? [];
        $context = (array) ( $event['context'] ?? [] );

        if ( 0 === strpos( $trigger_key, 'feed_stale_' ) ) {
            $resource = (string) ( $context['resource'] ?? str_replace( 'feed_stale_', '', $trigger_key ) );
            $delay    = $this->plugin->license_tier->get_feed_delay_hours( $resource );
            $message  = sprintf(
                /* translators: 1: resource label, 2: delay hours */
                __( 'Your %1$s feed is still on the delayed service tier. New updates can take up to %2$d hours to arrive. Upgrade for faster cloud sync.', 'ultraguard-security-suite' ),
                ucwords( str_replace( '_', ' ', $resource ) ),
                $delay
            );

            return UpgradeManager::inline_hint( 'intelligence_sync', [ 'message' => $message ] );
        }

        $feature_key = (string) ( $context['feature_key'] ?? 'intelligence_sync' );
        $message     = (string) ( $context['message'] ?? '' );

        return UpgradeManager::inline_hint( $feature_key, [ 'message' => $message ] );
    }

    /**
     * @return array<string,mixed>
     */
    private function get_events(): array {
        $events = get_option( self::OPTION_EVENTS, [] );

        return is_array( $events ) ? $events : [];
    }
}
