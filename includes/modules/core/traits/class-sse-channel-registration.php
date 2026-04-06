<?php
/**
 * Trait for modules to register SSE channels.
 *
 * Usage in module class:
 *   use SseChannelRegistration;
 *
 *   public function boot(): void {
 *       $this->register_sse_channel( 'my_channel', function() { return $this->get_channel_data(); } );
 *   }
 *
 * @package UltraguardPro\modules\core
 */

namespace UltraguardPro\modules\core\traits;

if ( ! defined( 'ABSPATH' ) ) { exit; }

trait SseChannelRegistration {

    /**
     * Register a SSE channel for this module.
     *
     * @param string   $channel_id            Unique channel ID (will be prefixed with module ID)
     * @param callable $data_callback         Callback to fetch data: function() : array
     * @param int|array $options             Either an update interval in seconds (int)
     *                                        or an options array with:
     *   - 'throttle_ticks' (int): Check frequency when active (default: 1)
     *   - 'idle_ticks' (int): Check frequency when idle (default: 5)
     *   - 'is_active_callback' (callable): Check if channel has activity
     *   - 'module_prefix' (bool): Prefix channel with module ID (default: true)
     */
    protected function register_sse_channel( string $channel_id, callable $data_callback, $options = 5 ): void {
        $module_id = method_exists( $this, 'get_id' ) ? $this->get_id() : 'unknown';

        // If options is an integer, convert it to idle_ticks (TICK_INTERVAL = 2 seconds)
        if ( is_int( $options ) ) {
            $idle_ticks = max( 1, (int) ceil( $options / 2 ) );
            $options = [ 'idle_ticks' => $idle_ticks ];
        }

        $use_prefix = $options['module_prefix'] ?? true;
        $full_channel_id = $use_prefix ? $module_id . '_' . $channel_id : $channel_id;

        // Remove the module_prefix from options as it's not part of the channel config
        unset( $options['module_prefix'] );

        \UltraguardPro\view\SseStream::register_channel( $full_channel_id, $data_callback, $options );
    }

    /**
     * Register multiple SSE channels at once.
     *
     * @param array $channels Array of [ 'channel_id' => [ 'callback' => ..., 'options' => ... ] ]
     */
    protected function register_sse_channels( array $channels ): void {
        foreach ( $channels as $channel_id => $config ) {
            if ( isset( $config['callback'] ) && is_callable( $config['callback'] ) ) {
                $this->register_sse_channel(
                    $channel_id,
                    $config['callback'],
                    $config['options'] ?? []
                );
            }
        }
    }

    /**
     * Unregister a SSE channel for this module.
     *
     * @param string $channel_id Channel ID (without module prefix)
     */
    protected function unregister_sse_channel( string $channel_id ): void {
        $module_id = method_exists( $this, 'get_id' ) ? $this->get_id() : 'unknown';
        \UltraguardPro\view\SseStream::unregister_channel( $module_id . '_' . $channel_id );
    }
}
