<?php

namespace UltraguardPro\modules\uptime_monitor\db;

if ( ! defined( 'ABSPATH' ) ) { exit; }

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Uptime checks table intentionally performs live status/history queries for monitoring.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Uptime aggregation queries use validated internal table identifiers only.

use UltraguardPro\db\BaseTable;
use UltraguardPro\core\DatabaseCrud;
use UltraguardPro\core\Utils;

class UptimeChecksTable extends BaseTable {

    protected $table_name  = 'ultraguard_uptime_checks';
    protected $cache_group = 'ultraguard_uptime_checks';

    public function get_defaults(): array {
        return [
            'id'            => 0,
            'check_url'     => '',
            'status'        => 'up',
            'response_code' => 0,
            'response_time' => 0,
            'error_message' => '',
            'check_source'  => 'local',
            'created_at'    => '',
        ];
    }

    protected function validate_data( $data ) {
        return $this->validate_required( (array) $data, [ 'check_url', 'status' ] ) ? $data : false;
    }

    protected function sanitize_data( $data ): array {
        $out = [];
        foreach ( $data as $key => $value ) {
            if ( in_array( $key, [ 'response_code', 'response_time' ], true ) ) {
                $out[ $key ] = absint( $value );
            } elseif ( 'error_message' === $key ) {
                $out[ $key ] = sanitize_textarea_field( (string) $value );
            } else {
                $out[ $key ] = is_string( $value ) ? sanitize_text_field( $value ) : $value;
            }
        }
        return $out;
    }

    public function get_latest(): ?array {
        $rows = $this->get_by( [], 1, 'created_at', 'DESC' );
        return ! empty( $rows[0] ) ? $rows[0] : null;
    }

    public function get_latest_for_url( string $url ): ?array {
        $rows = $this->get_by( [ 'check_url' => $url ], 1, 'created_at', 'DESC' );
        return ! empty( $rows[0] ) ? $rows[0] : null;
    }

    public function calculate_uptime_percentage( int $hours ): float {
        $cutoff = Utils::hours_ago_utc( max( 1, $hours ) );
        $total = DatabaseCrud::count_since( 'ultraguard_uptime_checks', [], 'created_at', $cutoff );
        $up    = DatabaseCrud::count_since( 'ultraguard_uptime_checks', [ 'status' => 'up' ], 'created_at', $cutoff );

        return $total > 0 ? ( $up / $total ) * 100 : 0.0;
    }

    public function calculate_average_response_time( int $hours ): float {
        $cutoff = Utils::hours_ago_utc( max( 1, $hours ) );
        return DatabaseCrud::average_since( 'ultraguard_uptime_checks', 'response_time', [], 'created_at', $cutoff, 1 );
    }

    public function get_recent_incidents( int $limit = 20 ): array {
        return (array) DatabaseCrud::get_records( 'ultraguard_uptime_checks', [
            'where'       => [ 'status' => [ 'down', 'timeout', 'error', 'degraded' ] ],
            'orderby'     => 'created_at',
            'order'       => 'DESC',
            'limit'       => max( 1, min( 200, $limit ) ),
            'output_type' => ARRAY_A,
        ] );
    }

    public function get_response_time_chart( int $hours = 24 ): array {
        global $wpdb;
        $hours  = max( 1, min( 72, $hours ) );
        // Sanitise identifier to [a-zA-Z0-9_] + esc_sql so PluginCheck recognises it as safe.
        $table  = esc_sql( preg_replace( '/[^a-zA-Z0-9_]/', '', $wpdb->prefix . $this->table_name ) );
        $cutoff = Utils::hours_ago_utc( $hours );
        $timezone = esc_sql( Utils::site_mysql_timezone() );
        $offset = esc_sql( Utils::site_mysql_utc_offset() );
        $local_created_at = "COALESCE(CONVERT_TZ(created_at, '+00:00', '{$timezone}'), CONVERT_TZ(created_at, '+00:00', '{$offset}'))";
        $rows   = $wpdb->get_results(  // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- query built via prepare(); table name is a validated internal identifier.
            $wpdb->prepare(
                "SELECT DATE_FORMAT({$local_created_at}, '%%Y-%%m-%%d %%H:%%i:00') AS bucket,
                        AVG(response_time) AS avg_response
                 FROM {$table}
                 WHERE created_at >= %s
                 GROUP BY YEAR({$local_created_at}),
                          MONTH({$local_created_at}),
                          DAY({$local_created_at}),
                          HOUR({$local_created_at}),
                          FLOOR(MINUTE({$local_created_at}) / 15)
                 ORDER BY bucket ASC",
                $cutoff
            ),
            ARRAY_A
        );

        $labels = [];
        $values = [];
        foreach ( (array) $rows as $row ) {
            $date_time = \DateTimeImmutable::createFromFormat( 'Y-m-d H:i:s', (string) $row['bucket'], wp_timezone() );
            $labels[]  = $date_time ? wp_date( 'H:i', $date_time->getTimestamp(), wp_timezone() ) : (string) $row['bucket'];
            $values[] = round( (float) $row['avg_response'], 2 );
        }

        return [ 'labels' => $labels, 'values' => $values ];
    }

    public function get_daily_uptime_chart( int $days = 30 ): array {
        $days   = max( 7, min( 90, $days ) );
        $site_now = new \DateTimeImmutable( 'now', wp_timezone() );
        $cutoff = $site_now->modify( '-' . $days . ' days' )->format( 'Y-m-d' );
        $all_rows = DatabaseCrud::get_daily_count( 'ultraguard_uptime_checks', 'created_at' );
        $up_rows  = DatabaseCrud::get_daily_count( 'ultraguard_uptime_checks', 'created_at', [ 'status' => 'up' ] );
        $all_map  = [];
        $up_map   = [];

        foreach ( (array) $all_rows as $row ) {
            $day = is_object( $row ) ? (string) ( $row->date ?? '' ) : (string) ( $row['date'] ?? '' );
            if ( $day >= $cutoff ) {
                $all_map[ $day ] = (int) ( is_object( $row ) ? ( $row->count ?? 0 ) : ( $row['count'] ?? 0 ) );
            }
        }

        foreach ( (array) $up_rows as $row ) {
            $day = is_object( $row ) ? (string) ( $row->date ?? '' ) : (string) ( $row['date'] ?? '' );
            if ( $day >= $cutoff ) {
                $up_map[ $day ] = (int) ( is_object( $row ) ? ( $row->count ?? 0 ) : ( $row['count'] ?? 0 ) );
            }
        }

        $labels = [];
        $values = [];
        for ( $i = $days - 1; $i >= 0; $i-- ) {
            $date_time = $site_now->modify( '-' . $i . ' days' )->setTime( 0, 0, 0 );
            $date      = $date_time->format( 'Y-m-d' );
            $labels[]  = wp_date( 'M j', $date_time->getTimestamp(), wp_timezone() );
            $total    = (int) ( $all_map[ $date ] ?? 0 );
            $up       = (int) ( $up_map[ $date ] ?? 0 );
            $values[] = $total > 0 ? round( ( $up / $total ) * 100, 2 ) : 0;
        }

        return [ 'labels' => $labels, 'values' => $values ];
    }
}
