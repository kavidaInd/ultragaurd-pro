<?php

namespace UltraguardPro\modules\api_security\db;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\db\BaseTable;

class ApiRequestLogTable extends BaseTable {

    protected $table_name  = 'ultraguard_api_request_log';
    protected $cache_group = 'ultraguard_api_request_log';

    public function get_defaults(): array {
        return [
            'id'            => 0,
            'endpoint'      => '',
            'method'        => 'GET',
            'ip_address'    => '',
            'auth_type'     => 'none',
            'key_id'        => 0,
            'response_code' => 200,
            'was_blocked'   => 0,
            'block_reason'  => '',
            'request_type'  => 'rest',
            'created_at'    => '',
        ];
    }

    protected function validate_data( $data ) {
        return $this->validate_required( (array) $data, [ 'endpoint', 'method', 'ip_address' ] ) ? $data : false;
    }

    protected function sanitize_data( $data ): array {
        $out = [];
        foreach ( (array) $data as $key => $value ) {
            if ( in_array( $key, [ 'key_id', 'response_code', 'was_blocked' ], true ) ) {
                $out[ $key ] = absint( $value );
            } else {
                $out[ $key ] = is_string( $value ) ? sanitize_text_field( $value ) : $value;
            }
        }

        return $out;
    }

    public function get_recent_requests( int $limit = 50, int $page = 1 ): array {
        $offset = max( 0, ( $page - 1 ) * $limit );
        return (array) $this->get_by( [], max( 1, min( 250, $limit ) ), 'created_at', 'DESC', $offset );
    }
}
