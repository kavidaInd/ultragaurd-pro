<?php

namespace UltraguardPro\modules\api_security\db;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class ApiSecurityTables {

    public function get_tables(): array {
        return [
            'api_keys'        => ApiKeysTable::class,
            'api_request_log' => ApiRequestLogTable::class,
        ];
    }
}
