<?php

namespace UltraguardPro\modules\uptime_monitor\db;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class UptimeMonitorTables {

    public function get_tables(): array {
        return [
            'uptime_checks' => UptimeChecksTable::class,
            'ssl_checks'    => SslChecksTable::class,
        ];
    }
}
