<?php

namespace UltraguardPro\modules\reputation_monitor\db;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class ReputationMonitorTables {

    public function get_tables(): array {
        return [
            'blacklist_checks'   => BlacklistChecksTable::class,
            'reputation_history' => ReputationHistoryTable::class,
        ];
    }
}
