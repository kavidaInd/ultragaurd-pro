<?php

namespace UltraguardPro\modules\compliance_reports\db;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class ComplianceReportsTables {

    public static function tables(): array {
        return [
            'generated_reports' => GeneratedReportsTable::class,
        ];
    }
}
