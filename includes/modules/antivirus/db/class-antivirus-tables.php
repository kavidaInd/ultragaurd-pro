<?php
/**
 * Autoloader bridge — each table class now lives in its own file.
 * This file is retained for backward compatibility with any direct require_once calls.
 *
 * Antivirus DB tables: ScanResultsTable, QuarantineTable, MalwareSignaturesTable, VulnerabilityScansTable
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

require_once __DIR__ . '/class-scan-results-table.php';
require_once __DIR__ . '/class-quarantine-table.php';
require_once __DIR__ . '/class-malware-signatures-table.php';
require_once __DIR__ . '/class-vulnerability-scans-table.php';
