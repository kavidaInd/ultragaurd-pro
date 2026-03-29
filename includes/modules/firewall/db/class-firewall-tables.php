<?php
/**
 * Autoloader bridge — each table class now lives in its own file.
 * This file is retained for backward compatibility with any direct require_once calls.
 *
 * Firewall DB tables: FirewallRulesTable, FirewallLogsTable, BlockedRequestsTable, IpBlacklistTable, IpWhitelistTable, AttackPatternsTable, GeolocationDataTable, RateLimitingTable
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

require_once __DIR__ . '/class-firewall-rules-table.php';
require_once __DIR__ . '/class-firewall-logs-table.php';
require_once __DIR__ . '/class-blocked-requests-table.php';
require_once __DIR__ . '/class-ip-blacklist-table.php';
require_once __DIR__ . '/class-ip-whitelist-table.php';
require_once __DIR__ . '/class-attack-patterns-table.php';
require_once __DIR__ . '/class-geolocation-data-table.php';
require_once __DIR__ . '/class-rate-limiting-table.php';
