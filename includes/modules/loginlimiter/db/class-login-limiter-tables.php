<?php
/**
 * Autoloader bridge — each table class now lives in its own file.
 * This file is retained for backward compatibility with any direct require_once calls.
 *
 * LoginLimiter bundle tables: TwoFactorAuthTable, LlBlockedIpsTable, LlAllowedIpsTable
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

require_once __DIR__ . '/class-two-factor-auth-table.php';
require_once __DIR__ . '/class-ll-blocked-ips-table.php';
require_once __DIR__ . '/class-ll-allowed-ips-table.php';
