<?php
/**
 * Autoloader bridge — each table class now lives in its own file.
 * This file is retained for backward compatibility with any direct require_once calls.
 *
 * Notification DB tables: NotificationLogTable, NotificationRulesTable, NotificationChannelsTable
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

require_once __DIR__ . '/class-notification-log-table.php';
require_once __DIR__ . '/class-notification-rules-table.php';
require_once __DIR__ . '/class-notification-channels-table.php';
