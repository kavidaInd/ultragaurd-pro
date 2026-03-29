<?php
/**
 * Autoloader bridge — LockoutsPage lives in class-loginlimiter-pages.php.
 *
 * The PSR-4 autoloader converts LockoutsPage → class-lockouts-page.php.
 * This file satisfies that lookup and loads the file that defines the class.
 *
 * @package UltraguardPro\modules\loginlimiter\pages
 */

if ( ! defined( 'ABSPATH' ) ) { exit; }
require_once __DIR__ . '/class-loginlimiter-pages.php';
