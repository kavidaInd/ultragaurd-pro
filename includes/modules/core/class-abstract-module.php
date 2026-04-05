<?php
/**
 * AbstractModule — Base class for every UltraGuard module.
 *
 * Provides:
 *   • Constructor injection of Plugin (and therefore every core service).
 *   • Convenience shortcuts: $this->settings, $this->cache, $this->utils.
 *   • requires_pro() — retained for legacy compatibility with cloud-service modules.
 *   • get_table() helper — lazy DB table resolution via DatabaseTablesModule.
 *   • option() / option_enabled() — setting read shortcuts.
 *   • license() — returns the LicenseInfo singleton for inline checks.
 *
 * Lifecycle:
 *   ModuleRegistry calls is_enabled() + manager->is_active($id). If both are
 *   true, boot() is called once. Modules MUST NOT call other module methods
 *   directly — use WordPress actions/filters for cross-module communication.
 *
 * @package UltraguardPro\modules\core
 */

namespace UltraguardPro\modules\core;

use UltraguardPro\Plugin;
use UltraguardPro\contracts\ModuleInterface;
use UltraguardPro\support\LicenseInfo;
use UltraguardPro\support\LicenseTierService;

if ( ! defined( 'ABSPATH' ) ) { exit; }

abstract class AbstractModule implements ModuleInterface {

    /** @var Plugin */
    protected Plugin $plugin;

    /** @var \UltraguardPro\core\CacheManager */
    protected \UltraguardPro\core\CacheManager $cache;

    /** @var \UltraguardPro\modules\settings\Settings */
    protected \UltraguardPro\modules\settings\Settings $settings;

    /** @var \UltraguardPro\core\Utils */
    protected \UltraguardPro\core\Utils $utils;

    /**
     * @param Plugin $plugin  The root plugin singleton.
     */
    public function __construct( Plugin $plugin ) {
        $this->plugin   = $plugin;
        $this->cache    = $plugin->cache;
        $this->settings = $plugin->settings;
        $this->utils    = $plugin->utils;
    }

    // ── Abstract members ──────────────────────────────────────────────────────

    abstract public function get_id(): string;
    abstract public function boot(): void;

    // ── License contract ──────────────────────────────────────────────────────

    /**
     * Legacy hook for modules that defer their primary behavior to an external
     * service tier.
     *
     * @return bool
     */
    protected function requires_pro(): bool {
        return false;
    }

    /**
     * Legacy preview toggle for cloud-backed admin surfaces.
     */
    protected function allow_preview_mode(): bool {
        return false;
    }

    /**
     * Whether the module is currently running in legacy preview mode.
     */
    protected function is_preview_mode(): bool {
        return $this->requires_pro() && ! $this->license()->isPro();
    }

    // ── ModuleInterface: is_enabled() ─────────────────────────────────────────

    /**
     * Check if module is enabled via settings.
     *
     * All features are fully functional — no license gating.
     *
     * @return bool
     */
    public function is_enabled(): bool {
        return (bool) $this->settings->get_option( $this->get_id() . '_enabled', true );
    }

    // ── Convenience helpers ───────────────────────────────────────────────────

    /**
     * LicenseInfo singleton retained for compatibility with shared services.
     *
     * @return LicenseInfo
     */
    protected function license(): LicenseInfo {
        return LicenseInfo::instance();
    }

    protected function tier(): LicenseTierService {
        return $this->plugin->license_tier;
    }

    /**
     * Lazily retrieve a database table object by its registry key.
     * Returns null if the DatabaseTablesModule is not yet available.
     *
     * @param  string $table_key  e.g. 'scan_results', 'firewall_logs'
     * @return \UltraguardPro\db\BaseTable|null
     */
    protected function get_table( string $table_key ) {
        $db = $this->plugin->modules->get_db_tables();
        return $db ? $db->get_table( $table_key ) : null;
    }

    /**
     * Read a setting value.
     *
     * @param  string $key
     * @param  mixed  $default
     * @return mixed
     */
    protected function option( string $key, $default = null ) {
        return $this->settings->get_option( $key, $default );
    }

    /**
     * Read a boolean setting.
     *
     * @param  string $key
     * @return bool
     */
    protected function option_enabled( string $key ): bool {
        return (bool) $this->option( $key, false );
    }
}
