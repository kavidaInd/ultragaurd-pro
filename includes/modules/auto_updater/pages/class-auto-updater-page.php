<?php

namespace UltraguardPro\modules\auto_updater\pages;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\Plugin;
use UltraguardPro\modules\core\BasePage;

class AutoUpdaterPage extends BasePage {

    public function __construct( Plugin $plugin ) {
        parent::__construct( $plugin );
    }

    public function get_scheme( $context ): array {
        return ( new AutoUpdaterDashboard( $this->plugin ) )->get_scheme( $context );
    }
}
