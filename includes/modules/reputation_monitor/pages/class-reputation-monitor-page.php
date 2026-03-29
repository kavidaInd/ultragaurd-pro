<?php

namespace UltraguardPro\modules\reputation_monitor\pages;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\Plugin;
use UltraguardPro\modules\core\BasePage;

class ReputationMonitorPage extends BasePage {

    public function __construct( Plugin $plugin ) {
        parent::__construct( $plugin );
    }

    public function get_scheme( $context ): array {
        return ( new ReputationMonitorDashboard( $this->plugin ) )->get_scheme( $context );
    }
}
