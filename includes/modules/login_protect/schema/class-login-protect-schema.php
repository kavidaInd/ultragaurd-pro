<?php

namespace UltraguardPro\modules\login_protect\schema;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use UltraguardPro\modules\core\AbstractModuleSchema;

class LoginProtectSchema extends AbstractModuleSchema {

    public function get_module_id(): string {
        return 'login_protect';
    }

    public function get_table_map(): array {
        return [];
    }

    public function get_schemas(): array {
        return [];
    }
}
