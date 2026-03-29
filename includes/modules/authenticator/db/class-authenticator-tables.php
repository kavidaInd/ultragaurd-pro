<?php

namespace UltraguardPro\modules\authenticator\db;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class AuthenticatorTables {

    public function get_tables(): array {
        return [
            'totp_credentials'   => TotpCredentialsTable::class,
            'passkeys'           => PasskeysTable::class,
            'passkey_challenges' => PasskeyChallengesTable::class,
            'recovery_codes'     => RecoveryCodesTable::class,
        ];
    }
}
