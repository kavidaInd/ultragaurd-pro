<?php
/**
 * FirewallRulesTable — standalone class file.
 *
 * @package UltraguardPro\modules\firewall\db
 */

namespace UltraguardPro\modules\firewall\db;

use UltraguardPro\db\BaseTable;
use UltraguardPro\core\DataCodec;
use UltraguardPro\core\DatabaseCrud;

if ( ! defined( 'ABSPATH' ) ) { exit; }

// ─────────────────────────────────────────────────────────────────────────────
class FirewallRulesTable extends BaseTable {

    protected $table_name  = 'ultraguard_firewall_rules';
    protected $cache_group = 'ultraguard_firewall_rules';

    public function get_defaults(): array {
        return [
            'id'            => 0,
            'name'          => '',
            'description'   => null,
            'rule_type'     => 'block',
            'match_field'   => 'ip',
            'match_operator' => 'equals',
            'match_value'   => '',
            'action'        => 'block',
            'priority'      => 100,
            'is_active'     => 1,
            'hits_count'    => 0,
            'last_hit_at'   => null,
            'created_by'    => null,
            'created_at'    => '',
            'updated_at'    => '',
        ];
    }

    protected function validate_data( $data ) {
        if ( empty( $data['name'] ) || empty( $data['match_value'] ) ) {
            return false;
        }
        $valid_actions = [ 'block', 'allow', 'log', 'challenge', 'redirect' ];
        if ( isset( $data['action'] ) && ! in_array( $data['action'], $valid_actions, true ) ) {
            return false;
        }
        return $data;
    }

    protected function sanitize_data( $data ): array {
        $out = [];
        foreach ( $data as $k => $v ) {
            switch ( $k ) {
                case 'match_value':
                    $out[ $k ] = FirewallRulesTable::sanitize_regex_pattern( (string) $v );
                    break;
                case 'description':
                    $out[ $k ] = sanitize_textarea_field( (string) $v );
                    break;
                case 'priority':
                case 'hits_count':
                    $out[ $k ] = absint( $v );
                    break;
                case 'is_active':
                    $out[ $k ] = (int) (bool) $v;
                    break;
                case 'created_by':
                    $out[ $k ] = $v === null ? null : absint( $v );
                    break;
                default:
                    $out[ $k ] = is_string( $v ) ? sanitize_text_field( $v ) : $v;
                    break;
            }
        }
        return $out;
    }

    /**
     * Delegates to BaseTable::sanitize_regex_pattern().
     * Kept for backward-compatibility with any external callers.
     *
     * @deprecated Use BaseTable::sanitize_regex_pattern() directly.
     */
    public static function sanitize_regex_pattern( string $v ): string {
        return parent::sanitize_regex_pattern( $v );
    }

    public function get_active_rules( string $action = '' ): array {
        $conds = [ 'is_active' => 1 ];
        if ( $action ) { $conds['action'] = $action; }
        return $this->get_by( $conds, 1000, 'priority', 'ASC' );
    }

    public function increment_hits( int $id ): bool {
        $this->update( $id, [ 'last_hit_at' => current_time( 'mysql', true ) ] );
        return $this->increment_field( 'hits_count', [ 'id' => $id ] );
    }

    // ── DataCodec integration ───────────────────────────────────────────────────

    /**
     * 'match_value' stores regex / string patterns (e.g. /<script[\s>]/i) that
     * would be corrupted by sanitize_text_field() / wp_strip_all_tags() inside
     * DatabaseCrud.  DataCodec Base64-wraps the value at write time and decodes
     * it transparently at read time.
     *
     * @return string[]
     */
    protected function get_codec_fields(): array {
        return [ 'match_value' ];
    }

    protected function get_searchable_fields(): array {
        return [ 'name', 'description', 'match_value', 'rule_type' ];
    }
}

// ─────────────────────────────────────────────────────────────────────────────
