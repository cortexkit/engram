//! Gateway transition disposition at baseline `8795b18`.
//!
//! This record is intentionally committed before the row-backed publish implementation.  Every
//! production function in `engram-core/src/cloud/gateway.rs` whose responsibility is sync,
//! reclamation, reconstruction, or account-side session handling has exactly one terminal
//! disposition below.  The destination modules are owned by the follow-up route slice; after that
//! move, row handlers call the pure decisions retained in `gateway.rs` and never hydrate an
//! account-wide `Gateway`.
//!
//! `GatewayState` and `Gateway::load` cannot be removed while the non-publish v1 routes still
//! compile.  Their deletion is therefore the terminal step of the follow-up route slice, together
//! with these remaining production consumers: `engram-worker/src/sql_state.rs::load`,
//! `engram-worker/src/sql_state.rs::migrate_v2`,
//! `engram-worker/src/sql_state.rs::migrate_v3_schema`,
//! `engram-worker/src/account_do.rs::EngramAccountDo::checkout_wide_gateway`,
//! `engram-worker/src/account_do.rs::EngramAccountDo::load_wide_state`, and the non-publish arms of
//! `engram-worker/src/account_do.rs::EngramAccountDo::handle_explicit_wide_op`.
//!
//! ## Sync
//!
//! There is no sync function resident in `gateway.rs` at `8795b18`; the v1 projected-head recovery
//! lives outside this file.  The row-backed implementation therefore starts in the named new module
//! `engram-core/src/cloud/sync_v2.rs`.
//!
//! ## Reclamation
//!
//! | `gateway.rs` function | disposition |
//! |---|---|
//! | `registry_state_protects_generic_gc` | rewritten in place as a pure lifecycle decision called by `reclamation_v2.rs` |
//! | `retired_object_tombstone` | rewritten in place as a pure tombstone encoder called by `reclamation_v2.rs` |
//! | `retired_object_tombstone_token` | rewritten in place as a pure tombstone decoder called by `reclamation_v2.rs` |
//! | `manifest_retire_plan_digest` | deleted; v2 has no client-authored retirement plan |
//! | `gc_snapshot_page_digest` | deleted; v2 has no client-authored GC snapshot |
//! | `expired_reservation_refund` | rewritten in place as a pure quota decision called by `reclamation_v2.rs` |
//! | `expired_reservation_delete_entry` | rewritten in place as a pure delete-row decision called by `reclamation_v2.rs` |
//! | `Gateway::mark_retired` | deleted with account-wide dirty tracking |
//! | `Gateway::mark_delete_queue` | deleted with account-wide dirty tracking |
//! | `Gateway::mark_generation_registry` | deleted with the v1 retention registry |
//! | `Gateway::mark_delete_attribution` | deleted with client-authored delete attribution |
//! | `Gateway::mark_retire_receipt` | deleted with client-authored retirement plans |
//! | `Gateway::mark_rank_hi` | deleted with the v1 retention registry |
//! | `Gateway::bump_registry_generation` | deleted with the v1 retention registry |
//! | `Gateway::active_quarantines` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//! | `Gateway::inventory` | deleted; v2 has no lease-cut inventory route |
//! | `Gateway::snapshot_protected_ids` | deleted; row indexes replace account snapshots |
//! | `Gateway::snapshot_rows` | deleted; row indexes replace account snapshots |
//! | `Gateway::snapshot_digest_material` | deleted with GC snapshots |
//! | `Gateway::snapshot_digest` | deleted with GC snapshots |
//! | `Gateway::snapshot_page_inner` | deleted with GC snapshots |
//! | `Gateway::gc_snapshot` | deleted with `/gc-snapshot` |
//! | `Gateway::gc_preview` | deleted with `/gc-preview` |
//! | `Gateway::validate_delete_token` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//! | `Gateway::confirm_r2_delete` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//! | `Gateway::release_pin_counts` | deleted; row effects update support counts |
//! | `Gateway::bump_pin_protection_generation` | deleted; row task state supplies the fence |
//! | `Gateway::bump_gc_protection_generation` | deleted; row task state supplies the fence |
//! | `Gateway::expire_restore_pins` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//! | `Gateway::lease_acquire` | deleted; v2 has one server-owned scheduler |
//! | `Gateway::lease_renew` | deleted; v2 has one server-owned scheduler |
//! | `Gateway::lease_release` | deleted; v2 has one server-owned scheduler |
//! | `Gateway::gc_plan` | deleted; v2 has no client-authored GC plan |
//! | `Gateway::gc_unquarantine` | deleted; rescue is a server-owned row task |
//! | `Gateway::manifest_retire` | deleted; retirement is a server-owned row task |
//! | `Gateway::is_protected_outside_entry` | deleted; row reverse indexes answer this predicate |
//! | `Gateway::manifest_rescue` | deleted; rescue is a server-owned row task |
//! | `Gateway::retention_policy_set` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//! | `Gateway::register_historical` | deleted with retention migration |
//! | `Gateway::revalidate_retained_closures` | deleted with retention migration |
//! | `Gateway::registration_complete` | deleted with retention migration |
//! | `Gateway::migration_exclude` | deleted with retention migration |
//! | `Gateway::registry_projection` | deleted with `/registry-projection` |
//! | `Gateway::expire_reservations` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//! | `Gateway::head_rank` | deleted; keyed row reads replace the v1 registry projection |
//! | `Gateway::in_window` | rewritten in place as a pure retention-window decision called by `reclamation_v2.rs` |
//! | `Gateway::entry_pinned` | deleted; `pins_on` is the row-indexed source of truth |
//! | `Gateway::registry_protected_ids` | deleted with the v1 retention registry |
//! | `Gateway::root_is_exclusive` | deleted; row reverse indexes answer this predicate |
//! | `Gateway::demote_out_of_window` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//!
//! Restore-pin request parsing and its pure fence helpers are restore-route residents, not
//! reclamation residents, so they are intentionally outside this inventory.
//!
//! ## Reconstruction
//!
//! | `gateway.rs` function | disposition |
//! |---|---|
//! | `Gateway::reseed_inventory_pending` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::reseed_register_object` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::reseed_register_retired` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::set_reconstruction_cursor` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::set_reconstruction_used_bytes` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::complete_reseed_inventory` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::do_reseed` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::reseed_confirm` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::reseed_override` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//!
//! ## Account-side session handling
//!
//! | `gateway.rs` function | disposition |
//! |---|---|
//! | `parse_session_ref` | rewritten in place as a pure parser called by `session_v2.rs` |
//! | `session_op_class` | rewritten in place as a pure operation classifier called by `session_v2.rs` |
//! | `verify_put_claim_fences` | rewritten in place as a pure claim decision called by publish and `session_v2.rs` |
//! | `Gateway::mint_handle_key` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::session_register` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::session_register_retry` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::refresh_session_index_fence` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::session_roots_attest` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::session_retire` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::apply_session_retirement` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::authorize_session_op` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::apply_session_settlement` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::missing_session_roots_attesters` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::session_index` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::pending_session_reseed` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::unresolved_token_cas_authorization` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::acknowledge_session_reseed` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::session_recovery_wire` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::put_claim_with_session` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::abort_session_claim` | moved to `engram-core/src/cloud/session_v2.rs` |
//!
//! `Gateway::load` and `GatewayState` are deleted at the terminal step described above.  Generic
//! dispatch (`Gateway::process` and `Gateway::process_with_seed`) is deleted with the final v1 route;
//! it is not moved because v2 capabilities are separate route enums rather than one operation-byte
//! multiplexer.
