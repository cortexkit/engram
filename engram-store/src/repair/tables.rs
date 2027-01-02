//! What a missing row means, for every table of the database.

use std::sync::LazyLock;

use cortexkit_store::repair::{TableKind, TableRule};

/// What the loss of a row of a table means for this program. `cortexkit-store`
/// knows three kinds of tables; [`Group::kind`] says which one a group is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Group {
    /// The program makes it again. The repair empties it as a whole.
    Rebuilt,
    /// A sum over `generations`, kept by triggers. Nothing in the program ever
    /// counts it anew, and a repair empties a rebuilt table again after the rules
    /// have run. So it is a judged table, and every run of the rules counts it.
    Sum,
    /// Backups and how far the upload of the waiting ones got.
    Backup,
    /// What was brought into the files of a project.
    ProjectFile,
    /// The records of chats, and where their streams begin and end.
    History,
    /// What this computer knows about a chat's copy in the cloud.
    Upload,
    /// Nobody can do without a row, but settling adds some: a mark that an earlier
    /// part of a chat is lost, or that a waiting backup was given up. The library
    /// refuses every change of a promise, so these are judged tables for it, and
    /// `settle` ends the repair itself when one of them misses something.
    Guarded,
    /// One missing row, or doubt about one, ends the repair.
    Promise,
}

impl Group {
    const fn kind(self) -> TableKind {
        match self {
            Self::Rebuilt => TableKind::Rebuilt,
            Self::Promise => TableKind::Promise,
            Self::Sum
            | Self::Backup
            | Self::ProjectFile
            | Self::History
            | Self::Upload
            | Self::Guarded => TableKind::Judged,
        }
    }
}

use Group::*;

/// Every table of the newest schema. A table that a migration adds belongs here,
/// too, and a test says so. When in doubt it is a [`Promise`]: these tables are
/// small, so being strict costs nearly nothing.
pub(super) const TABLES: &[(&str, Group)] = &[
    ("backup_jobs", Promise),
    ("backup_join_consent_cursor", Rebuilt),
    ("backup_join_offers", Promise),
    ("backup_pause", Promise),
    ("backup_plane_wipe_pending", Promise),
    ("backup_run_history", Rebuilt),
    ("backup_usage_samples", Rebuilt),
    ("backup_wipe_journal", Promise),
    ("capture_attempt_latch", Rebuilt),
    ("ceremony_scrub_pending", Promise),
    ("cloud_state", Promise),
    ("completed_tail_uploads", Upload),
    // A map whose chunks don't add up counts as no map, and the next backup makes it
    // from the published one.
    ("dedup_map_chunks", Rebuilt),
    ("dedup_map_meta", Rebuilt),
    ("deleted_restore_points", Promise),
    ("descriptor_rejection_latch", Rebuilt),
    ("descriptor_rejection_modules", Rebuilt),
    ("enrollment_challenges", Promise),
    ("enrollment_intents", Promise),
    ("fork_nonces", Upload),
    ("fragment_computer_boxes", Promise),
    ("fragment_deletion_keys", Promise),
    ("fragment_seeded_hub", Promise),
    ("generation_retirement_tombstones", Guarded),
    ("generation_seq_watermark", Promise),
    ("generation_status_counts", Sum),
    ("generations", Backup),
    ("journal_chain", Promise),
    ("last_publish_failure", Rebuilt),
    ("lease_state", Upload),
    ("lost_computers", Promise),
    ("page_db_slab_deaths", Rebuilt),
    ("pending_enrollment", Promise),
    ("pending_purge", Promise),
    ("pending_recovery_confirm", Promise),
    ("pending_tail_claims", Upload),
    ("project_file_baselines", ProjectFile),
    ("project_file_log", Rebuilt),
    ("project_file_machines", Promise),
    ("project_file_sources", Promise),
    ("publication_attempts", Backup),
    ("publication_claim_batches", Backup),
    ("publication_replan_exclusions", Backup),
    ("publication_reservations", Backup),
    ("publication_sources", Backup),
    ("publication_upload_receipts", Backup),
    ("published_history_summary", Sum),
    ("recovery_code_record", Promise),
    ("request_keys", Promise),
    ("restore_journal", Promise),
    ("restore_run_details", Promise),
    ("restore_unit_runs", Promise),
    ("restored_module_authors", Promise),
    ("revoke_journal", Promise),
    ("root_store", Promise),
    ("rotation_wal", Promise),
    ("scheduled_verify_runs", Rebuilt),
    ("session_accepted_hub_imports", Promise),
    ("session_activity_v3", Rebuilt),
    ("session_archive_import_uploads", Promise),
    ("session_archive_jobs", Promise),
    ("session_archive_records", Promise),
    ("session_archive_restore_links", Promise),
    ("session_archive_restore_proofs", Promise),
    ("session_cas_intents_v3", Upload),
    ("session_checkpoints", Upload),
    ("session_confirmed_state", Upload),
    ("session_container_deletion_numbers", Promise),
    ("session_container_records", Promise),
    // Dropping the note only forces read-back and verification of the journal.
    ("session_cloud_tails", Upload),
    ("session_container_removals", Promise),
    ("session_container_replacements", Promise),
    ("session_cut_cancelled_floors", Promise),
    ("session_cut_containers", Promise),
    ("session_cut_generations", Promise),
    // Without the owner, a handoff mark stays closed, which is the careful side.
    ("session_cut_owners", Rebuilt),
    ("session_cut_parts", Promise),
    ("session_cut_stream_baselines", Promise),
    ("session_cuts", Promise),
    ("session_deferred_receiver_replacements", Upload),
    ("session_discard_requests", Promise),
    ("session_fragment_binds", Promise),
    ("session_fragment_checkpoints", Guarded),
    ("session_fragment_move_records", Promise),
    ("session_fragment_parts", Guarded),
    ("session_generation_record_index", History),
    ("session_generation_stream_floors", History),
    ("session_generation_stream_offsets", History),
    ("session_generation_wal_records", History),
    ("session_handed_off", Promise),
    ("session_held_ranges", Promise),
    ("session_history_generations", Promise),
    ("session_hub_handoff_progress", Promise),
    ("session_hub_latches", Promise),
    ("session_hub_object_receipts", Promise),
    ("session_hub_object_tokens", Promise),
    ("session_hub_outstanding_deletes", Promise),
    ("session_hub_payload_pins", Promise),
    ("session_hub_receiver_fences", Promise),
    ("session_hub_receiver_reservations", Promise),
    ("session_hub_takeover_jobs", Promise),
    ("session_hub_takeover_streams", Promise),
    ("session_hub_upload_jobs", Promise),
    ("session_idle_release_guard", Rebuilt),
    ("session_in_place_takeovers", Promise),
    // The chat is compared with its cloud copy again, and a tail that can't be read
    // gets its full wait again.
    ("session_journal_losses", Upload),
    ("session_journal_observations", Upload),
    ("session_live_generations", Promise),
    ("session_local_authority", Promise),
    ("session_local_only_floors", Guarded),
    ("session_lost_prefixes", Guarded),
    ("session_module_trims", Promise),
    ("session_original_record_index", History),
    ("session_original_stream_floors", History),
    ("session_original_stream_offsets", History),
    ("session_original_wal_records", History),
    ("session_prefix_note_refresh", Upload),
    ("session_prefix_notes", Upload),
    ("session_protected_unions", Upload),
    ("session_released_cuts", Promise),
    ("session_roots", Upload),
    ("session_sequence_floors", History),
    ("session_staged_archive_restore_links", Promise),
    ("session_staged_live_revisions", Promise),
    ("session_staged_takeover_jobs", Promise),
    ("session_staged_takeover_streams", Promise),
    ("session_trim_requests", Upload),
    ("session_unexplained_prefix_records", Guarded),
    ("session_upload_receipts_v3", Upload),
    ("session_verified_heads", Rebuilt),
    ("session_watermarks", Upload),
    ("session_writer_schedule", Rebuilt),
    ("writer_claim_watermarks", Upload),
    ("writer_fold_state", Upload),
    ("writer_fold_watermarks", Upload),
    ("writer_upload_watermarks", Upload),
];

/// The same for the library.
pub(super) fn rules() -> &'static [TableRule] {
    static RULES: LazyLock<Vec<TableRule>> = LazyLock::new(|| {
        TABLES
            .iter()
            .map(|(name, group)| TableRule {
                name,
                kind: group.kind(),
            })
            .collect()
    });
    &RULES
}

/// The entry of a table, with a name that lives as long as the program.
pub(super) fn entry(table: &str) -> Option<(&'static str, Group)> {
    TABLES.iter().copied().find(|(name, _)| *name == table)
}
