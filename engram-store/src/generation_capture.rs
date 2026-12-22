use super::{
    decode_generation, invalid_fold_data, sql_u64, ChunkPolicy, EngramStore, EngramStoreError,
    GenerationCaptureSkip, GenerationClosureAccounting, GenerationReservation, GenerationRow,
    GENERATION_COLUMNS,
};
use rusqlite::{params, OptionalExtension};

/// How the capture that produced a generation was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationTrigger {
    Scheduled,
    Manual,
}

impl GenerationTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Manual => "manual",
        }
    }

    pub(super) fn parse(value: &str) -> rusqlite::Result<Self> {
        match value {
            "scheduled" => Ok(Self::Scheduled),
            "manual" => Ok(Self::Manual),
            _ => Err(invalid_fold_data("unknown generation trigger")),
        }
    }
}

/// How much of this computer the capture behind a generation covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationScope {
    /// Every module and every listed project folder, as the nightly backup
    /// takes them.
    Full,
    /// One project or one named module. Anything else in the generation was
    /// carried from an earlier one, so it says nothing about the state of the
    /// rest of this computer.
    Partial,
}

impl EngramStore {
    /// Record a completed full generation when its capture trigger is unknown.
    #[allow(clippy::too_many_arguments)]
    pub fn record_generation_full(
        &self,
        reservation: GenerationReservation,
        pub_id: [u8; 16],
        commit_hash: [u8; 32],
        manifest_object_id: [u8; 16],
        key_epoch: u32,
        chunk_policy: ChunkPolicy,
        entry_count: u64,
        staged_bytes: u64,
        capture_skips: &[GenerationCaptureSkip],
        closure_accounting: Option<&GenerationClosureAccounting>,
    ) -> Result<u64, EngramStoreError> {
        self.record_generation_with_trigger(
            reservation,
            pub_id,
            commit_hash,
            manifest_object_id,
            key_epoch,
            chunk_policy,
            entry_count,
            staged_bytes,
            capture_skips,
            closure_accounting,
            None,
            GenerationScope::Full,
        )
    }

    /// Commit the generation, its capture trigger, and the measurements from
    /// its sealed manifest together, so a crash cannot leave partial accounting.
    #[allow(clippy::too_many_arguments)]
    pub fn record_generation_with_trigger(
        &self,
        reservation: GenerationReservation,
        pub_id: [u8; 16],
        commit_hash: [u8; 32],
        manifest_object_id: [u8; 16],
        key_epoch: u32,
        chunk_policy: ChunkPolicy,
        entry_count: u64,
        staged_bytes: u64,
        capture_skips: &[GenerationCaptureSkip],
        closure_accounting: Option<&GenerationClosureAccounting>,
        trigger: Option<GenerationTrigger>,
        scope: GenerationScope,
    ) -> Result<u64, EngramStoreError> {
        let device_seq = reservation.device_seq;
        let capture_skips_json = serde_json::to_vec(capture_skips).map_err(|error| {
            EngramStoreError::InvalidData(format!("serializing capture skips: {error}"))
        })?;
        let closure_entries_json = closure_accounting
            .map(|accounting| serde_json::to_vec(&accounting.entry_objects))
            .transpose()
            .map_err(|error| {
                EngramStoreError::InvalidData(format!("serializing entry references: {error}"))
            })?;
        let generation_closure_objects = closure_accounting
            .map(|accounting| sql_u64(accounting.objects))
            .transpose()?;
        let reused_objects = closure_accounting
            .map(|accounting| sql_u64(accounting.reused_objects))
            .transpose()?;
        let entry_new_json = closure_accounting
            .and_then(|accounting| accounting.entry_new.as_ref())
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|error| {
                EngramStoreError::InvalidData(format!(
                    "serializing entry fresh accounting: {error}"
                ))
            })?;
        let new_objects = closure_accounting
            .and_then(|accounting| {
                accounting.new_objects.or_else(|| {
                    accounting
                        .entry_new
                        .as_ref()
                        .map(|map| map.values().map(|e| e.new_objects).sum::<u64>())
                })
            })
            .map(sql_u64)
            .transpose()?;
        let new_bytes = closure_accounting
            .and_then(|accounting| {
                accounting.new_bytes.or_else(|| {
                    accounting
                        .entry_new
                        .as_ref()
                        .map(|map| map.values().map(|e| e.new_bytes).sum::<u64>())
                })
            })
            .map(sql_u64)
            .transpose()?;
        self.with_conn_fenced(|conn| {
            let seq = sql_u64(device_seq)?;
            let trigger = trigger.map(GenerationTrigger::as_str);
            let (column, value) = if trigger.is_some() { (", trigger", ", ?16") } else { ("", "") };
            let chunk_policy = chunk_policy.as_str();
            let entry_count = sql_u64(entry_count)?;
            let staged_bytes = sql_u64(staged_bytes)?;
            let values = params![seq, pub_id, commit_hash, manifest_object_id, key_epoch,
                chunk_policy, entry_count, staged_bytes, capture_skips_json,
                generation_closure_objects, closure_entries_json, reused_objects, new_objects,
                new_bytes, entry_new_json, trigger];
            conn.execute(
                &format!(
                    "INSERT INTO generations
                     (device_seq, pub_id, commit_hash, manifest_object_id, key_epoch, chunk_policy,
                      entry_count, staged_bytes, published, created_at, capture_skips_json,
                      generation_closure_objects, generation_closure_entries_json, reused_objects,
                      new_objects, new_bytes, generation_entry_new_json{column})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, unixepoch(), ?9, ?10, ?11, ?12, ?13, ?14, ?15{value})"
                ),
                &values[..15 + usize::from(trigger.is_some())],
            )?;
            if scope == GenerationScope::Partial {
                // Only a full capture reads every module's catalog, so only one
                // can prove a rejected catalog was repaired. Move an active
                // rejection along with this generation, before the watermark
                // advances, or the generation would read as that proof.
                conn.execute(
                    "UPDATE descriptor_rejection_latch SET rejected_generation=?1
                      WHERE id=1 AND COALESCE(rejected_generation,0) >=
                          (SELECT captured_through FROM generation_seq_watermark WHERE id=1)",
                    params![seq],
                )?;
            }
            conn.execute("UPDATE generation_seq_watermark SET captured_through=MAX(captured_through,?1) WHERE id=1", params![seq])?;
            Ok(device_seq)
        })
    }

    /// Read one generation and its capture trigger in one lookup. A row
    /// written by an older daemon has no trigger.
    pub fn generation_with_trigger(
        &self,
        seq: u64,
    ) -> Result<Option<(GenerationRow, Option<GenerationTrigger>)>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    &format!(
                        "SELECT {GENERATION_COLUMNS}, trigger FROM generations WHERE device_seq=?1"
                    ),
                    params![sql_u64(seq)?],
                    |row| {
                        let trigger = row
                            .get::<_, Option<String>>(19)?
                            .as_deref()
                            .map(GenerationTrigger::parse)
                            .transpose()?;
                        Ok((decode_generation(row)?, trigger))
                    },
                )
                .optional()
            })
            .map_err(Into::into)
    }
}
