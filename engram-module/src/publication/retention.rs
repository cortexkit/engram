use crate::*;

impl EngramState {
    pub(crate) fn keeps_unreadable_waiting_backup(&self, seq: u64) -> bool {
        let skipped = self
            .unreadable_waiting_backups
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&seq);
        skipped
            || self.health_cache.read().is_ok_and(|health| {
                health.last_publish_failure.as_ref().is_some_and(|failure| {
                    failure.generation_seq == seq && failure.code == "staging_missing"
                })
            })
    }

    /// At boot, remove generation-shaped staging directories that no ledger
    /// row can reach. Generation rows are committed only after the complete
    /// journal, so a missing row proves capture never crossed its commit point.
    /// Non-generation namespaces such as `restore-unit` are left untouched.
    pub(crate) fn reclaim_unindexed_staging(&self) -> Vec<PathBuf> {
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return Vec::new();
        };
        let Ok(pub_ids) = store.generation_pub_ids() else {
            // A partial view of the ledger cannot authorize deletion.
            return Vec::new();
        };
        let indexed: std::collections::BTreeSet<[u8; 16]> = pub_ids.into_iter().collect();
        let staging_root = kf.data_dir().join("staging");
        let Ok(entries) = std::fs::read_dir(&staging_root) else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let path = entry.path();
            let Some(pub_id) = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(hex_to_16)
            else {
                continue;
            };
            if indexed.contains(&pub_id) {
                continue;
            }
            if std::fs::remove_dir_all(&path).is_ok() {
                removed.push(path);
            }
        }
        removed
    }

    /// Sweep every STALE staged-unpublished generation: DELETE the
    /// generations row + its store-level dependents (staging_journal,
    /// restore_unit_runs) and remove the on-disk staging dir. Logs one line
    /// per swept generation (eprintln, matching the boot plaintext sweep
    /// style). A full backup overtaken only by a partial one is kept. Called after successful publication; boot and scheduler admission
    /// preserve complete obsolete plans as signals that recapture is needed.
    pub(crate) fn sweep_stale_generations(
        &self,
        store: &engram_store::EngramStore,
        kf: &keystore::KeystoreFile,
    ) {
        let Some(ks) = self.enrollment() else {
            return;
        };
        let newest_published = match store.newest_publication_head() {
            Ok(generation) => generation,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "outdated waiting backups are kept, because the newest uploaded backup could \
                    not be read"
                );
                return;
            }
        };
        let unpublished = match store.list_unpublished_generations() {
            Ok(rows) => rows,
            Err(_) => return,
        };
        for generation in &unpublished {
            let unreadable = self.keeps_unreadable_waiting_backup(generation.device_seq);
            if unreadable
                && !newest_published.as_ref().is_some_and(|head| {
                    head.device_seq > generation.device_seq
                        && store
                            .generation(Some(head.device_seq))
                            .is_ok_and(|row| row.is_some_and(|row| row.full_backup))
                })
            {
                continue;
            }
            // Read the sealed staging journal the same way publish_generation
            // does: resume under the generation's capture-time BMK + epoch.
            let staging_dir = kf
                .data_dir()
                .join("staging")
                .join(hex16(&generation.pub_id));
            let journal = match ks
                .bmk_for_epoch(generation.key_epoch)
                .filter(|_| !unreadable)
            {
                None => None,
                Some(bmk) => {
                    let staging = engram_core::staging::Staging {
                        bmk: &bmk,
                        // Only `resume` runs on this staging, which reads the journal and
                        // never chunks, so the chunker key is not consulted.
                        chunker_bmk_epoch0: &bmk,
                        account_id: ks.account_id,
                        keyset_id: ks.keyset_id,
                        key_epoch: generation.key_epoch,
                        dir: staging_dir.clone(),
                    };
                    match staging.resume() {
                        Ok(journal) => Some(journal),
                        Err(engram_core::staging::StageError::Incomplete)
                        | Err(engram_core::staging::StageError::Envelope(_)) => None,
                        Err(error) => {
                            // A scheduler or post-publish sweep must keep making
                            // progress, but an unknown journal state cannot justify deletion.
                            tracing::warn!(
                                generation_ref = generation.device_seq,
                                pub_id = %hex16(&generation.pub_id),
                                error = ?error,
                                "a waiting backup is kept, because its working record could not \
                                be read"
                            );
                            continue;
                        }
                    }
                }
            };
            if !Self::generation_is_stale(journal.as_ref(), newest_published.as_ref()) {
                continue;
            }
            if Self::superseded_only_by_a_partial_backup(
                store,
                generation,
                newest_published.as_ref(),
            ) {
                tracing::debug!(
                    generation_ref = generation.device_seq,
                    "a waiting full backup is kept, because only a partial backup is newer"
                );
                continue;
            }
            // Stale: retire the row, its store dependents, and the staging dir.
            if let Err(error) =
                store.delete_generation(generation.device_seq, "stale_generation_sweep")
            {
                tracing::warn!(
                    generation_ref = generation.device_seq,
                    error = %error,
                    "could not remove an outdated waiting backup; trying again later"
                );
            } else {
                // With the row gone, a directory left behind here is
                // unindexed staging, which the boot reclaim removes.
                if let Err(error) = std::fs::remove_dir_all(&staging_dir) {
                    if error.kind() != std::io::ErrorKind::NotFound {
                        tracing::warn!(
                            path = %staging_dir.display(),
                            error = %error,
                            "could not remove the files of an outdated waiting backup"
                        );
                    }
                }
                tracing::info!(
                    generation_ref = generation.device_seq,
                    pub_id = %hex16(&generation.pub_id),
                    "removed an outdated waiting backup"
                );
            }
        }
    }
}
