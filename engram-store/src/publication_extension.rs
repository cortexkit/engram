//! Moving a publication's reservation to a later end.
//!
//! A stored reservation and its claim batches never change otherwise: a resumed
//! upload has to repeat exactly what the cloud agreed to. The cloud can agree to
//! a later end, though, and then answers the same claims with new receipts.

use super::*;

/// A reservation that the cloud holds for a backup that isn't uploaded yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingReservation {
    pub reservation: PublicationReservationRow,
    pub key_epoch: u32,
    /// The published generations it may reuse, as they were sent to the cloud.
    pub sources_json: Vec<u8>,
}

impl EngramStore {
    pub fn rotate_publication_attempt(
        &self,
        generation_seq: u64,
        expected_pub_id: [u8; 16],
        next_pub_id: [u8; 16],
    ) -> Result<PublicationAttemptRow, EngramStoreError> {
        self.rotate_publication_attempt_with_sources(
            generation_seq,
            expected_pub_id,
            next_pub_id,
            None,
        )
    }

    /// A recapture is not needed to rotate an unclaimed reservation. Preserve
    /// any sources the capture selected when changing the attempt's identity.
    pub fn rotate_publication_attempt_with_sources(
        &self,
        generation_seq: u64,
        expected_pub_id: [u8; 16],
        next_pub_id: [u8; 16],
        captured_sources: Option<&[u8]>,
    ) -> Result<PublicationAttemptRow, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE publication_attempts
                 SET pub_id=?1,attempt=attempt+1
                 WHERE generation_seq=?2 AND pub_id=?3",
                params![next_pub_id, sql_u64(generation_seq)?, expected_pub_id],
            )?;
            let stored = conn.query_row(
                "SELECT pub_id,attempt FROM publication_attempts WHERE generation_seq=?1",
                params![sql_u64(generation_seq)?],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
            )?;
            if changed == 0 && stored.0 != next_pub_id.to_vec() {
                return Err(store_conflict("publication attempt identity changed"));
            }
            for table in [
                "publication_claim_batches",
                "publication_reservations",
                "publication_sources",
                "publication_upload_receipts",
            ] {
                conn.execute(
                    &format!("DELETE FROM {table} WHERE pub_id=?1"),
                    params![expected_pub_id],
                )?;
            }
            if changed != 0 {
                if let Some(sources) = captured_sources {
                    conn.execute(
                        "INSERT INTO publication_sources(pub_id,sources_json) VALUES(?1,?2)",
                        params![next_pub_id, sources],
                    )?;
                }
            }
            Ok(PublicationAttemptRow {
                generation_seq,
                pub_id: fixed_bytes(stored.0, "publication attempt id")?,
                attempt: u32::try_from(stored.1)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(1, stored.1))?,
            })
        })
    }

    /// Record the later end that the cloud has confirmed. Two callers may ask
    /// the cloud at the same time, so the later of their answers is kept.
    pub fn extend_publication_reservation(
        &self,
        pub_id: [u8; 16],
        expires_at: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE publication_reservations SET expires_at=MAX(expires_at,?2) WHERE pub_id=?1",
                params![pub_id, sql_u64(expires_at)?],
            )?;
            if changed != 1 {
                return Err(store_conflict("publication reservation missing"));
            }
            Ok(())
        })
    }

    /// Replace the receipts of a stored claim batch with those for its later
    /// end. The claims themselves must be the stored ones.
    pub fn refresh_publication_claim_batch(
        &self,
        batch: &PublicationClaimBatchRow,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let changed = conn.execute(
                "UPDATE publication_claim_batches SET reply_json=?4
                 WHERE pub_id=?1 AND batch_seq=?2 AND claims_json=?3",
                params![
                    batch.pub_id,
                    sql_u64(batch.batch_seq)?,
                    batch.claims_json,
                    batch.reply_json,
                ],
            )?;
            if changed != 1 {
                return Err(store_conflict("publication claim batch differs"));
            }
            Ok(())
        })
    }

    /// The reservations that the cloud confirmed for backups that still wait to
    /// upload. A backup older than the published one can't upload any more, and
    /// its reservation must not take up the account's storage for longer.
    pub fn waiting_publication_reservations(
        &self,
    ) -> Result<Vec<WaitingReservation>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT r.pub_id,r.bytes,r.expires_at,s.sources_json,g.key_epoch
                 FROM generations AS g
                 LEFT JOIN publication_attempts AS a ON a.generation_seq=g.device_seq
                 JOIN publication_reservations AS r ON r.pub_id=COALESCE(a.pub_id,g.pub_id)
                 JOIN publication_sources AS s ON s.pub_id=r.pub_id
                 WHERE g.published=0 AND s.reserved=1 AND g.device_seq >
                     COALESCE((SELECT MAX(device_seq) FROM generations WHERE published=1),0)
                 ORDER BY g.device_seq",
            )?;
            let rows = statement.query_map([], |row| {
                Ok(WaitingReservation {
                    reservation: PublicationReservationRow {
                        pub_id: row.get(0)?,
                        bytes: row.get::<_, i64>(1)? as u64,
                        expires_at: row.get::<_, i64>(2)? as u64,
                    },
                    sources_json: row.get(3)?,
                    key_epoch: row.get(4)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()
        })?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_end_and_the_receipts_of_a_reservation_can_change() {
        let dir = crate::tests::store_dir();
        let store = EngramStore::open(&crate::tests::descriptor_at(&dir)).unwrap();
        let pub_id = [1; 16];
        let reservation = PublicationReservationRow {
            pub_id,
            bytes: 7,
            expires_at: 100,
        };
        store.put_publication_reservation(&reservation).unwrap();
        for (asked, stored) in [(200, 200), (150, 200), (300, 300)] {
            store.extend_publication_reservation(pub_id, asked).unwrap();
            let row = store.publication_reservation(pub_id).unwrap().unwrap();
            assert_eq!((row.bytes, row.expires_at), (7, stored));
        }
        assert!(store.extend_publication_reservation([2; 16], 400).is_err());

        let batch = PublicationClaimBatchRow {
            pub_id,
            batch_seq: 0,
            claims_json: b"claims".to_vec(),
            reply_json: b"first".to_vec(),
        };
        store.put_publication_claim_batch(&batch).unwrap();
        store
            .mark_publication_claim_batch_uploaded(pub_id, 0, 5)
            .unwrap();
        let later = PublicationClaimBatchRow {
            reply_json: b"later".to_vec(),
            ..batch.clone()
        };
        store.refresh_publication_claim_batch(&later).unwrap();
        assert_eq!(
            store.publication_claim_batches(pub_id).unwrap(),
            std::slice::from_ref(&later)
        );
        let other_claims = PublicationClaimBatchRow {
            claims_json: b"other".to_vec(),
            ..later
        };
        assert!(store
            .refresh_publication_claim_batch(&other_claims)
            .is_err());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn only_a_backup_newer_than_the_published_one_waits() {
        let dir = crate::tests::store_dir();
        let store = EngramStore::open(&crate::tests::descriptor_at(&dir)).unwrap();
        // The newest backup hasn't asked the cloud for a place yet.
        for (n, reserved) in [(1, true), (2, true), (3, true), (4, false)] {
            let pub_id = [n; 16];
            let seq = store
                .record_generation_full(
                    store.reserve_generation().unwrap(),
                    pub_id,
                    [n; 32],
                    [n; 16],
                    0,
                    ChunkPolicy::ContentDefined,
                    1,
                    7,
                    &[],
                    None,
                )
                .unwrap();
            store
                .put_publication_reservation(&PublicationReservationRow {
                    pub_id,
                    bytes: 7,
                    expires_at: 100,
                })
                .unwrap();
            store.put_publication_sources(pub_id, &[b'0' + n]).unwrap();
            if reserved {
                store.mark_publication_reserved(pub_id).unwrap();
            }
            if n == 2 {
                store
                    .with_conn_fenced(|conn| {
                        conn.execute(
                            "UPDATE generations SET published=1 WHERE device_seq=?1",
                            params![sql_u64(seq)?],
                        )?;
                        Ok(())
                    })
                    .unwrap();
            }
        }
        let waiting = store.waiting_publication_reservations().unwrap();
        assert_eq!(waiting.len(), 1, "{waiting:?}");
        assert_eq!(waiting[0].reservation.pub_id, [3; 16]);
        assert_eq!(waiting[0].sources_json, b"3");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}
