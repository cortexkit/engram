//! Opaque records store caller-provided values encrypted in the cloud. Their
//! durable local copies, version floors and pending-write marks are separate
//! from the identity log.
use super::*;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Pending {
    write_id: [u8; 16],
    expected_version: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Copy {
    version: u64,
    body: Vec<u8>,
    author: [u8; 16],
}

#[derive(Default, Serialize, Deserialize)]
struct Stored {
    copy: Option<Copy>,
    floor: u64,
    pending: Option<Pending>,
}

/// Serializes durable read/modify/write, without holding a lock over cloud IO.
#[derive(Default)]
pub struct LocalRecords(Mutex<()>);

fn view(copy: Option<&Copy>, self_author: &[u8; 16], stale: bool) -> Value {
    match copy {
        Some(copy) => {
            json!({"absent":false,"version":copy.version,"body":hex(&copy.body),"author":hex(&copy.author),"self_author":hex(self_author),"stale":stale})
        }
        None => {
            json!({"absent":true,"version":0,"body":null,"author":null,"self_author":hex(self_author),"stale":stale})
        }
    }
}

impl LocalRecords {
    fn path(root: &Path, row: &[u8; 32]) -> PathBuf {
        root.join("records").join(format!("{}.json", hex(row)))
    }
    fn load(root: &Path, row: &[u8; 32]) -> Result<Stored> {
        match std::fs::read(Self::path(root, row)) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| refusal("unavailable")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Stored::default()),
            Err(_) => Err(refusal("unavailable")),
        }
    }
    fn update<T>(
        &self,
        root: &Path,
        row: &[u8; 32],
        change: impl FnOnce(&mut Stored) -> Result<T>,
    ) -> Result<T> {
        let _guard = self.0.lock().map_err(|_| refusal("unavailable"))?;
        let mut stored = Self::load(root, row)?;
        let result = change(&mut stored)?;
        let path = Self::path(root, row);
        let dir = path.parent().ok_or_else(|| refusal("unavailable"))?;
        let persist = || -> std::io::Result<()> {
            use std::io::Write;
            engram_core::private_fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
            // A unique, owner-only temporary file prevents publishing another
            // writer's partial copy. The shared replace flushes it, renames it
            // and confirms the directory; any error, including an unconfirmed
            // barrier, refuses the update so no write is reported committed.
            let mut nonce = [0u8; 8];
            getrandom::getrandom(&mut nonce).map_err(|e| std::io::Error::other(e.to_string()))?;
            let temp = path.with_extension(format!("tmp-{}-{}", std::process::id(), hex(&nonce)));
            let body = serde_json::to_vec(&stored)?;
            engram_core::durability::replace(&temp, &path, |file| file.write_all(&body))
        };
        persist().map_err(|_| refusal("unavailable"))?;
        Ok(result)
    }
    fn cached(&self, root: &Path, row: &[u8; 32], self_author: &[u8; 16]) -> Result<Value> {
        let _guard = self.0.lock().map_err(|_| refusal("unavailable"))?;
        Self::local_view(&Self::load(root, row)?, self_author)
    }
    /// The answer served from the local copy instead of the cloud, marked
    /// stale. A write whose outcome is still unknown may have replaced that
    /// copy, so a pending write refuses instead and names itself.
    fn local_view(stored: &Stored, self_author: &[u8; 16]) -> Result<Value> {
        if let Some(pending) = &stored.pending {
            return Err(json!({"error":"unavailable","pending_write_id":hex(&pending.write_id)}));
        }
        Ok(view(stored.copy.as_ref(), self_author, true))
    }
    /// The newest version this device has confirmed for the row. A read
    /// takes it before asking the cloud and later judges the cloud's answer
    /// against it, so that a write this module confirms while the read is in
    /// flight cannot make the read's older answer look like a rollback.
    fn floor(&self, root: &Path, row: &[u8; 32]) -> Result<u64> {
        let _guard = self.0.lock().map_err(|_| refusal("unavailable"))?;
        Ok(Self::load(root, row)?.floor)
    }
    fn pending(&self, root: &Path, row: &[u8; 32], pending: &Pending) -> Result<Option<Pending>> {
        self.update(root, row, |stored| {
            let previous = stored.pending.clone();
            if !stored
                .pending
                .as_ref()
                .is_some_and(|p| p.expected_version > pending.expected_version)
            {
                stored.pending = Some(pending.clone());
            }
            Ok(previous)
        })
    }
    fn refused(
        &self,
        root: &Path,
        row: &[u8; 32],
        pending: &Pending,
        previous: Option<Pending>,
    ) -> Result<()> {
        self.update(root, row, |stored| {
            // Restore the previous pending-write mark only if this attempt's mark
            // is still current, so a refusal cannot undo a newer attempt.
            // A retry after a lost reply keeps its own pending-write mark.
            if stored.pending.as_ref() == Some(pending) {
                stored.pending = previous;
            }
            Ok(())
        })
    }
    fn outcome(&self, root: &Path, row: &[u8; 32], pending: &Pending, copy: Copy) -> Result<()> {
        self.update(root, row, |stored| {
            if stored.pending.as_ref() == Some(pending) {
                stored.pending = None;
            }
            // Replaying an old receipt confirms that particular record write;
            // it must not overwrite a newer version of the locally cached row.
            if copy.version >= stored.floor {
                stored.floor = copy.version;
                stored.copy = Some(copy);
            }
            Ok(())
        })
    }
    /// Records the cloud's answer `copy` to a read that began when the row's
    /// floor was `floor_before_read`. An answer below that floor means the
    /// cloud rolled back. An answer at or above it but below the current
    /// floor is only stale: this module confirmed a newer version while the
    /// read was in flight, so the read answers from that newer local copy as
    /// `local_view` does (stale, or `unavailable` while a write is pending).
    fn confirmed(
        &self,
        root: &Path,
        row: &[u8; 32],
        copy: Option<Copy>,
        self_author: &[u8; 16],
        floor_before_read: u64,
    ) -> Result<Value> {
        self.update(root, row, |stored| {
            let version = copy.as_ref().map_or(0, |copy| copy.version);
            if version < floor_before_read {
                return Err(refusal("verify_failed"));
            }
            if version < stored.floor {
                return Self::local_view(stored, self_author);
            }
            if stored
                .pending
                .as_ref()
                .is_some_and(|p| version > p.expected_version)
            {
                stored.pending = None;
            }
            stored.floor = version;
            stored.copy = copy;
            Ok(view(stored.copy.as_ref(), self_author, false))
        })
    }
}

impl Context<'_> {
    pub(super) fn record(
        &self,
        transport: &dyn Transport,
        method: &str,
        params: &Value,
        prepared: bool,
    ) -> Result<Value> {
        let stable = self.stable()?;
        if method == "record.read_many" {
            let subjects = params["subjects"]
                .as_array()
                .ok_or_else(|| invalid_field("subjects"))?;
            if !(1..=64).contains(&subjects.len()) {
                return Err(invalid_field("subjects"));
            }
            let rows = subjects
                .iter()
                .map(|subject| {
                    let subject = record_subject(
                        subject.as_str().ok_or_else(|| invalid_field("subjects"))?,
                        "subjects",
                    )?;
                    Ok(stable.record_row_key(&subject))
                })
                .collect::<Result<Vec<_>>>()?;
            return self.record_reads(transport, &rows, true);
        }
        let subject = record_subject(text(params, "subject")?, "subject")?;
        let row = stable.record_row_key(&subject);
        if method == "record.read" {
            return self.record_reads(transport, &[row], false);
        }
        let write_id = id(params, "write_id")?;
        let expected_version = number(params, "expected_version")?;
        let version = expected_version
            .checked_add(1)
            .ok_or_else(|| invalid_field("expected_version"))?;
        let body = capped(params, "body", limits::RECORD_DATA_CAP)?;
        let digest = stable
            .request_digest(&DigestRequest::Record {
                id: &write_id,
                signer: &self.ks.device_pseudonym,
                expected_version,
                row_key: &row,
                body: &body,
            })
            .map_err(crypto)?;
        if !prepared {
            if let Some(ks) = transport.prepare()? {
                return Context {
                    ks: &ks,
                    root: self.root,
                    records: self.records,
                }
                .execute_prepared(transport, method, params, true);
            }
        }
        let envelope = seal_record(
            RecordHeader {
                common: self.common()?,
                row_key: row,
                version,
            },
            &body,
            &self
                .ks
                .write_key()
                .ok_or_else(|| refusal("key_unavailable"))?
                .1,
            &ed25519_dalek::SigningKey::from_bytes(&self.ks.device_seed),
        )
        .map_err(crypto)?;
        let pending = Pending {
            write_id,
            expected_version,
        };
        let previous = self.records.pending(self.root, &row, &pending)?;
        let reply = transport.request(
            "record/cas",
            Some(
                RecordMutationRequest {
                    request_id: write_id,
                    digest,
                    envelope,
                }
                .encode(),
            ),
        );
        let reply = match reply {
            Err(error) if error["error"] != "unavailable" => {
                self.records.refused(self.root, &row, &pending, previous)?;
                return Err(error);
            }
            reply => reply?,
        };
        let returned = reply["version"]
            .as_u64()
            .ok_or_else(|| refusal("verify_failed"))?;
        if returned != version {
            return Err(refusal("verify_failed"));
        }
        self.records.outcome(
            self.root,
            &row,
            &pending,
            Copy {
                version: returned,
                body,
                author: self.ks.device_pseudonym,
            },
        )?;
        Ok(json!({"version":returned}))
    }
}

fn record_subject(subject: &str, field: &str) -> Result<RecordSubject> {
    RecordSubject::parse(subject).map_err(|e| match e {
        wire::Error::InvalidSubject => invalid_field(field),
        e => crypto(e),
    })
}

impl Context<'_> {
    fn record_reads(
        &self,
        transport: &dyn Transport,
        row_keys: &[[u8; 32]],
        many: bool,
    ) -> Result<Value> {
        // Taken before the cloud request: see `LocalRecords::floor`.
        let floors = row_keys
            .iter()
            .map(|row| self.records.floor(self.root, row))
            .collect::<Vec<_>>();
        let reply = if many {
            let payload =
                json!({"row_keys": row_keys.iter().map(|row| hex(row)).collect::<Vec<_>>()});
            transport.request(
                "record/read_many",
                Some(serde_json::to_vec(&payload).map_err(|_| invalid_field("subjects"))?),
            )
        } else {
            transport.request(&format!("record/{}", hex(&row_keys[0])), None)
        };
        let reply = match reply {
            Err(e) if e["error"] == "unavailable" => return self.record_cached(row_keys, many),
            other => other?,
        };
        let rows = if many {
            let rows = reply["rows"]
                .as_array()
                .ok_or_else(|| refusal("verify_failed"))?;
            let next = reply.get("next").ok_or_else(|| refusal("verify_failed"))?;
            if rows.len() > row_keys.len()
                || (rows.len() < row_keys.len() && next.as_u64() != Some(rows.len() as u64))
                || (rows.len() == row_keys.len() && !next.is_null())
            {
                return Err(refusal("verify_failed"));
            }
            rows.clone()
        } else {
            vec![reply]
        };
        let chain = match transport.chain() {
            Err(e) if e["error"] == "unavailable" => return self.record_cached(row_keys, many),
            other => other?,
        };
        // Decode the whole Worker prefix before replaying: all signed heads
        // share one verification pass, including when one row is malformed.
        let decoded = rows
            .iter()
            .map(|row| {
                let version = row["version"]
                    .as_u64()
                    .ok_or_else(|| refusal("verify_failed"))?;
                let envelope = if version == 0 {
                    None
                } else {
                    Some(
                        bytes(row, "envelope")
                            .map_err(|_| refusal("verify_failed"))
                            .and_then(|wire| {
                                RecordEnvelope::decode(&wire).map_err(|_| refusal("verify_failed"))
                            })?,
                    )
                };
                Ok((version, envelope))
            })
            .collect::<Vec<Result<(u64, Option<RecordEnvelope>)>>>();
        let mut heads = BTreeSet::from([self.ks.control_head]);
        heads.extend(decoded.iter().filter_map(|row| {
            row.as_ref()
                .ok()
                .and_then(|(_, envelope)| envelope.as_ref().map(|e| e.header.common.control_head))
        }));
        let verified = VerifiedChain::replay(&chain, &heads);
        let mut entries = Vec::new();
        let mut used = 0;
        for ((row_key, decoded), floor) in row_keys.iter().zip(decoded).zip(floors) {
            let copy = (|| {
                let verified = verified.as_ref().map_err(Clone::clone)?;
                if verified.account_id != self.ks.account_id
                    || verified.rosters.get(&self.ks.control_head).map(|r| r.0)
                        != Some(self.ks.control_seq)
                {
                    return Err(refusal("verify_failed"));
                }
                let (version, envelope) = decoded?;
                let Some(envelope) = envelope else {
                    return Ok(None);
                };
                let common = &envelope.header.common;
                let (seq, roster) = verified
                    .rosters
                    .get(&common.control_head)
                    .ok_or_else(|| refusal("verify_failed"))?;
                let author = roster
                    .get(&common.signer)
                    .ok_or_else(|| refusal("verify_failed"))?;
                if common.account_id != self.ks.account_id || *seq != common.control_seq {
                    return Err(refusal("verify_failed"));
                }
                let body = open_record(&envelope, row_key, version, |e| self.ks.bmk_for_epoch(e))
                    .map_err(crypto)?;
                Ok(Some(Copy {
                    version,
                    body,
                    author: *author,
                }))
            })();
            let size = copy
                .as_ref()
                .ok()
                .and_then(|c| c.as_ref())
                .map_or(0, |c| c.body.len());
            if !entries.is_empty() && used + size > limits::PAGE_DATA_CAP {
                break;
            }
            used += size;
            entries.push(copy.and_then(|copy| {
                self.records
                    .confirmed(self.root, row_key, copy, &self.ks.device_pseudonym, floor?)
            }));
        }
        record_page(entries, row_keys.len(), many)
    }
    fn record_cached(&self, row_keys: &[[u8; 32]], many: bool) -> Result<Value> {
        let mut entries = Vec::new();
        let mut used = 0;
        for row in row_keys {
            let entry = self
                .records
                .cached(self.root, row, &self.ks.device_pseudonym);
            let size = entry
                .as_ref()
                .ok()
                .and_then(|e| e["body"].as_str())
                .map_or(0, |body| body.len() / 2);
            if !entries.is_empty() && used + size > limits::PAGE_DATA_CAP {
                break;
            }
            used += size;
            entries.push(entry);
        }
        record_page(entries, row_keys.len(), many)
    }
}

fn record_page(entries: Vec<Result<Value>>, requested: usize, many: bool) -> Result<Value> {
    if !many {
        return entries
            .into_iter()
            .next()
            .ok_or_else(|| refusal("verify_failed"))?;
    }
    let next = (entries.len() < requested).then_some(entries.len());
    let entries = entries
        .into_iter()
        .map(|entry| match entry {
            Ok(entry) => entry,
            Err(error) => {
                let body = error_body(error);
                json!({"error":{"code":body["code"],"detail":body["detail"]}})
            }
        })
        .collect::<Vec<_>>();
    Ok(json!({"entries":entries,"next":next}))
}

#[cfg(test)]
mod tests;
