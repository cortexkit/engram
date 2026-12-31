use super::{
    cloud::{Gateway, Proof},
    hex_id, Backup, Failure, Opened, Result,
};
use crate::EngramState;
use engram_core::{
    backup_source::{self, BackupSource},
    commit::{AuthenticatedManifest, CommitRef},
    device_name::{self, DeviceNameRecord},
    envelope::{self, Encoding, ObjectContext, ObjectType},
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Params {
    device: Option<String>,
    cursor: Option<String>,
}

impl Params {
    pub(super) fn parse(value: Value) -> Result<Self> {
        let params: Self = serde_json::from_value(value).map_err(|_| Failure::Invalid)?;
        if params
            .device
            .as_deref()
            .is_some_and(|id| hex_id::<16>(id).is_none())
            || params
                .cursor
                .as_deref()
                .is_some_and(|cursor| !valid_cursor(cursor))
        {
            return Err(Failure::Invalid);
        }
        Ok(params)
    }
}

fn valid_cursor(cursor: &str) -> bool {
    !cursor.is_empty()
        && cursor.len() <= 256
        && cursor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Deserialize)]
pub(super) struct CloudBackup {
    #[serde(flatten)]
    ids: Ids,
    rank: u64,
    state: State,
    size_bytes: Option<u64>,
    restorable_until: Option<u64>,
}

#[derive(Deserialize)]
struct Ids {
    device: String,
    manifest_id: String,
    commit_hash: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Retained,
    Quarantined,
}

#[derive(Deserialize)]
pub(super) struct CloudPage {
    backups: Vec<CloudBackup>,
    device_names: Vec<SealedName>,
    has_two_control_slots: bool,
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct SealedName {
    device: String,
    epoch: u32,
    sealed: String,
}

pub(super) struct Root {
    pub(super) manifest: AuthenticatedManifest,
    pub(super) id: [u8; 16],
    pub(super) len: u64,
    pub(super) source: Option<BackupSource>,
}

impl CloudBackup {
    pub(super) async fn root(
        &self,
        gateway: &Gateway,
        opened: &Opened,
        proof: &Proof,
    ) -> Result<Root> {
        let id = hex_id(&self.ids.manifest_id).ok_or(Failure::Corrupt)?;
        let device = hex_id(&self.ids.device).ok_or(Failure::Corrupt)?;
        let hash = hex_id(&self.ids.commit_hash).ok_or(Failure::Corrupt)?;
        opened
            .chain
            .check(device, self.rank, Some(id))
            .map_err(|_| Failure::BackupUnavailable)?;
        let (wire, metadata) = gateway
            .object(id, proof, envelope::wire_cap(ObjectType::Manifest))
            .await?;
        let header = envelope::parse_header(&wire).map_err(|_| Failure::Corrupt)?;
        if header.object_type != ObjectType::Manifest || header.encoding != Encoding::Zstd {
            return Err(Failure::Corrupt);
        }
        let context = ObjectContext {
            account_id: opened.roster.account_id,
            keyset_id: opened.roster.keyset_id,
            object_id: id,
            object_type: ObjectType::Manifest,
            key_epoch: header.key_epoch,
            encoding: Encoding::Zstd,
        };
        let key = opened.bmk(header.key_epoch).ok_or(Failure::Incomplete)?;
        let plain = envelope::open(key, &context, &wire).map_err(|_| Failure::Corrupt)?;
        let expected = CommitRef {
            object_id: id,
            commit_hash: hash,
            key_epoch: header.key_epoch,
            encoding_id: Encoding::Zstd as u8,
        };
        let manifest = opened
            .verifier
            .verify_root_object(id, &plain, &expected, None)
            .map_err(|_| Failure::Corrupt)?;
        if opened.verifier.signer_pseudonym(manifest.commit(), &hash) != Some(device)
            || manifest.commit().header.writer_device_seq != self.rank
        {
            return Err(Failure::Corrupt);
        }
        let source = backup_source::open(
            key,
            context.account_id,
            context.keyset_id,
            &manifest,
            metadata.as_deref(),
        );
        Ok(Root {
            manifest,
            id,
            len: wire.len() as u64,
            source,
        })
    }

    pub(super) fn display(
        &self,
        opened: &Opened,
        manifest: &AuthenticatedManifest,
        device: bool,
    ) -> Value {
        let mut reply = self.display_ids(opened, device);
        if let Some(stamp) = manifest
            .read_times()
            .into_values()
            .max()
            .filter(|stamp| *stamp != 0)
        {
            reply["made_at_ms"] = json!(stamp / 1_000);
        }
        reply
    }

    fn display_ids(&self, opened: &Opened, device: bool) -> Value {
        let mut reply = json!({
            "account_id": engram_core::ulid::encode(opened.roster.account_id),
            "manifest_id": self.ids.manifest_id,
            "commit_hash": self.ids.commit_hash,
        });
        if device {
            reply["device"] = json!(self.ids.device);
        }
        reply
    }

    fn with_list_sizes(&self, mut reply: Value) -> Value {
        if let Some(size) = self.size_bytes {
            reply["download_bytes"] = json!(size);
        }
        if let (State::Quarantined, Some(until)) = (&self.state, self.restorable_until) {
            reply["restorable_until_ms"] = json!(until);
        }
        reply
    }

    fn matches(&self, backup: &Backup) -> bool {
        self.ids.device == backup.device
            && self.ids.manifest_id == backup.manifest_id
            && self.ids.commit_hash == backup.commit_hash
    }
}

async fn page(
    gateway: &Gateway,
    proof: &Proof,
    selectors: &[(&str, &str)],
    cursor: Option<&str>,
) -> Result<CloudPage> {
    let mut query = selectors.to_vec();
    if let Some(cursor) = cursor {
        query.push(("cursor", cursor));
    }
    let page: CloudPage = gateway.backups(&query, proof).await?;
    if page.backups.len() > 100
        || page.device_names.len() > 100
        || page
            .next_cursor
            .as_deref()
            .is_some_and(|next| !valid_cursor(next) || Some(next) == cursor)
    {
        return Err(Failure::Unreachable);
    }
    Ok(page)
}

pub(super) async fn exact(
    gateway: &Gateway,
    proof: &Proof,
    backup: &Backup,
) -> Result<(CloudBackup, bool)> {
    let selectors = [
        ("device", backup.device.as_str()),
        ("manifest_id", &backup.manifest_id),
        ("commit_hash", &backup.commit_hash),
    ];
    let mut cursor = None;
    loop {
        let page = page(gateway, proof, &selectors, cursor.as_deref()).await?;
        let mut rows = page.backups.into_iter();
        if let Some(row) = rows.next() {
            if rows.next().is_some() || !row.matches(backup) || page.next_cursor.is_some() {
                return Err(Failure::Unreachable);
            }
            return Ok((row, page.has_two_control_slots));
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Err(Failure::BackupUnavailable);
        }
    }
}

async fn has_older(gateway: &Gateway, proof: &Proof, newest: &CloudBackup) -> Result<bool> {
    let selectors = [("device", newest.ids.device.as_str())];
    let mut cursor = None;
    loop {
        let page = page(gateway, proof, &selectors, cursor.as_deref()).await?;
        if page
            .backups
            .iter()
            .any(|row| row.ids.device == newest.ids.device && row.rank < newest.rank)
        {
            return Ok(true);
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(false);
        }
    }
}

/// Whether the signed history still lists the computer. One that was set up
/// anew has another entry and counts as removed under its old one.
fn in_backup(opened: &Opened, device: &str) -> bool {
    hex_id(device).is_some_and(|device| opened.roster.devices.values().any(|id| *id == device))
}

fn name(names: &[SealedName], opened: &Opened, device: &str) -> Option<String> {
    let name = names.iter().find(|row| row.device == device)?;
    if name.sealed.len() > device_name::MAX_SEALED_LEN * 2 {
        return None;
    }
    let record = DeviceNameRecord {
        device: hex_id(device)?,
        epoch: name.epoch,
        sealed: crate::hex_decode(&name.sealed)?,
    };
    device_name::open(
        opened.bmk(record.epoch)?,
        &opened.roster.keyset_id,
        &opened.roster.account_id,
        &record,
    )
}

pub(super) async fn read(
    state: &EngramState,
    gateway: &Gateway,
    opened: &Opened,
    proof: &Proof,
    params: &Params,
) -> Result<Value> {
    let selectors = params.device.as_deref().map(|device| [("device", device)]);
    let page = page(
        gateway,
        proof,
        selectors.as_ref().map_or(&[], |params| params.as_slice()),
        params.cursor.as_deref(),
    )
    .await?;
    let mut answers = Vec::with_capacity(page.backups.len());
    for row in &page.backups {
        if params
            .device
            .as_ref()
            .is_some_and(|device| *device != row.ids.device)
        {
            return Err(Failure::Unreachable);
        }
        let root = match row.root(gateway, opened, proof).await {
            Ok(root) => Some(root),
            Err(Failure::Corrupt | Failure::Incomplete | Failure::BackupUnavailable) => None,
            Err(error) => return Err(error),
        };
        let device_history = params.device.is_some();
        let backup = match &root {
            Some(root) => row.display(opened, &root.manifest, device_history),
            None => {
                let mut backup = row.display_ids(opened, device_history);
                backup["unreadable"] = json!(true);
                backup
            }
        };
        let backup = row.with_list_sizes(backup);
        if device_history {
            answers.push(backup);
            continue;
        }
        let mut newest = backup;
        let until = newest
            .as_object_mut()
            .and_then(|object| object.remove("restorable_until_ms"));
        let mut computer = json!({"device": row.ids.device, "newest": newest});
        if let Some(until) = until {
            computer["restorable_until_ms"] = until;
        }
        if let Some(name) = name(&page.device_names, opened, &row.ids.device) {
            if let Some(device) = hex_id(&row.ids.device) {
                crate::enrollment::device_name::remember(device, &name);
            }
            computer["name"] = json!(name);
        }
        // Its backups can still be restored. Without this, two computers with
        // the same name can't be told apart.
        if !in_backup(opened, &row.ids.device) {
            computer["removed"] = json!(true);
        }
        if let Some(source) = root.and_then(|root| root.source) {
            let machine_id = crate::hex16(&source.machine_id);
            computer["machine_id"] = json!(machine_id);
            if let Some(id) = source.account_fingerprint {
                computer["fingerprint"] = json!(crate::hex16(&id));
            }
            if state
                .keystore
                .as_ref()
                .and_then(|file| file.machine.as_ref())
                .is_some_and(|machine| machine.as_str() == machine_id)
            {
                computer["this_computer"] = json!(true);
            }
        }
        if has_older(gateway, proof, row).await? {
            computer["more_backups"] = json!(true);
        }
        answers.push(computer);
    }
    let field = if params.device.is_some() {
        "backups"
    } else {
        "computers"
    };
    let mut result =
        json!({"more": page.next_cursor.is_some(), "can_recover": page.has_two_control_slots});
    result[field] = json!(answers);
    if let Some(next) = page.next_cursor {
        result["next_cursor"] = json!(next);
    }
    if !page.has_two_control_slots {
        result["cannot_recover_reason"] = json!("control_chain_full");
    }
    Ok(result)
}
