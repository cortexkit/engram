use std::collections::{hash_map::Entry, HashMap};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_core::archive_file::{
    ArchiveLabel, ArchiveReader, OpenError, OpenKey, PasswordParams, Protection,
};
use engram_core::wire_hex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::time::{self, Instant};
use zeroize::Zeroizing;

use crate::{management::started::OperationRefusal, EngramState};

pub(crate) const TICKET_OP: &str = "archive.ticket";
const UNUSED_LIFETIME: Duration = Duration::from_secs(15 * 60);

type Id = [u8; 16];
type Fingerprint = [u8; 32];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    Archive,
    Restore(Id),
}

pub(crate) struct TicketKey {
    #[allow(
        dead_code,
        reason = "Archive writers copy these parameters into the header"
    )]
    pub(crate) params: PasswordParams,
    pub(crate) wrap_key: Zeroizing<[u8; 32]>,
}

enum Use {
    Unused { expires: Instant },
    Bound { cut_id: Id },
}

struct Ticket {
    purpose: Purpose,
    state: Use,
    key: Arc<TicketKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Invalid(&'static str),
    NotFound,
    Unreadable(&'static str),
    ProtectionUnavailable,
    Unknown,
    IdReused,
    Unavailable,
}

impl Refusal {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid_request",
            Self::NotFound => "archive_not_found",
            Self::Unreadable(_) => "archive_unreadable",
            Self::ProtectionUnavailable => "archive_protection_unavailable",
            Self::Unknown => "archive_ticket_unknown",
            Self::IdReused => "id_reused",
            Self::Unavailable => "unavailable",
        }
    }
}

impl From<OpenError> for Refusal {
    fn from(error: OpenError) -> Self {
        match error {
            OpenError::Damaged => Self::Unreadable("damaged"),
            OpenError::Account => Self::Unreadable("account"),
            OpenError::Password => Self::Unreadable("password"),
            OpenError::ProtectionUnavailable => Self::ProtectionUnavailable,
        }
    }
}

type Result<T> = std::result::Result<T, Refusal>;

/// A separate registry per module runtime; neither handles nor keys survive a restart.
#[derive(Default)]
pub(crate) struct Tickets {
    entries: Arc<Mutex<HashMap<Fingerprint, Ticket>>>,
}

impl Tickets {
    #[cfg(test)]
    pub(crate) fn issue_for_test(&self, purpose: Purpose, key: TicketKey) -> Value {
        self.issue(purpose, key).unwrap()
    }

    fn issue(&self, purpose: Purpose, key: TicketKey) -> Result<Value> {
        let mut entries = self.entries.lock().map_err(|_| Refusal::Unavailable)?;
        let mut raw = Zeroizing::new([0; 32]);
        let (fingerprint, expires) = loop {
            getrandom::getrandom(raw.as_mut()).map_err(|_| Refusal::Unavailable)?;
            let fingerprint = Sha256::digest(&raw[..]).into();
            if let Entry::Vacant(slot) = entries.entry(fingerprint) {
                let expires = Instant::now() + UNUSED_LIFETIME;
                slot.insert(Ticket {
                    purpose,
                    state: Use::Unused { expires },
                    key: Arc::new(key),
                });
                break (fingerprint, expires);
            }
        };
        drop(entries);

        // The timer neither keeps secrets alive after shutdown nor removes a
        // ticket that a cut has taken ownership of in the meantime.
        let entries = Arc::downgrade(&self.entries);
        tokio::spawn(async move {
            time::sleep_until(expires).await;
            if let Some(entries) = entries.upgrade() {
                if let Ok(mut entries) = entries.lock() {
                    expire_unused(&mut entries, fingerprint, expires);
                }
            }
        });
        Ok(json!({"ticket": crate::enrollment::chain::hex32(&raw)}))
    }
}

// Used by the archive-seal and archive-restore cut paths, not by ticket issuance.
#[allow(dead_code)]
impl Tickets {
    /// Validate and reserve a live ticket while the caller runs cut admission.
    /// The callback commits the cut transaction and returns success only on
    /// admission; refusals leave an unused ticket available until its deadline.
    pub(crate) fn admit<T, E: From<Refusal>>(
        &self,
        fingerprint: Fingerprint,
        purpose: Purpose,
        cut_id: Id,
        commit: impl FnOnce(&TicketKey) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        let mut entries = self.entries.lock().map_err(|_| Refusal::Unavailable)?;
        expire_unused(&mut entries, fingerprint, Instant::now());
        let ticket = entries.get_mut(&fingerprint).ok_or(Refusal::Unknown)?;
        if ticket.purpose != purpose {
            return Err(Refusal::Unknown.into());
        }
        if matches!(ticket.state, Use::Bound { cut_id: bound } if bound != cut_id) {
            return Err(Refusal::IdReused.into());
        }
        let result = commit(&ticket.key)?;
        ticket.state = Use::Bound { cut_id };
        Ok(result)
    }

    /// A running job may hold a key while doing I/O without locking the table.
    /// Once the registry drops the ticket, no new job can acquire its key.
    pub(crate) fn bound_key(&self, fingerprint: Fingerprint, cut_id: Id) -> Result<Arc<TicketKey>> {
        let entries = self.entries.lock().map_err(|_| Refusal::Unavailable)?;
        let ticket = entries.get(&fingerprint).ok_or(Refusal::Unknown)?;
        match ticket.state {
            Use::Bound { cut_id: bound } if bound == cut_id => Ok(Arc::clone(&ticket.key)),
            _ => Err(Refusal::Unknown),
        }
    }

    /// Call after the owning cut has durably released or aborted.
    pub(crate) fn drop_cut(&self, cut_id: Id) {
        let mut entries = self.entries.lock().unwrap_or_else(|err| err.into_inner());
        entries.retain(
            |_, ticket| !matches!(ticket.state, Use::Bound { cut_id: bound } if bound == cut_id),
        );
    }
}

fn expire_unused(
    entries: &mut HashMap<Fingerprint, Ticket>,
    fingerprint: Fingerprint,
    now: Instant,
) {
    if let Entry::Occupied(slot) = entries.entry(fingerprint) {
        if matches!(slot.get().state, Use::Unused { expires } if expires <= now) {
            slot.remove();
        }
    }
}

#[allow(dead_code)]
pub(crate) fn fingerprint(handle: &str) -> Result<Fingerprint> {
    let raw = Zeroizing::new(wire_hex::decode::<32>(handle).ok_or(Refusal::Unknown)?);
    Ok(Sha256::digest(&raw[..]).into())
}

struct Request {
    purpose: Purpose,
    password: Option<Zeroizing<String>>,
}

impl Request {
    fn parse(params: Value, password: Option<Zeroizing<String>>) -> Result<Self> {
        let purpose = match params["purpose"].as_str() {
            Some("archive") => Purpose::Archive,
            Some("restore") => Purpose::Restore(
                params["archiveId"]
                    .as_str()
                    .and_then(wire_hex::decode)
                    .ok_or(Refusal::Invalid("archiveId"))?,
            ),
            _ => return Err(Refusal::Invalid("purpose")),
        };
        Ok(Self { purpose, password })
    }
}

fn derive(params: PasswordParams, password: Option<Zeroizing<String>>) -> Result<TicketKey> {
    let password = password.ok_or(Refusal::Invalid("password"))?;
    let key = params.derive_key(password.as_bytes());
    drop(password);
    let wrap_key = key.map_err(|_| Refusal::Unavailable)?;
    Ok(TicketKey { params, wrap_key })
}

fn prepare<R: Read + Seek>(
    request: Request,
    uses_account_keys: impl FnOnce() -> Result<bool>,
    has_backup: impl FnOnce() -> Result<bool>,
    open_restore: impl FnOnce(Id) -> Result<R>,
) -> Result<(TicketKey, Option<ArchiveLabel>)> {
    match request.purpose {
        Purpose::Archive => {
            if uses_account_keys()? {
                return Err(Refusal::ProtectionUnavailable);
            }
            let mut salt = [0; 16];
            getrandom::getrandom(&mut salt).map_err(|_| Refusal::Unavailable)?;
            let params = PasswordParams {
                salt,
                argon: Default::default(),
            };
            Ok((derive(params, request.password)?, None))
        }
        Purpose::Restore(id) => {
            let reader = ArchiveReader::read_header(open_restore(id)?, Some(id))?;
            let Protection::Password(params) = reader.header().protection else {
                return Err(if has_backup()? {
                    Refusal::Invalid("purpose")
                } else {
                    Refusal::ProtectionUnavailable
                });
            };
            let key = derive(params, request.password)?;
            // Header open verifies the encrypted manifest, not the stream frames.
            let opened = reader.open(OpenKey::PasswordKey(&key.wrap_key))?;
            Ok((key, Some(opened.manifest().label.clone())))
        }
    }
}

fn open_restore_file(state: &EngramState, id: Id) -> Result<File> {
    let store = state.store.as_ref().ok_or(Refusal::Unavailable)?;
    if !store
        .archive_available_for_restore(id)
        .map_err(|_| Refusal::Unavailable)?
    {
        return Err(Refusal::NotFound);
    }
    let data_dir = state
        .keystore
        .as_ref()
        .ok_or(Refusal::Unavailable)?
        .data_dir();
    let filename = format!("{}.ckagent", crate::enrollment::chain::hex16(&id));
    File::open(data_dir.join("archives").join(filename)).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => Refusal::NotFound,
        _ => Refusal::Unavailable,
    })
}

pub(crate) async fn handle(
    state: Arc<EngramState>,
    params: Value,
    password: Option<Zeroizing<String>>,
) -> std::result::Result<Value, OperationRefusal> {
    super::require_cleanup(&state, TICKET_OP).map_err(OperationRefusal::before)?;
    let request = Request::parse(params, password)
        .map_err(|refusal| OperationRefusal::before(route_refusal(refusal)))?;
    tokio::task::spawn_blocking(move || {
        let purpose = request.purpose;
        let (key, label) = prepare(
            request,
            || super::new_archives_use_account_keys(&state).map_err(|_| Refusal::Unavailable),
            || {
                super::cloud_backup_account(&state)
                    .map(|account| account.is_some())
                    .map_err(|_| Refusal::Unavailable)
            },
            |id| open_restore_file(&state, id),
        )
        .map_err(|refusal| OperationRefusal::before(route_refusal(refusal)))?;
        let mut reply = state
            .archive_tickets
            .issue(purpose, key)
            .map_err(|refusal| OperationRefusal::before(route_refusal(refusal)))?;
        if let Some(label) = label {
            reply["label"] = json!(label);
        }
        Ok(reply)
    })
    .await
    .unwrap_or_else(|_| {
        Err(OperationRefusal::uncertain(route_refusal(
            Refusal::Unavailable,
        )))
    })
}

fn route_refusal(refusal: Refusal) -> (String, String) {
    let message = match refusal {
        Refusal::Invalid(field) => format!("invalid archive ticket field: {field}"),
        Refusal::NotFound => "archive not found".into(),
        Refusal::Unreadable(reason) => reason.into(),
        Refusal::ProtectionUnavailable => "archive protection unavailable".into(),
        Refusal::Unavailable => "could not issue archive ticket".into(),
        _ => refusal.code().into(),
    };
    (refusal.code().into(), message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::TestDirectory;
    use crate::test_support::{
        ceremony_test_dir, ceremony_test_state_at, desktop_management_bind_frame,
        management_bind_frame,
    };
    use crate::{handle_frame, Flags, Frame, FrameType, Priority};
    use engram_core::wrapper::ArgonParams;
    use engram_store::archives::{ArchiveSealProtection, ArchiveSealRequest};
    use tokio::sync::mpsc;

    const PASSWORD_FILE: &[u8] =
        include_bytes!("../../../engram-core/tests/fixtures/archive-v1/password.ckagent");
    const ACCOUNT_FILE: &[u8] =
        include_bytes!("../../../engram-core/tests/fixtures/archive-v1/account_keys.ckagent");
    const PASSWORD_ID: Id = [0x42; 16];
    const ACCOUNT_ID: Id = [0x41; 16];
    const TEST_PASSWORD: &str = "ckagent-v1-fixture-password";

    async fn call_ticket(
        state: &Arc<EngramState>,
        bind: Frame,
        params: Value,
    ) -> (FrameType, Value) {
        let (tx, mut rx) = mpsc::channel(2);
        handle_frame(bind, &tx, state).await.unwrap();
        assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
        let request = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            9,
            3,
            43,
            serde_json::to_vec(&json!({"method": TICKET_OP, "params": params})).unwrap(),
        )
        .unwrap();
        handle_frame(request, &tx, state).await.unwrap();
        let reply = rx.recv().await.unwrap();
        assert_eq!(
            (reply.header.channel, reply.header.epoch, reply.header.corr),
            (9, 3, 43)
        );
        (
            reply.header.ty,
            serde_json::from_slice(&reply.body).unwrap(),
        )
    }

    async fn local_ticket(state: &Arc<EngramState>, params: Value) -> (FrameType, Value) {
        call_ticket(state, desktop_management_bind_frame(), params).await
    }

    #[test]
    fn a_ticket_request_keeps_its_password_only_in_zeroizing_storage() {
        let mut body = serde_json::to_vec(&json!({"method": TICKET_OP, "params": {
            "purpose": "archive", "password": "correct horse battery"
        }}))
        .unwrap();
        let (request, mut secrets) = crate::management::decode_request(&mut body).unwrap();
        let password = secrets.take("password");
        // Every refusal before the ticket handler drops `request`; it must no
        // longer hold the password, and the raw body must already be wiped.
        assert!(body.is_empty());
        assert!(request.params["password"].is_null());
        assert!(!request.params.to_string().contains("correct horse"));
        assert_eq!(
            password.as_deref().map(String::as_str),
            Some("correct horse battery")
        );

        let mut other = serde_json::to_vec(&json!({"method": "archive.list", "params": {
            "password": "not a ticket"
        }}))
        .unwrap();
        let (request, mut secrets) = crate::management::decode_request(&mut other).unwrap();
        let password = secrets.take("password");
        assert!(password.is_none());
        assert_eq!(request.params["password"], "not a ticket");
    }

    #[tokio::test]
    async fn archive_ticket_mints_nothing_on_an_unstamped_direct_bind() {
        let state = Arc::new(EngramState::default());
        let (ty, reply) = call_ticket(
            &state,
            management_bind_frame(json!({"kind":"direct"}), Value::Null),
            json!({"purpose":"archive", "password":"test password"}),
        )
        .await;
        assert_eq!(ty, FrameType::Error, "{reply}");
        assert_eq!(reply["code"], "operator_carrier_required");
        assert!(state.archive_tickets.entries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn archive_ticket_refuses_a_relay_claim_before_checking_parameters() {
        let state = Arc::new(EngramState::default());
        // A connection authenticated with the relay's module claim gets a
        // Reserved principal from the daemon, never a direct operator bind.
        let (ty, reply) = call_ticket(
            &state,
            management_bind_frame(
                json!({"kind": "reserved", "module_id": "callosum"}),
                Value::Null,
            ),
            json!({"purpose": "archive"}),
        )
        .await;
        assert_eq!(ty, FrameType::Error);
        assert_eq!(reply["code"], "caller_forbidden");
        let (_, direct) = local_ticket(&state, json!({"purpose": "archive"})).await;
        assert_eq!(direct["code"], "invalid_request");
        assert!(state.archive_tickets.entries.lock().unwrap().is_empty());
    }

    fn restore_request(id: Id, password: &str) -> Value {
        json!({"purpose": "restore", "archiveId": crate::enrollment::chain::hex16(&id), "password": password})
    }

    fn restore_path(dir: &TestDirectory, id: Id) -> std::path::PathBuf {
        dir.0
            .join("archives")
            .join(format!("{}.ckagent", crate::enrollment::chain::hex16(&id)))
    }

    fn seed_record(
        dir: &TestDirectory,
        id: Id,
        bytes: &[u8],
        protection: &str,
        writing_cut_id: Option<Id>,
    ) {
        let sql = rusqlite::Connection::open(dir.0.join("store.db")).unwrap();
        let hash: [u8; 32] = Sha256::digest(bytes).into();
        sql.execute(
            "INSERT INTO session_archive_records (archive_id,size,sha256,created_at,protection,writing_cut_id)
             VALUES (?1,?2,?3,1,?4,?5)",
            rusqlite::params![id, bytes.len() as i64, hash, protection, writing_cut_id],
        )
        .unwrap();
    }

    fn fixture() -> (TestDirectory, Arc<EngramState>) {
        let dir = TestDirectory(ceremony_test_dir());
        let (_, state) = ceremony_test_state_at(dir.0.clone());
        std::fs::create_dir(dir.0.join("archives")).unwrap();
        (dir, Arc::new(state))
    }

    #[tokio::test]
    async fn archive_ticket_uses_fresh_handles_and_salts_at_write_floors() {
        let _kdf_slot = crate::test_support::kdf();
        let state = Arc::new(EngramState::default());
        let mut salts = Vec::new();
        for count in 1..=2 {
            let (ty, reply) = local_ticket(
                &state,
                json!({"purpose": "archive", "password": TEST_PASSWORD}),
            )
            .await;
            assert_eq!(ty, FrameType::Response);
            let result = &reply["result"];
            assert!(result.get("label").is_none());
            let handle = result["ticket"].as_str().unwrap();
            let raw = wire_hex::decode::<32>(handle).unwrap();
            let digest: Fingerprint = Sha256::digest(raw).into();
            let entries = state.archive_tickets.entries.lock().unwrap();
            assert_eq!(entries.len(), count);
            assert!(!entries.contains_key(&raw));
            let key = &entries[&digest].key;
            assert_eq!(
                key.params.argon,
                ArgonParams {
                    m_kib: 256 * 1024,
                    t: 3,
                    p: 1
                }
            );
            salts.push(key.params.salt);
        }
        assert_ne!(salts[0], salts[1]);
    }

    #[tokio::test]
    async fn restore_ticket_checks_absence_then_header_then_password_and_returns_label() {
        let _kdf_slot = crate::test_support::kdf();
        let (dir, state) = fixture();
        let path = restore_path(&dir, PASSWORD_ID);
        std::fs::write(&path, b"short header").unwrap();
        let request = restore_request(PASSWORD_ID, TEST_PASSWORD);

        let (_, reply) = local_ticket(&state, request.clone()).await;
        assert_eq!(
            reply["code"], "archive_not_found",
            "a stray file is not a record"
        );

        let store = state.store.as_ref().unwrap();
        store
            .seal_archive_session_cut(
                PASSWORD_ID,
                &[],
                [1; 16],
                &ArchiveSealRequest {
                    protection: ArchiveSealProtection::Password {
                        ticket_fingerprint: [1; 32],
                    },
                    label_json: "{}",
                    created_at: 1,
                    owner: None,
                },
            )
            .unwrap();
        let sql = rusqlite::Connection::open(dir.0.join("store.db")).unwrap();
        sql.execute(
            "UPDATE session_archive_jobs SET state='written' WHERE cut_id=?1",
            rusqlite::params![PASSWORD_ID],
        )
        .unwrap();
        seed_record(
            &dir,
            PASSWORD_ID,
            PASSWORD_FILE,
            "password",
            Some(PASSWORD_ID),
        );
        let (_, reply) = local_ticket(&state, request.clone()).await;
        assert_eq!(
            reply["code"], "archive_not_found",
            "a local cut must release first"
        );
        let mut cut = store.session_cut(PASSWORD_ID).unwrap().unwrap();
        cut.state = engram_store::CutState::Published;
        cut.handoff_started = true;
        cut.fenced = false;
        sql.execute(
            "UPDATE session_cuts SET data=?2 WHERE cut_id=?1",
            rusqlite::params![PASSWORD_ID, serde_json::to_vec(&cut).unwrap()],
        )
        .unwrap();

        let (_, reply) = local_ticket(&state, request.clone()).await;
        assert_eq!(reply["code"], "archive_unreadable");
        assert_eq!(reply["detail"]["reason"], "damaged");
        std::fs::remove_file(&path).unwrap();
        let (_, reply) = local_ticket(&state, request.clone()).await;
        assert_eq!(
            reply["code"], "archive_not_found",
            "a record without a file is absent"
        );

        // Header open must succeed even if a stream body is truncated.
        std::fs::write(&path, &PASSWORD_FILE[..PASSWORD_FILE.len() - 1]).unwrap();
        let (_, wrong) = local_ticket(
            &state,
            restore_request(PASSWORD_ID, "not the fixture password"),
        )
        .await;
        assert_eq!(wrong["code"], "archive_unreadable");
        assert_eq!(wrong["detail"]["reason"], "password");
        assert!(state.archive_tickets.entries.lock().unwrap().is_empty());

        let (ty, reply) = local_ticket(&state, request).await;
        assert_eq!(ty, FrameType::Response);
        let result = &reply["result"];
        assert_eq!(
            result["label"],
            json!({
                "agentId": "fixture-agent-2",
                "name": "Fixture Agent",
                "computerName": "Fixture Computer",
                "participants": [{"module": "prefrontal", "format": "prefrontal-agent/1"}],
            })
        );
        let key_id = fingerprint(result["ticket"].as_str().unwrap()).unwrap();
        let entries = state.archive_tickets.entries.lock().unwrap();
        assert!(entries[&key_id].purpose == Purpose::Restore(PASSWORD_ID));
        assert_eq!(
            entries[&key_id].key.params,
            PasswordParams {
                salt: *b"\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff",
                argon: ArgonParams {
                    m_kib: 262_148,
                    t: 3,
                    p: 1
                },
            }
        );
    }

    #[tokio::test]
    async fn ticket_protection_refusals_precede_password_derivation() {
        let _kdf_slot = crate::test_support::kdf();
        let (dir, state) = fixture();
        let path = restore_path(&dir, ACCOUNT_ID);
        seed_record(&dir, ACCOUNT_ID, ACCOUNT_FILE, "account_keys", None);
        std::fs::write(&path, ACCOUNT_FILE).unwrap();
        let request = restore_request(ACCOUNT_ID, TEST_PASSWORD);
        let (_, reply) = local_ticket(&state, request.clone()).await;
        assert_eq!(reply["code"], "archive_protection_unavailable");

        crate::test_support::enroll_local_only(&state);
        let account_id = state.enrollment_checked().unwrap().unwrap().account_id;
        state
            .keystore
            .as_ref()
            .unwrap()
            .mark_cloud_account(account_id)
            .unwrap();
        let (_, reply) = local_ticket(&state, request.clone()).await;
        assert_eq!(reply["code"], "invalid_request");
        let archive = json!({"purpose": "archive", "password": TEST_PASSWORD});
        let (_, reply) = local_ticket(&state, archive.clone()).await;
        assert_eq!(reply["code"], "archive_protection_unavailable");
        // A purge took the recovery copy of the account's keys, so a new
        // archive needs a password. The old file still opens without one.
        let accounts = state.keystore.as_ref().unwrap();
        accounts.mark_cloud_purged().unwrap();
        let (ty, _) = local_ticket(&state, archive).await;
        assert_eq!(ty, FrameType::Response);
        state.archive_tickets.entries.lock().unwrap().clear();
        let (_, reply) = local_ticket(&state, request.clone()).await;
        assert_eq!(reply["code"], "invalid_request");

        std::fs::write(&path, &ACCOUNT_FILE[..30]).unwrap();
        let (_, reply) = local_ticket(&state, request).await;
        assert_eq!(reply["code"], "archive_unreadable");
        assert_eq!(reply["detail"]["reason"], "damaged");
        assert!(state.archive_tickets.entries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn local_only_enrollment_can_request_an_archive_password_ticket() {
        let _kdf_slot = crate::test_support::kdf();
        let (_dir, state) = fixture();
        crate::test_support::enroll_local_only(&state);
        let (ty, reply) = local_ticket(
            &state,
            json!({"purpose":"archive", "password": TEST_PASSWORD}),
        )
        .await;
        assert_eq!(ty, FrameType::Response);
        let id = fingerprint(reply["result"]["ticket"].as_str().unwrap()).unwrap();
        assert!(state.archive_tickets.entries.lock().unwrap()[&id].purpose == Purpose::Archive);
    }

    fn test_key() -> TicketKey {
        TicketKey {
            params: PasswordParams {
                salt: [2; 16],
                argon: Default::default(),
            },
            wrap_key: Zeroizing::new([1; 32]),
        }
    }

    fn issue_fingerprint(tickets: &Tickets, purpose: Purpose) -> Fingerprint {
        let reply = tickets.issue(purpose, test_key()).unwrap();
        fingerprint(reply["ticket"].as_str().unwrap()).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn unused_ticket_is_removed_at_fifteen_minutes_and_on_restart() {
        let tickets = Tickets::default();
        let id = issue_fingerprint(&tickets, Purpose::Archive);
        assert_eq!(
            Tickets::default().admit(id, Purpose::Archive, [1; 16], |_| Ok(())),
            Err(Refusal::Unknown)
        );
        time::advance(UNUSED_LIFETIME - Duration::from_secs(1)).await;
        assert!(tickets.entries.lock().unwrap().contains_key(&id));
        time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!tickets.entries.lock().unwrap().contains_key(&id));
        assert_eq!(
            tickets.admit(id, Purpose::Archive, [1; 16], |_| Ok(())),
            Err(Refusal::Unknown)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn only_successful_admission_binds_and_only_owner_cut_drops_ticket() {
        let tickets = Tickets::default();
        let purpose = Purpose::Restore(PASSWORD_ID);
        let id = issue_fingerprint(&tickets, purpose);
        let first = [1; 16];
        let owner = [2; 16];
        assert_eq!(
            tickets.admit(id, Purpose::Restore(ACCOUNT_ID), first, |_| -> Result<()> {
                panic!("wrong archive must not enter admission")
            }),
            Err(Refusal::Unknown)
        );
        assert_eq!(
            tickets.admit(id, Purpose::Archive, first, |_| -> Result<()> {
                panic!("wrong purpose must not enter admission")
            }),
            Err(Refusal::Unknown)
        );
        assert_eq!(
            tickets.admit(id, purpose, first, |_| Err::<(), _>(Refusal::Unavailable)),
            Err(Refusal::Unavailable)
        );
        assert!(matches!(
            tickets.bound_key(id, first),
            Err(Refusal::Unknown)
        ));
        assert_eq!(
            tickets.admit(id, purpose, owner, |_| Ok::<_, Refusal>(())),
            Ok(())
        );
        assert_eq!(
            tickets.admit(id, purpose, first, |_| Ok(())),
            Err(Refusal::IdReused)
        );
        time::advance(UNUSED_LIFETIME + Duration::from_secs(1)).await;
        tickets.drop_cut(first);
        let key = Arc::downgrade(&tickets.bound_key(id, owner).unwrap());
        assert!(key.upgrade().is_some());
        tickets.drop_cut(owner);
        assert!(key.upgrade().is_none());
        assert_eq!(
            tickets.admit(id, purpose, owner, |_| Ok(())),
            Err(Refusal::Unknown)
        );
    }
}
