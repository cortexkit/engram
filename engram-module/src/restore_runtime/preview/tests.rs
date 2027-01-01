use super::super::confirmed::tests::PreviewService;
use super::*;
use crate::{control_flags, handle_frame, Frame, FrameType};
use engram_core::{account, commit, control, envelope, jwt, ulid, wrapper};
use engram_worker_harness::{self as worker, R2Fixture, V2Credential, WorkerHarness};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::atomic::{AtomicU8, Ordering},
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

mod backup_seen;
mod before_key;
mod plan_facts;

const RECORDINGS: &str =
    include_str!("../../../tests/vectors/claustrum-restore-key-v1-pretag/cases.json");
const RECORDED_SHA: &str = "514c8bfac68d929977c63f675cdcf8bba40a1f0c1ddd9982bd0685092ae73742";
const TRY_ID: &str = "00000000000000000000000000000009";
const ACCOUNT: &str = "01JTESTACCT00000000000000Q";
const KEYSET: [u8; 16] = [0x45; 16];
const LOCATOR: [u8; 32] = [0x65; 32];
const BMK: [u8; 32] = [0x46; 32];
const SOURCE_SEED: [u8; 32] = [0x42; 32];
const RECOVERY_SEED: [u8; 32] = [0x41; 32];
const WRONG_ID: [u8; 16] = [0x33; 16];
const NOW_US: u64 = 1_798_286_400_000_000;
const DEVICE_NAME: &str = "Study";

pub(super) struct RecordedVault {
    cases: Value,
    token_mode: AtomicU8,
    key_mode: AtomicU8,
    tokens: Mutex<Vec<String>>,
    requests: Mutex<Vec<Value>>,
    run_reply: Mutex<Option<Value>>,
    read_account: Mutex<Option<([u8; 16], Duration)>>,
    account_reads: AtomicU8,
}

impl RecordedVault {
    fn new() -> Arc<Self> {
        assert_eq!(crate::hex_bytes(&Sha256::digest(RECORDINGS)), RECORDED_SHA);
        Arc::new(Self {
            cases: serde_json::from_str(RECORDINGS).unwrap(),
            token_mode: 0.into(),
            key_mode: 0.into(),
            tokens: Mutex::new(Vec::new()),
            requests: Mutex::new(Vec::new()),
            run_reply: Mutex::new(None),
            read_account: Mutex::new(None),
            account_reads: 0.into(),
        })
    }

    pub(super) async fn read_account_token(
        &self,
    ) -> Option<crate::backup_enable::vault::AccountToken> {
        self.account_reads.fetch_add(1, Ordering::SeqCst);
        let (account, delay) = (*self.read_account.lock().unwrap())?;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let mut token = crate::backup_enable::vault::test_token();
        token.account_id = account;
        Some(token)
    }

    fn recorded(&self, section: &str, name: &str, field: &str) -> &str {
        self.cases[section]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["case"] == name)
            .unwrap()[field]
            .as_str()
            .unwrap()
    }

    fn key(&self) -> Value {
        serde_json::from_str(self.recorded("fetch", "list", "reply_utf8")).unwrap()
    }

    pub(super) fn answer(&self, request: Value) -> Result<Vec<u8>> {
        self.requests.lock().unwrap().push(request.clone());
        if request["method"] == "credential.account_token" {
            assert_eq!(
                request["params"],
                json!({"audience":"cortexkit-engram:restore"})
            );
            let mode = self.token_mode.swap(0, Ordering::SeqCst);
            if mode == 2 {
                return Ok(br#"{"result":{"error":{"code":"machine_revoked"}}}"#.to_vec());
            }
            if mode == 3 {
                return Ok(br#"{"result":{"error":{"code":"needs_recovery_key"}}}"#.to_vec());
            }
            let mut tokens = self.tokens.lock().unwrap();
            let token = token(tokens.len() as u8 + 1, mode == 1);
            tokens.push(token.clone());
            return Ok(json!({"result":{"jwt":token,"account":ACCOUNT,"audience":"cortexkit-engram:restore"}}).to_string().into_bytes());
        }
        let mode = self.key_mode.load(Ordering::SeqCst);
        let case = match request["params"].as_object().unwrap() {
            params if params.contains_key("try") => "matching_try",
            params if params.contains_key("backup") => "pick",
            params if params.contains_key("run") => "run",
            _ => "list",
        };
        let mut expected: Value =
            serde_json::from_str(self.recorded("fetch", case, "request_utf8")).unwrap();
        if case == "pick" {
            expected["params"]["backup"] = request["params"]["backup"].clone();
            assert!(request["params"]["backup"]
                .as_object()
                .is_some_and(|params| params.len() == 3));
        }
        if case == "run" {
            expected["params"]["run"] = request["params"]["run"].clone();
        }
        assert_eq!(request, expected);
        if mode == 4 && case == "run" {
            return Ok(self
                .recorded("fetch", "missing_key_for_run", "reply_utf8")
                .as_bytes()
                .to_vec());
        }
        if mode == 0 {
            if case == "run" {
                if let Some(reply) = self.run_reply.lock().unwrap().as_ref() {
                    return Ok(reply.to_string().into_bytes());
                }
            }
            return Ok(self
                .recorded("fetch", case, "reply_utf8")
                .as_bytes()
                .to_vec());
        }
        let mut reply = self.key();
        match mode {
            1 => {
                reply["result"]["recovery_key_id"] = json!(crate::hex16(&WRONG_ID));
                reply["result"]["key_b64url"] = json!(jwt::b64url_encode(&[53; 32]));
            }
            2 => reply["result"]["key_b64url"] = json!(jwt::b64url_encode(&[54; 32])),
            3 => reply = json!({"result":{"error":{"code":"unknown_method"}}}),
            4 => reply = json!({"result":{"error":{"code":"needs_recovery_key"}}}),
            _ => unreachable!(),
        }
        Ok(reply.to_string().into_bytes())
    }
}

fn token(jti: u8, expired: bool) -> String {
    let key = SigningKey::from_bytes(&[0xa5; 32]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let iat = if expired { now - 900 } else { now };
    let header = json!({"alg":"EdDSA","kid":"engram-real-worker-e2e","typ":"ck-worker+jwt"});
    let claims = json!({"account":ACCOUNT,"device":ulid::encode([0x61;16]),"jti":ulid::encode([jti;16]),"aud":"cortexkit-engram:restore","iat":iat,"exp":iat+900});
    let wire = |json: Value| jwt::b64url_encode(json.to_string().as_bytes());
    let message = format!("{}.{}", wire(header), wire(claims));
    format!(
        "{message}.{}",
        jwt::b64url_encode(&key.sign(message.as_bytes()).to_bytes())
    )
}

fn binding(principal: Principal) -> Binding {
    Binding {
        epoch: 3,
        principal: Some(principal),
        scoped: false,
        operator_app: None,
        paired_desktop: false,
        paired_peer_name: None,
        local_module: false,
        join_computer: None,
    }
}

fn claustrum() -> Principal {
    serde_json::from_value(json!({"kind":"reserved","module_id":"claustrum"})).unwrap()
}

async fn dispatch(
    state: &Arc<EngramState>,
    caller: Binding,
    method: &str,
    params: Value,
) -> (FrameType, Value) {
    let (writer, mut reader) = mpsc::channel(4);
    state.management_routes.lock().unwrap().insert(9, caller);
    let request = Frame::build(
        FrameType::Request,
        control_flags(),
        9,
        3,
        43,
        serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
    )
    .unwrap();
    handle_frame(request, &writer, state).await.unwrap();
    let reply = reader.recv().await.unwrap();
    (
        reply.header.ty,
        serde_json::from_slice(&reply.body).unwrap(),
    )
}

#[test]
fn restore_preview_default_manifest_keeps_legacy_grants_and_operations() {
    let disabled = serde_json::to_value(crate::manifest("engram")).unwrap();
    assert_eq!(
        disabled["provider_declarations"]["claustrum"],
        json!({"v":1,"grants":[
            {"audience":"cortexkit-account:backup-read", "operation":"account_token"},
            {"audience":"cortexkit-account:backup-enable", "operation":"account_token"},
            {"audience":"cortexkit-engram:backup", "operation":"account_token"}
        ]})
    );
    let declared = crate::test_support::manifest_operations();
    assert_eq!(
        declared,
        crate::management::MANAGEMENT_OPS
            .iter()
            .map(|name| name.to_string())
            .collect()
    );
    let confirmed = crate::restore_runtime::confirmed::OPS;
    assert!(OPS
        .iter()
        .chain(&confirmed)
        .all(|op| !declared.contains(*op)));
    let enabled =
        serde_json::to_value(crate::manifest_with_restore_preview("engram", true)).unwrap();
    assert_eq!(
        enabled["provider_declarations"]["claustrum"]["grants"][3],
        json!({"audience":"cortexkit-engram:restore","operation":"account_token"})
    );
    let wire = enabled.to_string();
    assert!(OPS.iter().chain(&confirmed).all(|op| wire.contains(op)));
}

#[tokio::test]
async fn restore_preview_caller_classes_are_checked_before_vault_access() {
    let mut state = EngramState::default();
    let recorded = RecordedVault::new();
    state.restore_preview.enabled = true;
    state.restore_preview.recorded_vault = Some(recorded.clone());
    let state = Arc::new(state);
    let mut scoped = binding(Principal::Direct);
    scoped.scoped = true;
    let mut paired = binding(Principal::Direct);
    paired.paired_desktop = true;
    let mut local_module = binding(Principal::Direct);
    local_module.local_module = true;
    let reserved =
        binding(serde_json::from_value(json!({"kind":"reserved","module_id":"alfonso"})).unwrap());
    let mut other_app = binding(Principal::Direct);
    other_app.principal = None;
    other_app.operator_app = Some(subc_protocol::peer::OperatorApp::new("another-app", 42));
    for (caller, method) in [
        (binding(Principal::Direct), TRY),
        (binding(claustrum()), SOURCES),
        (scoped, INVENTORY),
        (paired, SOURCES),
        (local_module, INVENTORY),
        (reserved, TRY),
        (other_app, SOURCES),
    ] {
        let (ty, value) = dispatch(&state, caller, method, json!({})).await;
        assert_eq!(ty, FrameType::Error);
        assert_eq!(value["code"], "caller_forbidden");
    }
    assert!(recorded.requests.lock().unwrap().is_empty());
    let mut desktop = binding(Principal::Direct);
    desktop.principal = None;
    desktop.operator_app = Some(subc_protocol::peer::OperatorApp::new("alfonso-desktop", 42));
    recorded.key_mode.store(4, Ordering::SeqCst);
    let (ty, value) = dispatch(&state, desktop, SOURCES, json!({})).await;
    assert_eq!(ty, FrameType::Error);
    assert_eq!(value["code"], "needs_recovery_key");
}

fn account_id() -> [u8; 16] {
    ulid::decode(ACCOUNT).unwrap()
}

fn object_fixture(id: [u8; 16], bytes: Vec<u8>) -> R2Fixture {
    R2Fixture {
        key: format!("{}/{}", crate::hex16(&account_id()), crate::hex16(&id)),
        bytes,
    }
}

fn genesis() -> (control::ControlRecord, SigningKey, [u8; 16]) {
    genesis_with_signer(SigningKey::from_bytes(&SOURCE_SEED))
}

fn genesis_with_signer(signer: SigningKey) -> (control::ControlRecord, SigningKey, [u8; 16]) {
    let device = engram_core::cloud::sync::device_pseudonym(&signer.verifying_key().to_bytes());
    let record = control::sign_record(
        [0; 32],
        0,
        &signer,
        control::RecordBody::Genesis {
            account_id: account_id(),
            keyset_id: KEYSET,
            device_pseudonym: device,
            recovery_authority_pubkey: SigningKey::from_bytes(&RECOVERY_SEED)
                .verifying_key()
                .to_bytes(),
            bmk_commitment: control::bmk_commitment(&KEYSET, 0, &BMK),
            wrapper_locator: LOCATOR,
            ts: 1,
        },
    );
    (record, signer, device)
}

fn wrapper_fixture(recorded: &RecordedVault, head: [u8; 32]) -> R2Fixture {
    let reply = recorded.key();
    let key = jwt::b64url_decode(reply["result"]["key_b64url"].as_str().unwrap()).unwrap();
    let key = Zeroizing::new(<[u8; 32]>::try_from(key.as_slice()).unwrap());
    let id = hex_id(reply["result"]["recovery_key_id"].as_str().unwrap()).unwrap();
    let payload = account::build_wrapper_payload(
        &KEYSET,
        &[(0, BMK)],
        &SigningKey::from_bytes(&RECOVERY_SEED),
        &head,
    );
    let wire = wrapper::seal_wrapper_v2(&key, &account_id(), &KEYSET, 0, id, [0x51; 24], &payload)
        .unwrap();
    R2Fixture {
        key: format!(
            "{}/wrapper/{}",
            crate::hex16(&account_id()),
            crate::hex32(&LOCATOR)
        ),
        bytes: wire,
    }
}

fn backup_objects(
    signer: &SigningKey,
    device: [u8; 16],
    head: [u8; 32],
    rank: u8,
    damage: Option<&str>,
) -> (Backup, Vec<R2Fixture>) {
    backup_objects_with_id(signer, device, head, rank, rank, damage)
}

fn backup_objects_with_id(
    signer: &SigningKey,
    device: [u8; 16],
    head: [u8; 32],
    rank: u8,
    object: u8,
    damage: Option<&str>,
) -> (Backup, Vec<R2Fixture>) {
    let (backup, fixtures, _) = make_backup(signer, device, head, rank, object, damage, NOW_US);
    (backup, fixtures)
}

fn make_backup(
    signer: &SigningKey,
    device: [u8; 16],
    head: [u8; 32],
    rank: u8,
    object: u8,
    damage: Option<&str>,
    capture_stamp: u64,
) -> (Backup, Vec<R2Fixture>, commit::SignedCommit) {
    make_backup_with_entries(
        signer,
        device,
        head,
        rank,
        object,
        damage,
        example_entries(rank, capture_stamp),
    )
}

fn example_entries(rank: u8, capture_stamp: u64) -> Vec<commit::Entry> {
    use commit::{Entry, Item, ItemKind};
    (0..if rank == 2 { 51 } else { 1 })
        .map(|i| Entry {
            entry_id: format!("example/unit-{i:02}"),
            adapter_version: 1,
            class: 0,
            capture_stamp: capture_stamp + i * 1_000,
            cursor_authority: 0,
            items: vec![Item {
                path: "private-name-hidden-from-the-preview".into(),
                kind: ItemKind::File,
                mode: 0o644,
                raw_len: 0,
                digest: *blake3::hash(b"").as_bytes(),
                data: Vec::new(),
                symlink_target: String::new(),
            }],
        })
        .collect()
}

fn make_backup_with_entries(
    signer: &SigningKey,
    device: [u8; 16],
    head: [u8; 32],
    rank: u8,
    object: u8,
    damage: Option<&str>,
    entries: Vec<commit::Entry>,
) -> (Backup, Vec<R2Fixture>, commit::SignedCommit) {
    use commit::{CommitHeader, SignedCommit};
    use envelope::{Encoding, ObjectContext, ObjectType};
    let id = [object; 16];
    let packed = commit::pack_index(&entries).unwrap();
    let mut fixtures = Vec::new();
    let pieces = packed
        .pieces
        .iter()
        .enumerate()
        .map(|(index, piece)| {
            let mut piece_id = [object + 0x40; 16];
            piece_id[..8].copy_from_slice(&(index as u64).to_le_bytes());
            let piece = commit::seal_index_piece(
                &BMK,
                account_id(),
                KEYSET,
                0,
                piece_id,
                &[0x66; 24],
                piece,
            )
            .unwrap();
            let mut wire = piece.wire;
            if damage == Some("piece") {
                *wire.last_mut().unwrap() ^= 1;
            }
            fixtures.push(object_fixture(piece_id, wire));
            piece.row
        })
        .collect();
    let root = packed.into_root(pieces).unwrap();
    let mut commit = SignedCommit::build_pieced(
        CommitHeader {
            fmt_features: 0,
            writer_device_id: device,
            writer_device_seq: u64::from(rank),
            control_head: head,
            parents: Vec::new(),
            key_epoch: 0,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: false,
            checkpoint_anchors: Vec::new(),
            header_archives: Vec::new(),
        },
        &entries,
        &root,
        signer,
    )
    .unwrap();
    let hash = if damage == Some("hash") {
        [0x44; 32]
    } else {
        commit.commit_hash()
    };
    if damage == Some("signature") {
        commit.sig[0] ^= 1;
    }
    let context = ObjectContext {
        account_id: account_id(),
        keyset_id: KEYSET,
        key_epoch: if damage == Some("epoch") { 1 } else { 0 },
        object_type: ObjectType::Manifest,
        object_id: id,
        encoding: Encoding::Zstd,
    };
    let wire = envelope::seal(
        &BMK,
        &context,
        &[0x78; 24],
        &commit.to_pieced_root_plaintext(&root).unwrap(),
    )
    .unwrap();
    if damage != Some("missing") {
        fixtures.push(object_fixture(id, wire));
    }
    (
        Backup {
            device: crate::hex16(&device),
            manifest_id: crate::hex16(&id),
            commit_hash: crate::hex32(&hash),
        },
        fixtures,
        commit,
    )
}

fn publish_fixtures(
    worker: &mut WorkerHarness,
    record: &control::ControlRecord,
    device: [u8; 16],
    backups: &[Backup],
) {
    let account = account_id();
    let client = worker.client_for_account(account).unwrap();
    let head = control::record_hash(record);
    let reply = client.post_v2(account, "lifecycle", &json!({
        "operation":"genesis_create", "account_generation":1, "quota_bytes":1000000,
        "device":device, "control_head":head,"control_record":control::record_to_bytes(record),
    }), V2Credential::AccountJwt).unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    worker.with_worker_stopped(|dir| {
        let (db, _) = worker::open_account_do(dir, account)?;
        let exported = engram_core::device_name::seal(&BMK, &KEYSET, &account, device, 0, DEVICE_NAME).unwrap();
        let device = crate::hex16(&device);
        db.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS v3_device_names(device BLOB PRIMARY KEY,epoch INTEGER NOT NULL,sealed BLOB NOT NULL,updated_at INTEGER NOT NULL);
             INSERT INTO v3_device_names VALUES(x'{device}',0,x'{}',0);
             INSERT OR IGNORE INTO v3_floors(device) VALUES(x'{device}');", crate::hex_bytes(&exported.sealed))).map_err(|e| e.to_string())?;
        for (index, row) in backups.iter().enumerate() {
            // Reverse upload time deliberately: the signed capture time is
            // displayed and the rank, not upload order, chooses the backup.
            db.execute_batch(&format!(
                "INSERT INTO v3_generations(device,rank,manifest_id,published_at,head_hash,state,quarantined_at,object_count,payload,size_bytes)
                 VALUES(x'{device}',{},x'{}',{},x'{}',0,NULL,1,x'',4096);",
                index + 1, row.manifest_id, 200 - index, row.commit_hash,
            )).map_err(|e| e.to_string())?;
        }
        Ok(())
    }).unwrap();
}

pub(in crate::restore_runtime) struct JoinFixture {
    pub worker: WorkerHarness,
    pub picked: Value,
    pub account: [u8; 16],
    genesis: control::ControlRecord,
    signer: SigningKey,
}

impl JoinFixture {
    pub fn start() -> Option<Self> {
        Self::with_legacy_copy(false)
    }

    pub fn with_legacy_copy(legacy: bool) -> Option<Self> {
        let runtime = worker::runtime_or_skip()?;
        let recorded = RecordedVault::new();
        let (genesis, signer, device) = genesis();
        let head = control::record_hash(&genesis);
        let (picked, mut objects) = backup_objects(&signer, device, head, 1, None);
        let mut scope: Vec<_> = objects
            .iter()
            .map(|object| crate::hex_to_16(object.key.rsplit_once('/').unwrap().1).unwrap())
            .collect();
        scope.sort_unstable();
        let mut copy = wrapper_fixture(&recorded, head);
        if legacy {
            let payload = account::build_wrapper_payload(
                &KEYSET,
                &[(0, BMK)],
                &SigningKey::from_bytes(&RECOVERY_SEED),
                &head,
            );
            copy.bytes = wrapper::seal_wrapper(
                &wrapper::generate_code(&[7; 16]),
                &account_id(),
                &KEYSET,
                0,
                wrapper::ArgonParams::default(),
                [6; 16],
                [5; 24],
                &payload,
            )
            .unwrap();
        }
        objects.push(copy);
        let mut worker = WorkerHarness::start(runtime, &objects).unwrap();
        std::fs::write(worker.persist_dir().join("restore-preview-enabled"), []).unwrap();
        worker.restart().unwrap();
        publish_fixtures(
            &mut worker,
            &genesis,
            device,
            &[Backup {
                device: picked.device.clone(),
                manifest_id: picked.manifest_id.clone(),
                commit_hash: picked.commit_hash.clone(),
            }],
        );
        // The confirmed pin reads the generation's immutable object set, not
        // just the published columns the preview reads.
        worker
            .with_worker_stopped(|dir| {
                let (db, _) = worker::open_account_do(dir, account_id())?;
                let manifest = crate::hex_to_16(&picked.manifest_id).unwrap();
                // Inline record descriptor, codec v1, retained state, and the
                // generation's full and generation-section object vectors.
                let mut payload = vec![0, 1];
                payload.extend(device);
                payload.extend(1u64.to_le_bytes());
                payload.push(0);
                payload.extend(manifest);
                for _ in 0..2 {
                    payload.extend((scope.len() as u64).to_le_bytes());
                    payload.extend(scope.iter().flatten());
                }
                payload.extend([0; 16]); // No entry sections or retained-per-entry ranks.
                db.execute(
                    "UPDATE v3_generations SET payload=?,object_count=? WHERE rank=1",
                    rusqlite::params![payload, scope.len() as i64],
                )
                .map_err(|error| error.to_string())?;
                Ok(())
            })
            .unwrap();
        let fixture = Self {
            worker,
            picked: json!(picked),
            account: account_id(),
            genesis,
            signer,
        };
        fixture.allow_recovery();
        Some(fixture)
    }

    fn allow_recovery(&self) {
        let client = self.worker.client_for_account(self.account).unwrap();
        let reply = client
            .post_v2(
                self.account,
                "test-usage",
                &json!({"op":"stub","path":"/__stub/rules","body":{
                    "account":ACCOUNT, "computerCounts":{"keyId":ulid::encode([0x61;16]),
                        "reply":{"ok":true,"counts":true,"deletion_asked":false}}
                }}),
                V2Credential::AccountJwt,
            )
            .unwrap();
        assert_eq!(reply.status, 200);
    }

    pub fn configure(&self, state: &mut EngramState, run: &str, url: &str) {
        let vault = RecordedVault::new();
        let mut reply: Value =
            serde_json::from_str(vault.recorded("fetch", "run", "reply_utf8")).unwrap();
        reply["result"]["run"] = json!(run);
        reply["result"]["backup"] = self.picked.clone();
        *vault.run_reply.lock().unwrap() = Some(reply);
        state.settings.test_cloud_url(url);
        state.restore_preview.enabled = true;
        state.restore_preview.recorded_vault = Some(vault);
    }

    pub fn change_vault(state: &EngramState, field: &str, value: Value) -> Value {
        let vault = state.restore_preview.recorded_vault.as_ref().unwrap();
        let mut reply = vault.run_reply.lock().unwrap();
        let result = &mut reply.as_mut().unwrap()["result"];
        let field = if let Some(part) = field.strip_prefix("backup.") {
            &mut result["backup"][part]
        } else {
            &mut result[field]
        };
        std::mem::replace(field, value)
    }

    pub fn forget_key(state: &EngramState, forget: bool) {
        Self::key_mode(state, if forget { 4 } else { 0 });
    }

    pub fn key_mode(state: &EngramState, mode: u8) {
        state
            .restore_preview
            .recorded_vault
            .as_ref()
            .unwrap()
            .key_mode
            .store(mode, Ordering::SeqCst);
    }

    pub async fn try_key(state: &Arc<EngramState>) -> Value {
        dispatch(state, binding(claustrum()), TRY, json!({"try": TRY_ID}))
            .await
            .1
    }

    pub async fn sources(state: &Arc<EngramState>) -> Value {
        dispatch(state, binding(Principal::Direct), SOURCES, json!({}))
            .await
            .1
    }

    pub fn set_backup_removed(&mut self, removed: bool) {
        self.worker
            .with_worker_stopped(|dir| {
                let (db, _) = worker::open_account_do(dir, self.account)?;
                db.execute(
                    "UPDATE v3_generations SET state=? WHERE rank=1",
                    [if removed { 3 } else { 0 }],
                )
                .map_err(|error| error.to_string())?;
                Ok(())
            })
            .unwrap();
        self.allow_recovery();
    }

    pub fn extend_history(&mut self, records: u64) {
        let target = self.target();
        let chain = crate::decode_verified_chain(
            &target.get_chain_with_account_jwt(&self.account, 0).unwrap(),
        )
        .unwrap();
        let mut tip = chain.last().unwrap().clone();
        assert!(control::record_hash(&chain[0]) == control::record_hash(&self.genesis));
        self.worker
            .with_worker_stopped(|dir| {
                let (mut db, _) = worker::open_account_do(dir, self.account)?;
                let tx = db.transaction().map_err(|error| error.to_string())?;
                while tip.seq + 1 < records {
                    tip = control::sign_record(
                        control::record_hash(&tip),
                        tip.seq + 1,
                        &self.signer,
                        control::RecordBody::GcPlan {
                            plan_digest: [4; 32],
                            sweep_epoch: 1,
                            ts: NOW_US,
                        },
                    );
                    tx.execute(
                        "INSERT INTO v2_control_chain(seq, wire) VALUES (?, ?)",
                        rusqlite::params![
                            i64::try_from(tip.seq).unwrap(),
                            control::record_to_bytes(&tip)
                        ],
                    )
                    .map_err(|error| error.to_string())?;
                }
                tx.execute(
                    "UPDATE v2_control_meta SET control_head=? WHERE id=1",
                    [&control::record_hash(&tip)],
                )
                .map_err(|error| error.to_string())?;
                tx.commit().map_err(|error| error.to_string())
            })
            .unwrap();
        self.allow_recovery();
    }

    pub fn target(&self) -> crate::cloud::CloudTarget {
        let client = self.worker.client_for_account(self.account).unwrap();
        crate::cloud::CloudTarget::new(self.worker.base_url(), client.account_jwt().into(), None)
    }

    pub fn assert_no_join_credentials(&self, state: &EngramState, observed: &[u8]) {
        let vault = state.restore_preview.recorded_vault.as_ref().unwrap();
        let reply = vault.key();
        let encoded = reply["result"]["key_b64url"].as_str().unwrap();
        let key = jwt::b64url_decode(encoded).unwrap();
        let signer = SigningKey::from_bytes(&RECOVERY_SEED);
        let head = control::record_hash(&self.genesis);
        let mut forbidden = vec![encoded.as_bytes().to_vec(), key, RECOVERY_SEED.to_vec()];
        for (index, token) in vault.tokens.lock().unwrap().iter().enumerate() {
            let jti = [u8::try_from(index + 1).unwrap(); 16];
            let proof = engram_core::restore_preview::signing_message(self.account, head, jti);
            let signature = signer.sign(&proof).to_bytes();
            forbidden.push(token.as_bytes().to_vec());
            forbidden.push(signature.to_vec());
            forbidden.push(crate::hex_bytes(&signature).into_bytes());
        }
        let file = state.keystore.as_ref().unwrap();
        if let Some(keys) = file.load().unwrap() {
            forbidden.push(keys.device_seed.to_vec());
            forbidden.push(crate::hex_bytes(&keys.device_seed).into_bytes());
        }
        for secret in forbidden {
            let contains =
                |bytes: &[u8]| bytes.windows(secret.len()).any(|window| window == secret);
            assert!(
                !contains(observed),
                "a restore credential appeared in a reply or log"
            );
            for (_, bytes) in local_files(&file.data_dir()) {
                assert!(
                    !contains(&bytes),
                    "a restore credential appeared in a local file"
                );
            }
        }
    }

    pub fn contend_at_reset(&self, times: u8) -> engram_worker_harness::proxy::FaultRule {
        use engram_worker_harness::proxy::ProxyFault;

        let target = self.target();
        let account = self.account;
        let authority = SigningKey::from_bytes(&RECOVERY_SEED);
        let mut won = 0;
        Box::new(move |request| {
            if request.method != "POST" || !request.path.ends_with("/recovery") || won == times {
                return None;
            }
            let pending: Vec<u8> =
                serde_json::from_value(request.json_body.as_ref().unwrap()["record"].clone())
                    .unwrap();
            let pending = control::record_from_bytes(&pending).unwrap();
            won += 1;
            let key = SigningKey::from_bytes(&[0x90 + won; 32]);
            let competitor = control::sign_record(
                pending.parent,
                pending.seq,
                &authority,
                control::RecordBody::RecoveryReset {
                    new_device_pubkey: key.verifying_key().to_bytes(),
                    device_pseudonym: [0x90 + won; 16],
                    recovery_authority_pubkey: authority.verifying_key().to_bytes(),
                    wrapper_epoch: 0,
                    ts: NOW_US,
                },
            );
            // The other computer lands while this computer's proposal is
            // still in flight. Forward the losing proposal to the real Worker.
            target
                .recovery_reset_append(&account, &control::record_to_bytes(&competitor))
                .unwrap();
            None::<ProxyFault>
        })
    }
}

fn call_vectors(name: &str, value: &Value) {
    let root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/engram-restore-preview-calls-v1");
    let mut bytes = serde_json::to_string_pretty(value).unwrap();
    bytes.push('\n');
    if std::env::var_os("ENGRAM_RECORD_RESTORE_PREVIEW").is_some() {
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(format!("{name}.received.json")), bytes).unwrap();
    } else {
        assert_eq!(
            bytes,
            std::fs::read_to_string(root.join(format!("{name}.json"))).unwrap()
        );
    }
}

fn local_files(root: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(std::path::PathBuf, Vec<u8>)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                walk(root, &path, out);
            } else if entry.file_type().unwrap().is_file()
                // SQLite's index of its log holds nothing of its own, changes
                // when somebody reads, and Windows refuses its locked bytes.
                && !path.to_string_lossy().ends_with("-shm")
                // Windows also refuses to read the store's lease while it is
                // held. The other systems read it here.
                && !(cfg!(windows) && path.extension().is_some_and(|e| e == "lease"))
            {
                out.push((
                    path.strip_prefix(root).unwrap().to_owned(),
                    std::fs::read(path).unwrap(),
                ));
            }
        }
    }
    let mut list = Vec::new();
    walk(root, root, &mut list);
    list.sort();
    list
}

#[derive(Clone, Default)]
pub(in crate::restore_runtime) struct Log(pub Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn try_reply(recorded: &RecordedVault, case: &str) -> Value {
    serde_json::from_str(recorded.recorded("try", case, "reply_utf8")).unwrap()
}

#[test]
fn restore_key_try_reopens_copy_when_history_moves_during_download() {
    let Some(fixture) = JoinFixture::start() else {
        return;
    };
    let proxy = worker::proxy::RecordingProxy::start(fixture.worker.base_url()).unwrap();
    let target = fixture.target();
    let account = fixture.account;
    let recovery = SigningKey::from_bytes(&RECOVERY_SEED);
    let bootstrap = SigningKey::from_bytes(&[0x76; 32]);
    let reset = control::sign_record(
        control::record_hash(&fixture.genesis),
        1,
        &recovery,
        control::RecordBody::RecoveryReset {
            new_device_pubkey: bootstrap.verifying_key().to_bytes(),
            device_pseudonym: [0x76; 16],
            recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
            wrapper_epoch: 0,
            ts: NOW_US,
        },
    );
    let mut append = Some(Box::new(move || {
        target
            .recovery_reset_append(&account, &control::record_to_bytes(&reset))
            .unwrap();
    }) as Box<dyn FnOnce() + Send>);
    proxy.hold_responses(Box::new(move |request| {
        if request.method == "GET" && request.path.starts_with("/wrapper/") {
            append.take()
        } else {
            None
        }
    }));
    let (home, mut state) = crate::test_support::ceremony_test_state();
    let _cleanup = crate::ProvisionalDirectory::new(home);
    fixture.configure(&mut state, "rr_unused", &proxy.url());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert_eq!(
        rt.block_on(JoinFixture::try_key(&Arc::new(state)))["result"]["state"],
        "opens"
    );
    assert_eq!(
        proxy
            .take_requests()
            .iter()
            .filter(|request| request.path.starts_with("/wrapper/"))
            .count(),
        2,
        "opens must come from a fresh read of the copy after the head changes"
    );
}

#[test]
fn restore_sources_does_not_reuse_preview_opened_with_another_key() {
    let Some(fixture) = JoinFixture::start() else {
        return;
    };
    let (home, mut state) = crate::test_support::ceremony_test_state();
    let _cleanup = crate::ProvisionalDirectory::new(home);
    fixture.configure(&mut state, "rr_unused", &fixture.worker.base_url());
    let state = Arc::new(state);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert!(rt.block_on(JoinFixture::sources(&state))["result"].is_object());
    assert!(state.restore_preview.slot.lock().unwrap().opened.is_some());

    // The vault now holds a different key, not the one that opened our cache.
    JoinFixture::key_mode(&state, 1);
    let reply = rt.block_on(JoinFixture::sources(&state));
    assert_eq!(reply["code"], "recovery_other_key");
}

#[test]
fn restore_preview_real_worker_dispatch_reads_without_enrollment_or_writes() {
    let Some(wrangler) = worker::runtime_or_skip() else {
        return;
    };
    let recorded = RecordedVault::new();
    let (genesis, signer, device) = genesis();
    let head = control::record_hash(&genesis);
    let mut fixtures = vec![wrapper_fixture(&recorded, head)];
    let mut backups = Vec::new();
    for (index, damage) in [None, None, Some("signature"), Some("hash"), Some("piece")]
        .into_iter()
        .enumerate()
    {
        let (backup, objects) = backup_objects(&signer, device, head, index as u8 + 1, damage);
        fixtures.extend(objects);
        backups.push(backup);
    }
    let mut worker = WorkerHarness::start(wrangler, &fixtures).unwrap();
    let (home, mut state) = crate::test_support::ceremony_test_state();
    state.settings.test_cloud_url(&worker.base_url());
    state.restore_preview.enabled = true;
    state.restore_preview.recorded_vault = Some(recorded.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (state, _service) = rt.block_on(async { PreviewService::connect(state) });
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _tracing = tracing::subscriber::set_default(subscriber);
    let direct = || binding(Principal::Direct);
    let candidate = || binding(claustrum());
    let attempt = || json!({"try": TRY_ID});

    let answer = rt
        .block_on(dispatch(&state, direct(), SOURCES, json!({})))
        .1;
    assert_eq!(answer["code"], "cloud_update_required");
    assert_eq!(
        answer["message"],
        "The backup service can't show your backups on a new computer yet. Try again later."
    );
    for marker in [
        "restore-preview-enabled",
        "account-erase-test",
        "account-erase-enabled",
    ] {
        std::fs::write(worker.persist_dir().join(marker), []).unwrap();
    }
    worker.restart().unwrap();
    assert_eq!(
        rt.block_on(dispatch(&state, candidate(), TRY, attempt())).1,
        try_reply(&recorded, "not_set_up")
    );
    publish_fixtures(&mut worker, &genesis, device, &backups);
    let change_corrupt_visibility = |worker: &mut WorkerHarness, state: u8| {
        worker
            .with_worker_stopped(|dir| {
                let (db, _) = worker::open_account_do(dir, account_id())?;
                db.execute_batch(&format!(
                    "UPDATE v3_generations SET state={state} WHERE rank>2;"
                ))
                .map_err(|e| e.to_string())
            })
            .unwrap();
    };
    change_corrupt_visibility(&mut worker, 3);
    let sql = "SELECT 'chain',seq,hex(wire),'' FROM v2_control_chain UNION ALL SELECT 'backups',rank,hex(manifest_id),hex(head_hash) FROM v3_generations ORDER BY 1,2";
    let cloud_before = worker.account_rows(account_id(), sql).unwrap();
    let local_before = local_files(&home);

    let right = rt.block_on(dispatch(&state, candidate(), TRY, attempt()));
    assert_eq!(right, (FrameType::Response, try_reply(&recorded, "opens")));
    recorded.key_mode.store(1, Ordering::SeqCst);
    let other = rt.block_on(dispatch(&state, candidate(), TRY, attempt())).1;
    let want_id = recorded.key()["result"]["recovery_key_id"].clone();
    assert_eq!(
        other["result"],
        json!({"state":"other_key","needs_key_id":want_id})
    );
    recorded.key_mode.store(2, Ordering::SeqCst);
    assert_eq!(
        rt.block_on(dispatch(&state, candidate(), TRY, attempt())).1,
        try_reply(&recorded, "incomplete")
    );
    recorded.key_mode.store(0, Ordering::SeqCst);
    recorded.token_mode.store(1, Ordering::SeqCst);
    let (kind, sources) = rt.block_on(dispatch(&state, direct(), SOURCES, json!({})));
    assert_eq!(kind, FrameType::Response, "{sources}");
    let computer = &sources["result"]["computers"][0];
    assert_eq!(computer["name"], DEVICE_NAME);
    // The hand-over of a restore takes the name from here once the computer left the account.
    let device = crate::hex_to_16(computer["device"].as_str().unwrap()).unwrap();
    assert_eq!(
        crate::enrollment::device_name::known(&device).as_deref(),
        Some(DEVICE_NAME)
    );
    assert_eq!(computer["device"], backups[1].device);
    assert_eq!(computer["more_backups"], true);
    assert_eq!(computer["newest"]["made_at_ms"], NOW_US / 1_000 + 50);
    assert_eq!(computer["newest"]["download_bytes"], 4096);
    assert!(computer.get("this_computer").is_none());
    let device_params = json!({"device":backups[1].device});
    let history = rt
        .block_on(dispatch(&state, direct(), SOURCES, device_params.clone()))
        .1;
    assert_eq!(history["result"]["backups"].as_array().unwrap().len(), 2);

    let selection = json!(&backups[1]);
    let (kind, first) = rt.block_on(dispatch(&state, direct(), INVENTORY, selection.clone()));
    assert_eq!(kind, FrameType::Response, "{first}");
    let page = &first["result"];
    assert_eq!(page["more"], true);
    assert_eq!(page["entries"].as_array().unwrap().len(), 50);
    for entry in page["entries"].as_array().unwrap() {
        let keys = entry
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            keys,
            ["disk_bytes", "download_bytes", "id", "module", "read_at_ms"]
        );
    }
    assert!(!first
        .to_string()
        .contains("private-name-hidden-from-the-preview"));
    let mut next_selection = selection.clone();
    next_selection["cursor"] = page["next_cursor"].clone();
    let second = rt
        .block_on(dispatch(
            &state,
            direct(),
            INVENTORY,
            next_selection.clone(),
        ))
        .1;
    assert_eq!(second["result"]["entries"][0]["id"], "example/unit-50");
    assert_eq!(second["result"]["more"], false);
    assert_eq!(second["result"]["download_bytes"], page["download_bytes"]);
    assert!(second["result"].get("next_cursor").is_none());
    assert_eq!(local_files(&home), local_before);
    assert_eq!(
        worker.account_rows(account_id(), sql).unwrap(),
        cloud_before
    );
    assert!(state.enrollment().is_none());

    let mut stale_selection = selection.clone();
    stale_selection["manifest_id"] = json!(crate::hex16(&[0x11; 16]));
    let stale = rt
        .block_on(dispatch(
            &state,
            direct(),
            INVENTORY,
            stale_selection.clone(),
        ))
        .1;
    assert_eq!(stale["code"], "backup_unavailable");
    let recorded_calls = json!([
        {"op":TRY,"params":attempt(),"reply":right.1},
        {"op":SOURCES,"params":{},"reply":sources},
        {"op":SOURCES,"params":device_params,"reply":history},
        {"op":INVENTORY,"params":selection,"reply":first},
        {"op":INVENTORY,"params":next_selection,"reply":second},
        {"op":INVENTORY,"params":stale_selection,"reply":stale},
    ]);

    change_corrupt_visibility(&mut worker, 0);
    for backup in &backups[2..] {
        let (kind, reply) = rt.block_on(dispatch(&state, direct(), INVENTORY, json!(backup)));
        assert_eq!(kind, FrameType::Error);
        assert_eq!(reply["code"], "object_corrupt", "{reply}");
        assert_eq!(
            reply["message"],
            "This backup is damaged. Choose another one."
        );
    }
    change_corrupt_visibility(&mut worker, 3);
    let new_record = control::sign_record(
        head,
        1,
        &signer,
        control::RecordBody::Lifecycle(control::LifecycleAct::QuotaLower {
            quota_bytes: 900_000,
        }),
    );
    let client = worker.client_for_account(account_id()).unwrap();
    let reply = client
        .post_v2(
            account_id(),
            "lifecycle",
            &json!({"operation":"signed_act","record":control::record_to_bytes(&new_record)}),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    let (kind, _) = rt.block_on(dispatch(&state, direct(), SOURCES, json!({})));
    assert_eq!(kind, FrameType::Response);
    assert_eq!(
        state
            .restore_preview
            .slot
            .lock()
            .unwrap()
            .opened
            .as_ref()
            .unwrap()
            .roster
            .head,
        control::record_hash(&new_record)
    );

    recorded.token_mode.store(2, Ordering::SeqCst);
    assert_eq!(
        rt.block_on(dispatch(&state, direct(), SOURCES, json!({})))
            .1["code"],
        "machine_revoked"
    );
    recorded.key_mode.store(3, Ordering::SeqCst);
    assert_eq!(
        rt.block_on(dispatch(&state, direct(), SOURCES, json!({})))
            .1["code"],
        "vault_update_required"
    );
    recorded.key_mode.store(4, Ordering::SeqCst);
    assert_eq!(
        rt.block_on(dispatch(&state, direct(), SOURCES, json!({})))
            .1["code"],
        "needs_recovery_key"
    );
    assert!(state.restore_preview.slot.lock().unwrap().opened.is_none());
    recorded.key_mode.store(0, Ordering::SeqCst);
    let old_code = wrapper::generate_code(&[0x21; 16]);
    let old_copy = wrapper::seal_wrapper(
        &old_code,
        &account_id(),
        &KEYSET,
        0,
        Default::default(),
        [0x55; 16],
        [0x57; 24],
        &account::build_wrapper_payload(
            &KEYSET,
            &[(0, BMK)],
            &SigningKey::from_bytes(&RECOVERY_SEED),
            &head,
        ),
    )
    .unwrap();
    worker
        .put_r2_fixture(
            &format!(
                "{}/wrapper/{}",
                crate::hex16(&account_id()),
                crate::hex32(&LOCATOR)
            ),
            &old_copy,
        )
        .unwrap();
    assert_eq!(
        rt.block_on(dispatch(&state, candidate(), TRY, attempt())).1,
        try_reply(&recorded, "old_form")
    );
    let (_, reply) = rt.block_on(dispatch(&state, direct(), SOURCES, json!({})));
    assert_eq!(reply["code"], "recovery_uses_old_code");
    assert_eq!(
        reply["message"],
        "These backups open with your old recovery code, not with recovery words."
    );
    let response = worker::local_http_client().build().unwrap().post(format!("{}/__account-erase-test/erase", worker.base_url()))
        .header("content-type", "application/json")
        .body(json!({"account_id":ACCOUNT,"deletion_id":ulid::encode([0x71;16]),"started_at_ms":NOW_US/1_000}).to_string())
        .send().unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        rt.block_on(dispatch(&state, candidate(), TRY, attempt())).1,
        try_reply(&recorded, "unreachable")
    );
    assert_eq!(
        rt.block_on(dispatch(&state, direct(), SOURCES, json!({})))
            .1["code"],
        "account_gone"
    );

    let output = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned() + &worker.logs();
    for secret in recorded.tokens.lock().unwrap().iter().cloned().chain([
        recorded.key()["result"]["key_b64url"]
            .as_str()
            .unwrap()
            .to_owned(),
        crate::hex32(&SOURCE_SEED),
        crate::hex32(&RECOVERY_SEED),
        crate::hex32(&BMK),
        old_code.to_string(),
    ]) {
        assert!(!output.contains(&secret), "preview leaked a secret to logs");
    }
    state.restore_preview.stop();
    assert!(state.restore_preview.slot.lock().unwrap().opened.is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(home);
    call_vectors("cases", &recorded_calls);
}

#[test]
fn restore_preview_unreadable_roots_do_not_hide_other_backups() {
    let Some(wrangler) = worker::runtime_or_skip() else {
        return;
    };
    let recorded = RecordedVault::new();
    let mut peers = [1, 2, 3].map(|seed| {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let device = engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes());
        (key, device)
    });
    peers.sort_by_key(|(_, id)| *id);
    let [(left_key, left), (signer, _), (right_key, right)] = peers;
    let (genesis, signer, middle) = genesis_with_signer(signer);
    let genesis_head = control::record_hash(&genesis);
    let add = |parent, seq, key: &SigningKey, device| {
        control::sign_record(
            parent,
            seq,
            &signer,
            control::RecordBody::RosterAdd {
                new_pubkey: key.verifying_key().to_bytes(),
                device_pseudonym: device,
                ts: seq + 1,
            },
        )
    };
    let add_left = add(genesis_head, 1, &left_key, left);
    let add_right = add(control::record_hash(&add_left), 2, &right_key, right);
    let head = control::record_hash(&add_right);
    let mut objects = vec![wrapper_fixture(&recorded, genesis_head)];
    let mut backups = Vec::new();
    for (index, damage) in [
        None,
        Some("missing"),
        Some("signature"),
        None,
        Some("epoch"),
    ]
    .into_iter()
    .enumerate()
    {
        let (backup, fixtures) = backup_objects(&signer, middle, head, index as u8 + 1, damage);
        objects.extend(fixtures);
        backups.push(backup);
    }
    let mut peers = Vec::new();
    for (key, device, object) in [(&left_key, left, 0x11), (&right_key, right, 0x12)] {
        let (backup, fixtures) = backup_objects_with_id(key, device, head, 1, object, None);
        objects.extend(fixtures);
        peers.push(backup);
    }
    let mut worker = WorkerHarness::start(wrangler, &objects).unwrap();
    std::fs::write(worker.persist_dir().join("restore-preview-enabled"), []).unwrap();
    worker.restart().unwrap();
    publish_fixtures(&mut worker, &genesis, middle, &backups);
    let mut client = worker.client_for_account(account_id()).unwrap();
    for (record, devices) in [
        (add_left, vec![middle, left]),
        (add_right, vec![middle, left, right]),
    ] {
        client
            .mint_worker_token(account_id(), &signer, record.parent, 1)
            .unwrap();
        let response = client
            .post_v2(
                account_id(),
                "roster",
                &json!({
                    "operation":"control_head_cas", "expected_head":record.parent,
                    "new_head":control::record_hash(&record), "seq":record.seq,
                    "record":control::record_to_bytes(&record), "devices":devices,
                }),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
    }
    worker.with_worker_stopped(|dir| {
        let (db, _) = worker::open_account_do(dir, account_id())?;
        for backup in &peers {
            db.execute_batch(&format!(
                "INSERT OR IGNORE INTO v3_floors(device) VALUES(x'{device}');
                 INSERT INTO v3_generations(device,rank,manifest_id,published_at,head_hash,state,quarantined_at,object_count,payload,size_bytes)
                 VALUES(x'{device}',1,x'{manifest}',200,x'{hash}',0,NULL,1,x'',4096);",
                device=backup.device, manifest=backup.manifest_id, hash=backup.commit_hash,
            )).map_err(|e| e.to_string())?;
        }
        db.execute_batch("UPDATE v3_generations SET state=3 WHERE rank>3;").map_err(|e| e.to_string())
    }).unwrap();

    let mut state = EngramState::default();
    state.settings.test_cloud_url(&worker.base_url());
    state.restore_preview.enabled = true;
    state.restore_preview.recorded_vault = Some(recorded);
    let state = Arc::new(state);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let call =
        |method, params| rt.block_on(dispatch(&state, binding(Principal::Direct), method, params));
    let (kind, computers) = call(SOURCES, json!({}));
    assert_eq!(kind, FrameType::Response, "{computers}");
    let rows = computers["result"]["computers"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for (row, peer) in [(&rows[0], &peers[0]), (&rows[2], &peers[1])] {
        assert_eq!(row["device"], peer.device);
        assert_eq!(row["newest"]["made_at_ms"], NOW_US / 1_000);
        assert!(row["newest"].get("unreadable").is_none());
    }
    assert_eq!(
        rows[1],
        json!({
            "device": backups[2].device, "name": DEVICE_NAME, "more_backups": true,
            "newest": {
                "account_id": ACCOUNT, "manifest_id": backups[2].manifest_id,
                "commit_hash": backups[2].commit_hash, "download_bytes": 4096, "unreadable": true,
            },
        })
    );
    worker
        .with_worker_stopped(|dir| {
            let (db, _) = worker::open_account_do(dir, account_id())?;
            db.execute_batch("UPDATE v3_generations SET state=0 WHERE rank>3;")
                .map_err(|e| e.to_string())
        })
        .unwrap();
    let device = json!({"device":backups[0].device});
    let (kind, history) = call(SOURCES, device.clone());
    assert_eq!(kind, FrameType::Response, "{history}");
    let rows = history["result"]["backups"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    for (row, backup) in rows.iter().zip(backups.iter().rev()) {
        assert_eq!(row["manifest_id"], backup.manifest_id);
    }
    // The rank-2 row remains in the list, but its root is gone by object read.
    for (index, refusal) in [
        (0, "recovery_incomplete"),
        (2, "object_corrupt"),
        (3, "backup_unavailable"),
    ] {
        let backup = &backups[4 - index];
        assert_eq!(
            rows[index],
            json!({
                "device": backup.device, "account_id": ACCOUNT, "manifest_id": backup.manifest_id,
                "commit_hash": backup.commit_hash, "download_bytes": 4096, "unreadable": true,
            })
        );
        let (kind, reply) = call(INVENTORY, json!(backup));
        assert_eq!(kind, FrameType::Error);
        assert_eq!(reply["code"], refusal, "{reply}");
    }
    for index in [1, 4] {
        assert_eq!(rows[index]["made_at_ms"], NOW_US / 1_000);
        assert!(rows[index].get("unreadable").is_none());
    }
    call_vectors(
        "unreadable",
        &json!([
            {"op":SOURCES,"params":{},"reply":computers},
            {"op":SOURCES,"params":device,"reply":history},
        ]),
    );

    assert!(computers["result"]["computers"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row.get("removed").is_none()));
    let removal = control::sign_record(
        head,
        3,
        &signer,
        control::RecordBody::RosterRevoke {
            revoked_pubkey: right_key.verifying_key().to_bytes(),
            reason_class: 0,
            ts: 4,
        },
    );
    let mut client = worker.client_for_account(account_id()).unwrap();
    client
        .mint_worker_token(account_id(), &signer, head, 1)
        .unwrap();
    let response = client
        .post_v2(
            account_id(),
            "roster",
            &json!({
                "operation":"control_head_cas", "expected_head":head,
                "new_head":control::record_hash(&removal), "seq":removal.seq,
                "record":control::record_to_bytes(&removal), "devices":[middle, left],
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    let (kind, after) = call(SOURCES, json!({}));
    assert_eq!(kind, FrameType::Response, "{after}");
    let mut expected = computers["result"]["computers"].clone();
    expected[2]["removed"] = json!(true);
    // The middle computer's newest backup is another one by now.
    expected[1] = after["result"]["computers"][1].clone();
    assert!(expected[1].get("removed").is_none());
    assert_eq!(after["result"]["computers"], expected);
    call_vectors(
        "removed",
        &json!([{"op":SOURCES,"params":{},"reply":after}]),
    );
}

#[tokio::test]
async fn restore_preview_rate_limit_prevents_cloud_retries_and_is_not_a_key_verdict() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let service = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = service.local_addr().unwrap();
    let request = tokio::spawn(async move {
        let (mut client, _) = service.accept().await.unwrap();
        let mut buffer = [0; 4096];
        let n = client.read(&mut buffer).await.unwrap();
        assert!(buffer[..n].starts_with(b"GET /a/"));
        let body = br#"{"code":"restore_rate_limited","retry_after_ms":42000}"#;
        let headers = format!("HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        client.write_all(headers.as_bytes()).await.unwrap();
        client.write_all(body).await.unwrap();
    });
    let mut state = EngramState::default();
    let recorded = RecordedVault::new();
    state.restore_preview.enabled = true;
    state.restore_preview.recorded_vault = Some(recorded.clone());
    state.settings.test_cloud_url(&format!("http://{address}"));
    let state = Arc::new(state);
    let (kind, reply) = dispatch(&state, binding(Principal::Direct), SOURCES, json!({})).await;
    assert_eq!(kind, FrameType::Error);
    assert_eq!(reply["code"], "restore_rate_limited");
    request.await.unwrap();
    assert_eq!(
        dispatch(&state, binding(claustrum()), TRY, json!({"try":TRY_ID}))
            .await
            .1,
        try_reply(&recorded, "unreachable")
    );
    assert_eq!(
        recorded.tokens.lock().unwrap().len(),
        1,
        "no second cloud token within the retry window"
    );
}
