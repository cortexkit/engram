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
        })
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
            let mut tokens = self.tokens.lock().unwrap();
            let token = token(tokens.len() as u8 + 1, mode == 1);
            tokens.push(token.clone());
            return Ok(json!({"result":{"jwt":token,"account":ACCOUNT,"audience":"cortexkit-engram:restore"}}).to_string().into_bytes());
        }
        let mode = self.key_mode.load(Ordering::SeqCst);
        let case = match request["params"].as_object().unwrap() {
            params if params.contains_key("try") => "matching_try",
            params if params.contains_key("backup") => "pick",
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
        assert_eq!(request, expected);
        if mode == 0 {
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
            {"audience":"cortexkit-account:backup-enable", "operation":"account_token"}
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
    assert!(OPS.iter().all(|op| !declared.contains(*op)));
    let enabled =
        serde_json::to_value(crate::manifest_with_restore_preview("engram", true)).unwrap();
    assert_eq!(
        enabled["provider_declarations"]["claustrum"]["grants"][2],
        json!({"audience":"cortexkit-engram:restore","operation":"account_token"})
    );
    let wire = enabled.to_string();
    assert!(OPS.iter().all(|op| wire.contains(op)));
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
    for (caller, method) in [
        (binding(Principal::Direct), TRY),
        (binding(claustrum()), SOURCES),
        (scoped, INVENTORY),
        (paired, SOURCES),
        (local_module, INVENTORY),
        (reserved, TRY),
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
    let signer = SigningKey::from_bytes(&SOURCE_SEED);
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
    use commit::{CommitHeader, Entry, Item, ItemKind, SignedCommit};
    use envelope::{Encoding, ObjectContext, ObjectType};
    let id = [rank; 16];
    let entries = (0..if rank == 2 { 51 } else { 1 })
        .map(|i| Entry {
            entry_id: format!("example/unit-{i:02}"),
            adapter_version: 1,
            class: 0,
            capture_stamp: NOW_US + i * 1_000,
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
        .collect::<Vec<_>>();
    let packed = commit::pack_index(&entries).unwrap();
    let mut fixtures = Vec::new();
    let pieces = packed
        .pieces
        .iter()
        .enumerate()
        .map(|(index, piece)| {
            let mut piece_id = [rank + 0x40; 16];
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
        key_epoch: 0,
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
    fixtures.push(object_fixture(id, wire));
    (
        Backup {
            device: crate::hex16(&device),
            manifest_id: crate::hex16(&id),
            commit_hash: crate::hex32(&hash),
        },
        fixtures,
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

fn call_vectors(value: &Value) {
    let root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/engram-restore-preview-calls-v1");
    let mut bytes = serde_json::to_string_pretty(value).unwrap();
    bytes.push('\n');
    if std::env::var_os("ENGRAM_RECORD_RESTORE_PREVIEW").is_some() {
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("cases.received.json"), bytes).unwrap();
    } else {
        assert_eq!(
            bytes,
            std::fs::read_to_string(root.join("cases.json")).unwrap()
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
            } else if entry.file_type().unwrap().is_file() {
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
struct Log(Arc<Mutex<Vec<u8>>>);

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
    let state = Arc::new(state);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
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
    call_vectors(&recorded_calls);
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
