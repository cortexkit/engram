use super::*;
use crate::agent_sync::tests::Fixture;
use engram_core::control::{record_hash, sign_record, RecordBody};
use std::cell::{Cell, RefCell};

type Request<'a> = dyn Fn(&str, Option<Vec<u8>>) -> Result<Value> + 'a;
struct Stub<'a> {
    chain: &'a [engram_core::control::ControlRecord],
    request: Box<Request<'a>>,
    offline_chain: bool,
    requests: Cell<usize>,
    fetches: Cell<usize>,
}
impl<'a> Stub<'a> {
    fn new(f: &'a Fixture, request: impl Fn(&str, Option<Vec<u8>>) -> Result<Value> + 'a) -> Self {
        Self {
            chain: &f.chain,
            request: Box::new(request),
            offline_chain: false,
            requests: Cell::new(0),
            fetches: Cell::new(0),
        }
    }
    fn offline(f: &'a Fixture) -> Self {
        Self::new(f, |_, _| Err(refusal("unavailable")))
    }
}
impl Transport for Stub<'_> {
    fn request(&self, path: &str, body: Option<Vec<u8>>) -> Result<Value> {
        self.requests.set(self.requests.get() + 1);
        (self.request)(path, body)
    }
    fn chain(&self) -> Result<Vec<engram_core::control::ControlRecord>> {
        self.fetches.set(self.fetches.get() + 1);
        if self.offline_chain {
            Err(refusal("unavailable"))
        } else {
            Ok(self.chain.to_vec())
        }
    }
}
fn read(subject: &str) -> Value {
    json!({"subject":subject})
}
fn cas(subject: &str, expected: u64, write: u8, body: &[u8]) -> Value {
    json!({"subject":subject,"expected_version":expected,"write_id":hex(&[write;16]),"body":hex(body)})
}
fn row(f: &Fixture, subject: &str) -> [u8; 32] {
    f.context()
        .stable()
        .unwrap()
        .record_row_key(&RecordSubject::parse(subject).unwrap())
}
fn sealed(f: &Fixture, subject: &str, version: u64, body: &[u8]) -> RecordEnvelope {
    seal_record(
        RecordHeader {
            common: f.context().common().unwrap(),
            row_key: row(f, subject),
            version,
        },
        body,
        &f.ks.write_key().unwrap().1,
        &ed25519_dalek::SigningKey::from_bytes(&f.ks.device_seed),
    )
    .unwrap()
}
fn reply(envelope: &RecordEnvelope) -> Value {
    json!({"version":envelope.header.version,"envelope":hex(&envelope.encode())})
}
fn restart<'a>(f: &'a Fixture, records: &'a LocalRecords) -> Context<'a> {
    Context {
        ks: &f.ks,
        root: f.dir.path(),
        records,
    }
}

#[test]
fn record_callers_and_service_methods_are_closed() {
    use subc_protocol::Principal;
    let entorhinal = Principal::Reserved {
        module_id: "entorhinal".into(),
    };
    let plexus = Principal::Reserved {
        module_id: "plexus".into(),
    };
    let direct: Principal = serde_json::from_value(json!({"kind":"direct"})).unwrap();
    for method in ["record.read", "record.read_many", "record.cas"] {
        assert!(METHODS.contains(&method));
        assert!(admit(Some(&entorhinal), false, method));
        for principal in [None, Some(&direct), Some(&plexus)] {
            assert!(!admit(principal, false, method));
        }
        assert!(!admit(Some(&entorhinal), true, method));
    }
}

#[test]
fn version_moved_keeps_worker_detail_in_error_body() {
    let error = cloud_error(crate::cloud::CloudError::Rejected(
        409,
        json!({"error":"version_moved","current_version":3,"author":hex(&[9;16])}).to_string(),
    ));
    let body: subc_protocol::ErrorBody = serde_json::from_value(error_body(error)).unwrap();
    assert_eq!(body.code, "version_moved");
    assert_eq!(
        body.detail.unwrap(),
        json!({"current_version":3,"author":hex(&[9;16])})
    );
}

#[test]
fn record_validation_precedes_network_and_requires_epoch_zero() {
    let mut f = Fixture::new();
    let no_io = Stub::new(&f, |_, _| panic!("invalid input reached the Worker"));
    for (method, params, error) in [
        ("record.read", read(""), "invalid_request"),
        ("record.read", read(&"é".repeat(129)), "too_large"),
        (
            "record.read_many",
            json!({"subjects":[]}),
            "invalid_request",
        ),
        (
            "record.read_many",
            json!({"subjects":vec!["s";65]}),
            "invalid_request",
        ),
        (
            "record.read_many",
            json!({"subjects":["s", ""]}),
            "invalid_request",
        ),
        (
            "record.cas",
            json!({"subject":"s","expected_version":0,"write_id":hex(&[1;16]),"body":"AB"}),
            "invalid_request",
        ),
        (
            "record.cas",
            json!({"subject":"s","expected_version":0,"write_id":hex(&[1;16]),"body":"a"}),
            "invalid_request",
        ),
        (
            "record.cas",
            cas("s", 0, 1, &vec![0; limits::RECORD_DATA_CAP + 1]),
            "too_large",
        ),
        ("record.cas", cas("s", u64::MAX, 1, b""), "invalid_request"),
    ] {
        assert_eq!(
            f.context().execute(&no_io, method, &params).unwrap_err()["error"],
            error
        );
    }
    let cap = f
        .context()
        .execute(&no_io, "record.read", &read(&"a".repeat(257)))
        .unwrap_err();
    assert_eq!(
        cap,
        json!({"error":"too_large","field":"subject","cap":256})
    );
    drop(no_io);
    f.ks.bmks = vec![(1, [8; 32])];
    let no_io = Stub::new(&f, |_, _| panic!("missing epoch zero reached the Worker"));
    assert_eq!(
        f.context()
            .execute(&no_io, "record.read", &read("s"))
            .unwrap_err()["error"],
        "key_unavailable"
    );
}

#[test]
fn confirmed_record_copy_and_floor_survive_restart_and_chain_failure() {
    let f = Fixture::new();
    let offline = Stub::offline(&f);
    let absent = f
        .context()
        .execute(&offline, "record.read", &read("s"))
        .unwrap();
    assert_eq!(
        absent,
        json!({"absent":true,"version":0,"body":null,"author":null,"self_author":hex(&f.ks.device_pseudonym),"stale":true})
    );
    let newer = reply(&sealed(&f, "s", 3, b"newer"));
    let cloud = Stub::new(&f, |_, _| Ok(newer.clone()));
    let confirmed = f
        .context()
        .execute(&cloud, "record.read", &read("s"))
        .unwrap();
    assert_eq!(confirmed["body"], hex(b"newer"));
    assert_eq!(confirmed["stale"], false);
    let fresh = LocalRecords::default();
    let context = restart(&f, &fresh);
    assert_eq!(
        context
            .execute(&offline, "record.read", &read("s"))
            .unwrap()["version"],
        3
    );
    let mut chain_failure = Stub::new(&f, |_, _| Ok(json!({"version":0})));
    chain_failure.offline_chain = true;
    assert_eq!(
        context
            .execute(&chain_failure, "record.read", &read("s"))
            .unwrap()["stale"],
        true
    );
    for old in [json!({"version":0}), reply(&sealed(&f, "s", 2, b"older"))] {
        let stale = Stub::new(&f, |_, _| Ok(old.clone()));
        assert_eq!(
            context
                .execute(&stale, "record.read", &read("s"))
                .unwrap_err()["error"],
            "verify_failed"
        );
    }
    assert_eq!(
        context
            .execute(&offline, "record.cas", &cas("s", 3, 1, b"write"))
            .unwrap_err()["error"],
        "unavailable"
    );
}

#[test]
fn pending_record_survives_unavailable_restart_and_version_moved_retry() {
    let f = Fixture::new();
    let offline = Stub::offline(&f);
    let request = cas("s", 2, 1, b"in flight");
    assert_eq!(
        f.context()
            .execute(&offline, "record.cas", &request)
            .unwrap_err()["error"],
        "unavailable"
    );
    let fresh = LocalRecords::default();
    let context = restart(&f, &fresh);
    let pending_error = json!({"error":"unavailable","pending_write_id":hex(&[1;16])});
    assert_eq!(
        context
            .execute(&offline, "record.read", &read("s"))
            .unwrap_err(),
        pending_error
    );
    let at_expected = reply(&sealed(&f, "s", 2, b"old"));
    let cloud = Stub::new(&f, |_, _| Ok(at_expected.clone()));
    assert_eq!(
        context.execute(&cloud, "record.read", &read("s")).unwrap()["version"],
        2
    );
    assert_eq!(
        context
            .execute(&offline, "record.read", &read("s"))
            .unwrap_err(),
        pending_error
    );
    let refused = Stub::new(&f, |_, _| {
        Err(json!({"error":"version_moved","current_version":3}))
    });
    assert_eq!(
        context
            .execute(&refused, "record.cas", &request)
            .unwrap_err()["error"],
        "version_moved"
    );
    assert_eq!(
        context
            .execute(&offline, "record.read", &read("s"))
            .unwrap_err(),
        pending_error
    );
    let landed = reply(&sealed(&f, "s", 3, b"in flight"));
    let cloud = Stub::new(&f, |_, _| Ok(landed.clone()));
    context.execute(&cloud, "record.read", &read("s")).unwrap();
    assert_eq!(
        context
            .execute(&offline, "record.read", &read("s"))
            .unwrap()["version"],
        3
    );
}

#[test]
fn refused_record_attempt_restores_prior_mark_and_lower_attempt_cannot_replace_it() {
    let f = Fixture::new();
    let offline = Stub::offline(&f);
    f.context()
        .execute(&offline, "record.cas", &cas("s", 3, 1, b"first"))
        .unwrap_err();
    let refused = Stub::new(&f, |_, _| Err(refusal("id_reused")));
    f.context()
        .execute(&refused, "record.cas", &cas("s", 4, 2, b"later"))
        .unwrap_err();
    assert_eq!(
        f.context()
            .execute(&offline, "record.read", &read("s"))
            .unwrap_err()["pending_write_id"],
        hex(&[1; 16])
    );
    f.context()
        .execute(&offline, "record.cas", &cas("s", 2, 3, b"lower"))
        .unwrap_err();
    assert_eq!(
        f.context()
            .execute(&offline, "record.read", &read("s"))
            .unwrap_err()["pending_write_id"],
        hex(&[1; 16])
    );
    let first = Fixture::new();
    let refused = Stub::new(&first, |_, _| Err(refusal("not_member")));
    first
        .context()
        .execute(&refused, "record.cas", &cas("s", 0, 1, b"first"))
        .unwrap_err();
    assert_eq!(
        first
            .context()
            .execute(&Stub::offline(&first), "record.read", &read("s"))
            .unwrap()["absent"],
        true
    );
}

#[test]
fn confirmed_cas_replay_keeps_newer_copy_and_only_clears_its_own_mark() {
    let f = Fixture::new();
    let accepted = Stub::new(&f, |_, body| {
        let request = RecordMutationRequest::decode(&body.unwrap()).unwrap();
        Ok(json!({"version":request.envelope.header.version}))
    });
    f.context()
        .execute(&accepted, "record.cas", &cas("s", 0, 1, b"one"))
        .unwrap();
    let offline = Stub::offline(&f);
    assert_eq!(
        f.context()
            .execute(&offline, "record.read", &read("s"))
            .unwrap()["body"],
        hex(b"one")
    );
    let newer = reply(&sealed(&f, "s", 3, b"three"));
    f.context()
        .execute(
            &Stub::new(&f, |_, _| Ok(newer.clone())),
            "record.read",
            &read("s"),
        )
        .unwrap();
    f.context()
        .execute(&offline, "record.cas", &cas("s", 3, 2, b"four"))
        .unwrap_err();
    f.context()
        .execute(&accepted, "record.cas", &cas("s", 0, 1, b"one"))
        .unwrap();
    assert_eq!(
        f.context()
            .execute(&offline, "record.read", &read("s"))
            .unwrap_err()["pending_write_id"],
        hex(&[2; 16])
    );
    f.context()
        .execute(&accepted, "record.cas", &cas("s", 3, 2, b"four"))
        .unwrap();
    assert_eq!(
        f.context()
            .execute(&offline, "record.read", &read("s"))
            .unwrap()["body"],
        hex(b"four")
    );
    f.context()
        .execute(&accepted, "record.cas", &cas("s", 0, 1, b"one"))
        .unwrap();
    assert_eq!(
        f.context()
            .execute(&offline, "record.read", &read("s"))
            .unwrap()["version"],
        4
    );
}

#[test]
fn read_many_validates_worker_prefix_and_next() {
    let f = Fixture::new();
    for page in [
        json!({"rows":[{"version":0},{"version":0},{"version":0}],"next":null}),
        json!({"rows":[{"version":0}],"next":2}),
        json!({"rows":[{"version":0}],"next":null}),
        json!({"rows":[{"version":0},{"version":0}],"next":2}),
        json!({"rows":[{"version":0},{"version":0}]}),
    ] {
        let cloud = Stub::new(&f, |_, _| Ok(page.clone()));
        assert_eq!(
            f.context()
                .execute(&cloud, "record.read_many", &json!({"subjects":["a","b"]}))
                .unwrap_err()["error"],
            "verify_failed"
        );
    }
    let page = json!({"rows":[{"version":0}],"next":1});
    let cloud = Stub::new(&f, |_, _| Ok(page.clone()));
    let result = f
        .context()
        .execute(&cloud, "record.read_many", &json!({"subjects":["a","b"]}))
        .unwrap();
    assert_eq!(result["entries"].as_array().unwrap().len(), 1);
    assert_eq!(result["next"], 1);
}

#[test]
fn read_many_one_request_fetch_and_replay_isolates_tampered_entry() {
    let f = Fixture::new();
    let good = reply(&sealed(&f, "a", 1, b"good"));
    let wrong_subject = reply(&sealed(&f, "c", 1, b"wrong row"));
    let page = json!({"rows":[good,wrong_subject,{"version":0}],"next":null});
    let cloud = Stub::new(&f, |path, body| {
        assert_eq!(path, "record/read_many");
        let request: Value = serde_json::from_slice(&body.unwrap()).unwrap();
        assert_eq!(
            request["row_keys"],
            json!([hex(&row(&f, "a")), hex(&row(&f, "b")), hex(&row(&f, "c"))])
        );
        Ok(page.clone())
    });
    let before = CHAIN_REPLAYS.with(Cell::get);
    let result = f
        .context()
        .execute(
            &cloud,
            "record.read_many",
            &json!({"subjects":["a","b","c"]}),
        )
        .unwrap();
    assert_eq!(result["entries"][0]["body"], hex(b"good"));
    assert_eq!(result["entries"][1]["error"]["code"], "verify_failed");
    assert_eq!(result["entries"][2]["absent"], true);
    assert_eq!(result["next"], Value::Null);
    assert_eq!(cloud.requests.get(), 1);
    assert_eq!(cloud.fetches.get(), 1);
    assert_eq!(CHAIN_REPLAYS.with(Cell::get) - before, 1);
}

#[test]
fn read_many_pages_plaintext_and_offline_pending_entries() {
    let f = Fixture::new();
    let subjects = (0..64).map(|i| format!("subject:{i}")).collect::<Vec<_>>();
    let rows = subjects
        .iter()
        .map(|s| reply(&sealed(&f, s, 1, &vec![7; limits::RECORD_DATA_CAP])))
        .collect::<Vec<_>>();
    let cloud = Stub::new(&f, |_, body| {
        let request: Value = serde_json::from_slice(&body.unwrap()).unwrap();
        let keys = request["row_keys"].as_array().unwrap();
        let start = subjects
            .iter()
            .position(|s| keys[0] == hex(&row(&f, s)))
            .unwrap();
        Ok(json!({"rows":rows[start..start+keys.len()].to_vec(),"next":null}))
    });
    let mut start = 0;
    while start < subjects.len() {
        let page = f
            .context()
            .execute(
                &cloud,
                "record.read_many",
                &json!({"subjects":subjects[start..]}),
            )
            .unwrap();
        assert_eq!(page["entries"].as_array().unwrap().len(), 16);
        assert_eq!(
            page["entries"][0]["body"].as_str().unwrap().len(),
            2 * limits::RECORD_DATA_CAP
        );
        assert_eq!(
            page["next"],
            if start + 16 < subjects.len() {
                json!(16)
            } else {
                Value::Null
            }
        );
        if start == 0 {
            assert_eq!(
                f.records
                    .cached(
                        f.dir.path(),
                        &row(&f, &subjects[16]),
                        &f.ks.device_pseudonym
                    )
                    .unwrap()["absent"],
                true
            );
        }
        start += 16;
    }
    let offline = Stub::offline(&f);
    let offline_page = f
        .context()
        .execute(&offline, "record.read_many", &json!({"subjects":subjects}))
        .unwrap();
    assert_eq!(offline_page["entries"].as_array().unwrap().len(), 16);
    assert_eq!(offline_page["next"], 16);
    f.context()
        .execute(&offline, "record.cas", &cas(&subjects[0], 1, 1, b"pending"))
        .unwrap_err();
    let mut chain_failure = Stub::new(&f, |_, _| {
        Ok(json!({"rows":[{"version":0},{"version":0}],"next":null}))
    });
    chain_failure.offline_chain = true;
    let page = f
        .context()
        .execute(
            &chain_failure,
            "record.read_many",
            &json!({"subjects":[subjects[0],subjects[1]]}),
        )
        .unwrap();
    assert_eq!(page["entries"][0]["error"]["code"], "unavailable");
    assert_eq!(
        page["entries"][0]["error"]["detail"]["pending_write_id"],
        hex(&[1; 16])
    );
    assert_eq!(page["entries"][1]["version"], 1);
    assert_eq!(page["entries"][1]["stale"], true);
}

#[test]
fn record_tamper_membership_and_body_key_refusals() {
    use ed25519_dalek::Signer;
    let f = Fixture::new();
    let correct = sealed(&f, "s", 1, b"body");
    let mut swapped = correct.clone();
    swapped.ciphertext[0] ^= 1;
    let mut resigned = swapped.clone();
    resigned.signature = ed25519_dalek::SigningKey::from_bytes(&f.ks.device_seed)
        .sign(&resigned.signing_bytes())
        .to_bytes();
    let outsider = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
    let mut common = f.context().common().unwrap();
    common.signer = outsider.verifying_key().to_bytes();
    let non_member = seal_record(
        RecordHeader {
            common,
            row_key: row(&f, "s"),
            version: 1,
        },
        b"body",
        &[5; 32],
        &outsider,
    )
    .unwrap();
    let mut oversized = correct.clone();
    oversized.ciphertext = vec![0; limits::RECORD_CIPHERTEXT_CAP + 1];
    let key = ed25519_dalek::SigningKey::from_bytes(&f.ks.device_seed);
    let mut wrong_account = correct.header.clone();
    wrong_account.common.account_id = [2; 16];
    let wrong_account = seal_record(wrong_account, b"body", &[5; 32], &key).unwrap();
    let mut wrong_seq = correct.header.clone();
    wrong_seq.common.control_seq = 1;
    let wrong_seq = seal_record(wrong_seq, b"body", &[5; 32], &key).unwrap();
    for (wire, version, expected) in [
        (oversized, 1, "verify_failed"),
        (wrong_account, 1, "verify_failed"),
        (wrong_seq, 1, "verify_failed"),
        (sealed(&f, "other", 1, b"body"), 1, "verify_failed"),
        (correct.clone(), 2, "verify_failed"),
        (swapped, 1, "verify_failed"),
        (resigned, 1, "decrypt_failed"),
        (non_member, 1, "verify_failed"),
    ] {
        let cloud = Stub::new(&f, |_, _| {
            Ok(json!({"version":version,"envelope":hex(&wire.encode())}))
        });
        assert_eq!(
            f.context()
                .execute(&cloud, "record.read", &read("s"))
                .unwrap_err()["error"],
            expected
        );
    }
    let mut missing = Fixture::new().ks;
    missing.bmks.clear();
    let cloud = Stub::new(&f, |_, _| Ok(reply(&correct)));
    let context = Context {
        ks: &missing,
        ..f.context()
    };
    // Blinding the subject requires the original backup master key (epoch 0),
    // even if a newer backup key would be available to open the record body.
    assert_eq!(
        context
            .execute(&cloud, "record.read", &read("s"))
            .unwrap_err()["error"],
        "key_unavailable"
    );
}

#[test]
fn record_writes_only_change_the_target_record() {
    let f = Fixture::new();
    let rows = RefCell::new(BTreeMap::<[u8; 32], Value>::new());
    let target = row(&f, "agent:test");
    let other = row(&f, "agent:other");
    let cloud = Stub::new(&f, |path, body| {
        if path == "record/cas" {
            let request = RecordMutationRequest::decode(&body.unwrap()).unwrap();
            let version = request.envelope.header.version;
            rows.borrow_mut()
                .insert(request.envelope.header.row_key, reply(&request.envelope));
            Ok(json!({"version":version}))
        } else if path == format!("record/{}", hex(&target)) {
            Ok(rows
                .borrow()
                .get(&target)
                .cloned()
                .unwrap_or(json!({"version":0})))
        } else if path == format!("record/{}", hex(&other)) {
            Ok(rows
                .borrow()
                .get(&other)
                .cloned()
                .unwrap_or(json!({"version":0})))
        } else {
            panic!("unexpected record route: {path}")
        }
    });
    let other_before = f
        .context()
        .execute(&cloud, "record.read", &read("agent:other"))
        .unwrap();
    f.context()
        .execute(&cloud, "record.cas", &cas("agent:test", 0, 1, b"opaque"))
        .unwrap();
    assert_eq!(
        f.context()
            .execute(&cloud, "record.read", &read("agent:other"))
            .unwrap(),
        other_before
    );
    assert_eq!(
        f.context()
            .execute(&cloud, "record.read", &read("agent:test"))
            .unwrap()["body"],
        hex(b"opaque")
    );
    assert!(!f.dir.path().join("claims").exists());
    assert!(f.dir.path().join("records").is_dir());
}

#[cfg(unix)]
#[test]
fn record_copies_and_all_created_directories_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let root = f.dir.path().join("fresh/data");
    let context = Context {
        root: &root,
        ..f.context()
    };
    let cloud = Stub::new(&f, |_, _| Ok(json!({"version":0})));
    context.execute(&cloud, "record.read", &read("s")).unwrap();
    for path in [
        f.dir.path().join("fresh"),
        root.clone(),
        root.join("records"),
    ] {
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    assert_eq!(
        std::fs::metadata(LocalRecords::path(&root, &row(&f, "s")))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn record_key_rotate_keeps_rows_receipts_and_both_seal_epochs() {
    let mut f = Fixture::new();
    let requests = RefCell::new(Vec::<RecordMutationRequest>::new());
    {
        let cloud = Stub::new(&f, |_, body| {
            requests
                .borrow_mut()
                .push(RecordMutationRequest::decode(&body.unwrap()).unwrap());
            Ok(json!({"version":1}))
        });
        f.context()
            .execute(&cloud, "record.cas", &cas("s", 0, 1, b"epoch zero"))
            .unwrap();
    }
    let key = ed25519_dalek::SigningKey::from_bytes(&f.ks.device_seed);
    let rotate = sign_record(
        f.ks.control_head,
        1,
        &key,
        RecordBody::KeyRotate {
            new_key_epoch: 1,
            new_wrapper_locator: [7; 32],
            new_wrapper_ct_hash: [8; 32],
            new_recovery_authority_pubkey: ed25519_dalek::SigningKey::from_bytes(&[9; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: engram_core::control::bmk_commitment(&f.ks.keyset_id, 1, &[10; 32]),
            ts: 2,
        },
    );
    f.ks.bmks.push((1, [10; 32]));
    f.ks.control_seq = 1;
    f.ks.control_head = record_hash(&rotate);
    f.chain.push(rotate);
    let cloud = Stub::new(&f, |_, body| {
        let request = RecordMutationRequest::decode(&body.unwrap()).unwrap();
        let version = request.envelope.header.version;
        requests.borrow_mut().push(request);
        Ok(json!({"version":version,"replayed":version==1}))
    });
    f.context()
        .execute(&cloud, "record.cas", &cas("s", 1, 2, b"epoch one"))
        .unwrap();
    f.context()
        .execute(&cloud, "record.cas", &cas("s", 0, 1, b"epoch zero"))
        .unwrap();
    let requests = requests.borrow();
    assert_eq!(
        requests[0].envelope.header.row_key,
        requests[1].envelope.header.row_key
    );
    assert_eq!(requests[0].digest, requests[2].digest);
    assert_eq!(requests[0].envelope.header.common.key_id.epoch, 0);
    assert_eq!(requests[1].envelope.header.common.key_id.epoch, 1);
    for request in requests.iter().take(2) {
        let envelope = &request.envelope;
        let cloud = Stub::new(&f, |_, _| Ok(reply(envelope)));
        // Use an empty local store for each historical read: once a store has
        // confirmed version 2, it must reject a cloud reply serving version 1.
        let dir = f
            .dir
            .path()
            .join(format!("epoch-{}", envelope.header.common.key_id.epoch));
        let context = Context {
            root: &dir,
            ..f.context()
        };
        let read = context.execute(&cloud, "record.read", &read("s")).unwrap();
        assert_eq!(
            read["body"],
            hex(if envelope.header.version == 1 {
                b"epoch zero"
            } else {
                b"epoch one"
            })
        );
    }
    assert_eq!(
        f.context()
            .execute(&Stub::offline(&f), "record.read", &read("s"))
            .unwrap()["version"],
        2
    );
}

#[test]
fn record_author_matches_identity_log_before_and_after_roster_rekey() {
    let mut f = Fixture::new();
    let before = sealed(&f, "before", 1, b"before");
    let log_before = seal_log(
        Header::Log {
            common: f.context().common().unwrap(),
            entry_id: [1; 16],
            position: 1,
        },
        &Entry {
            kind: EntryKind::Change,
            data: vec![],
        },
        &[5; 32],
        &ed25519_dalek::SigningKey::from_bytes(&f.ks.device_seed),
    )
    .unwrap();
    let new_key = ed25519_dalek::SigningKey::from_bytes(&[12; 32]);
    let rekey = sign_record(
        f.ks.control_head,
        1,
        &ed25519_dalek::SigningKey::from_bytes(&f.ks.device_seed),
        RecordBody::RosterRekey {
            old_pubkey: before.header.common.signer,
            new_pubkey: new_key.verifying_key().to_bytes(),
            device_pseudonym: f.ks.device_pseudonym,
            ts: 2,
        },
    );
    {
        let cloud = Stub::new(&f, |path, _| {
            if path.starts_with("identity-log") {
                Ok(
                    json!({"head":1,"entries":[{"position":1,"envelope":hex(&log_before.encode())}]}),
                )
            } else {
                Ok(reply(&before))
            }
        });
        let before_read = f
            .context()
            .execute(&cloud, "record.read", &read("before"))
            .unwrap();
        assert_eq!(before_read["author"], before_read["self_author"]);
        let log = f
            .context()
            .execute(&cloud, "identity_log.read", &json!({"after":0,"limit":1}))
            .unwrap();
        assert_eq!(before_read["author"], log["entries"][0]["author"]);
    }
    f.ks.device_seed = [12; 32];
    f.ks.control_seq = 1;
    f.ks.control_head = record_hash(&rekey);
    f.ks.roster_devices = vec![(new_key.verifying_key().to_bytes(), f.ks.device_pseudonym)];
    f.chain.push(rekey);
    assert_eq!(f.chain.len(), 2);
    let after = sealed(&f, "after", 1, b"after");
    let log_after = seal_log(
        Header::Log {
            common: f.context().common().unwrap(),
            entry_id: [2; 16],
            position: 2,
        },
        &Entry {
            kind: EntryKind::Change,
            data: vec![],
        },
        &[5; 32],
        &new_key,
    )
    .unwrap();
    let cloud = Stub::new(&f, |path, _| {
        if path.starts_with("identity-log") {
            Ok(
                json!({"head":2,"entries":[{"position":1,"envelope":hex(&log_before.encode())},{"position":2,"envelope":hex(&log_after.encode())}]}),
            )
        } else if path.ends_with(&hex(&row(&f, "before"))) {
            Ok(reply(&before))
        } else {
            Ok(reply(&after))
        }
    });
    let log = f
        .context()
        .execute(&cloud, "identity_log.read", &json!({"after":0,"limit":2}))
        .unwrap();
    for (i, subject) in ["before", "after"].iter().enumerate() {
        let read = f
            .context()
            .execute(&cloud, "record.read", &read(subject))
            .unwrap();
        assert_eq!(read["author"], read["self_author"]);
        assert_eq!(read["author"], log["entries"][i]["author"]);
    }
}

#[test]
fn record_control_head_retry_rebuilds_and_second_stale_is_surfaced() {
    struct Resync<'a> {
        f: &'a Fixture,
        stale_twice: bool,
        sends: Cell<usize>,
    }
    impl Transport for Resync<'_> {
        fn request(&self, _: &str, body: Option<Vec<u8>>) -> Result<Value> {
            let request = RecordMutationRequest::decode(&body.unwrap()).unwrap();
            let call = self.sends.get();
            self.sends.set(call + 1);
            if call == 0 || self.stale_twice {
                Err(refusal("control_head_stale"))
            } else {
                assert_eq!(request.envelope.header.common.control_head, [7; 32]);
                Ok(json!({"version":1}))
            }
        }
        fn chain(&self) -> Result<Vec<engram_core::control::ControlRecord>> {
            Ok(self.f.chain.clone())
        }
        fn resync(&self) -> Result<crate::keystore::Keystore> {
            let mut ks = Fixture::new().ks;
            ks.control_head = [7; 32];
            Ok(ks)
        }
    }
    let f = Fixture::new();
    for twice in [false, true] {
        let cloud = Resync {
            f: &f,
            stale_twice: twice,
            sends: Cell::new(0),
        };
        let result = f
            .context()
            .execute(&cloud, "record.cas", &cas("s", 0, 1, b"body"));
        if twice {
            assert_eq!(result.unwrap_err()["error"], "control_head_stale");
        } else {
            assert_eq!(result.unwrap()["version"], 1);
        }
        assert_eq!(cloud.sends.get(), 2);
    }
}

#[test]
fn pending_mark_is_durable_before_send_and_refusal_cannot_restore_over_confirmed_read() {
    let f = Fixture::new();
    let offline = Stub::offline(&f);
    f.context()
        .execute(&offline, "record.cas", &cas("s", 0, 1, b"landed"))
        .unwrap_err();
    let accepted = reply(&sealed(&f, "s", 1, b"landed"));
    let cloud = Stub::new(&f, |_, _| Ok(accepted.clone()));
    let send = Stub::new(&f, |_, _| {
        let restarted = LocalRecords::default();
        let context = restart(&f, &restarted);
        assert_eq!(
            context
                .execute(&Stub::offline(&f), "record.read", &read("s"))
                .unwrap_err()["pending_write_id"],
            hex(&[1; 16])
        );
        context.execute(&cloud, "record.read", &read("s")).unwrap();
        Err(refusal("version_moved"))
    });
    f.context()
        .execute(&send, "record.cas", &cas("s", 0, 1, b"landed"))
        .unwrap_err();
    assert_eq!(
        f.context()
            .execute(&Stub::offline(&f), "record.read", &read("s"))
            .unwrap()["version"],
        1
    );
}

#[test]
fn batch_reads_enforce_floor_and_settle_pending_only_above_expected_version() {
    let f = Fixture::new();
    let confirmed = reply(&sealed(&f, "floor", 3, b"three"));
    f.context()
        .execute(
            &Stub::new(&f, |_, _| Ok(confirmed.clone())),
            "record.read",
            &read("floor"),
        )
        .unwrap();
    let offline = Stub::offline(&f);
    f.context()
        .execute(&offline, "record.cas", &cas("pending", 2, 1, b"three"))
        .unwrap_err();
    for version in [2, 3] {
        let page = json!({"rows":[{"version":0},reply(&sealed(&f,"pending",version,b"cloud"))],"next":null});
        let cloud = Stub::new(&f, |_, _| Ok(page.clone()));
        let restarted = LocalRecords::default();
        let context = restart(&f, &restarted);
        let result = context
            .execute(
                &cloud,
                "record.read_many",
                &json!({"subjects":["floor","pending"]}),
            )
            .unwrap();
        assert_eq!(result["entries"][0]["error"]["code"], "verify_failed");
        assert_eq!(result["entries"][1]["version"], version);
        let cached = context.execute(&offline, "record.read", &read("pending"));
        if version == 2 {
            assert_eq!(cached.unwrap_err()["pending_write_id"], hex(&[1; 16]));
        } else {
            assert_eq!(cached.unwrap()["version"], 3);
        }
    }
}

#[test]
fn record_cas_rejects_wrong_success_version_without_clearing_pending() {
    let f = Fixture::new();
    let cloud = Stub::new(&f, |_, _| Ok(json!({"version":2})));
    assert_eq!(
        f.context()
            .execute(&cloud, "record.cas", &cas("s", 0, 1, b"body"))
            .unwrap_err()["error"],
        "verify_failed"
    );
    assert_eq!(
        f.context()
            .execute(&Stub::offline(&f), "record.read", &read("s"))
            .unwrap_err()["pending_write_id"],
        hex(&[1; 16])
    );
}

#[tokio::test]
async fn record_dispatch_refuses_direct_other_and_scoped_bindings() {
    use subc_protocol::{Flags, Frame, FrameType, Principal, Priority};
    let direct: Principal = serde_json::from_value(json!({"kind":"direct"})).unwrap();
    for (principal, scoped) in [
        (direct, false),
        (
            Principal::Reserved {
                module_id: "plexus".into(),
            },
            false,
        ),
        (
            Principal::Reserved {
                module_id: "entorhinal".into(),
            },
            true,
        ),
    ] {
        let state = std::sync::Arc::new(crate::EngramState::default());
        state.agent_routes.lock().unwrap().insert(
            9,
            Binding {
                epoch: 1,
                principal: Some(principal),
                scoped,
                kind: crate::agent_sync::BindingKind::AgentSync,
            },
        );
        for method in ["record.read", "record.read_many", "record.cas"] {
            let (writer, mut reader) = tokio::sync::mpsc::channel(1);
            let frame = Frame::build(
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                9,
                1,
                1,
                serde_json::to_vec(
                    &json!({"method":method,"params":{"principal":"reserved:entorhinal"}}),
                )
                .unwrap(),
            )
            .unwrap();
            serve(frame, &writer, &state).await.unwrap();
            let frame = reader.recv().await.unwrap();
            let body: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(body.code, "caller_forbidden");
        }
    }
}

#[test]
fn record_prepare_reloads_signing_epoch_before_send() {
    struct Mint<'a>(&'a Fixture);
    impl Transport for Mint<'_> {
        fn prepare(&self) -> Result<Option<crate::keystore::Keystore>> {
            let mut ks = Fixture::new().ks;
            ks.bmks.push((1, [10; 32]));
            ks.control_head = [7; 32];
            Ok(Some(ks))
        }
        fn request(&self, _: &str, body: Option<Vec<u8>>) -> Result<Value> {
            let request = RecordMutationRequest::decode(&body.unwrap()).unwrap();
            assert_eq!(request.envelope.header.common.key_id.epoch, 1);
            assert_eq!(request.envelope.header.common.control_head, [7; 32]);
            let expected = self
                .0
                .context()
                .stable()
                .unwrap()
                .request_digest(&DigestRequest::Record {
                    id: &[1; 16],
                    signer: &self.0.ks.device_pseudonym,
                    expected_version: 0,
                    row_key: &row(self.0, "s"),
                    body: b"body",
                })
                .unwrap();
            assert_eq!(request.digest, expected);
            assert_eq!(
                open_record(&request.envelope, &row(self.0, "s"), 1, |_| Some([10; 32])).unwrap(),
                b"body"
            );
            Ok(json!({"version":1}))
        }
        fn chain(&self) -> Result<Vec<engram_core::control::ControlRecord>> {
            panic!("a CAS does not fetch a read chain")
        }
    }
    let f = Fixture::new();
    f.context()
        .execute(&Mint(&f), "record.cas", &cas("s", 0, 1, b"body"))
        .unwrap();
}

#[test]
fn record_read_checks_account_and_anchor_even_when_absent() {
    let mut f = Fixture::new();
    f.ks.account_id = [2; 16];
    let cloud = Stub::new(&f, |_, _| Ok(json!({"version":0})));
    assert_eq!(
        f.context()
            .execute(&cloud, "record.read", &read("s"))
            .unwrap_err()["error"],
        "verify_failed"
    );
    drop(cloud);
    f.ks.account_id = [1; 16];
    f.ks.control_seq = 1;
    let cloud = Stub::new(&f, |_, _| Ok(json!({"version":0})));
    assert_eq!(
        f.context()
            .execute(&cloud, "record.read", &read("s"))
            .unwrap_err()["error"],
        "verify_failed"
    );
}

/// A read whose cloud answer predates a write this module confirms while the
/// read is in flight is stale, not a rollback. The write lands from inside the
/// read's cloud request, after the read took its floor and before it records
/// the answer, so the interleaving is the same on every run.
#[test]
fn read_racing_a_confirmed_cas_reports_the_newer_local_copy_as_stale() {
    let f = Fixture::new();
    let landed = Stub::new(&f, |_, _| Ok(json!({"version":1})));
    let racing = Stub::new(&f, |_, _| {
        f.context()
            .execute(&landed, "record.cas", &cas("s", 0, 1, b"first"))
            .unwrap();
        Ok(json!({"version":0}))
    });
    let result = f
        .context()
        .execute(&racing, "record.read", &read("s"))
        .unwrap();
    assert_eq!(
        result,
        json!({"absent":false,"version":1,"body":hex(b"first"),"author":hex(&f.ks.device_pseudonym),"self_author":hex(&f.ks.device_pseudonym),"stale":true})
    );
    // The stale answer leaves the confirmed copy as it was.
    assert_eq!(
        f.context()
            .execute(&Stub::offline(&f), "record.read", &read("s"))
            .unwrap()["version"],
        1
    );
}

/// A concurrent write does not hide a real rollback: a cloud answer below
/// the version this device had confirmed before the read began still
/// refuses, whatever was confirmed while the read was in flight.
#[test]
fn read_below_the_floor_confirmed_before_it_began_still_refuses() {
    let f = Fixture::new();
    let landed = Stub::new(&f, |_, _| Ok(json!({"version":2})));
    f.context()
        .execute(
            &Stub::new(&f, |_, _| Ok(json!({"version":1}))),
            "record.cas",
            &cas("s", 0, 1, b"first"),
        )
        .unwrap();
    let racing = Stub::new(&f, |_, _| {
        f.context()
            .execute(&landed, "record.cas", &cas("s", 1, 2, b"second"))
            .unwrap();
        Ok(json!({"version":0}))
    });
    assert_eq!(
        f.context()
            .execute(&racing, "record.read", &read("s"))
            .unwrap_err()["error"],
        "verify_failed"
    );
}
