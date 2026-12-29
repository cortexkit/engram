//! The largest generation, through publication, reuse, restore pins and cleanup.
//!
//! What is simulated: only a handful of objects are uploaded through the edge.
//! For the others the receipts are minted by a fixture, and where a test reads
//! or deletes objects a fixture writes placeholder bytes into the local R2.
//! Reservations, claims, declarations, commits, pins, retention and cleanup run
//! the production code in a local Worker.
use super::*;
use engram_core::cloud::v3::publish_wire::{MAX_CLOSURE, MAX_MEMBERSHIPS};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;

const DAY: u64 = 24 * 60 * 60 * 1000;
const BATCH: u64 = 4096;
/// Objects uploaded through the edge: the manifest, the first member, both sides
/// of the former limit of 65,536, and the last object of the largest generation.
const REAL: [u64; 5] = [1, 2, 65_536, 65_537, MAX_CLOSURE];
const PLACEHOLDER_LEN: u64 = 7;

fn source(a: &Account, rank: u64) -> Vec<Source> {
    vec![Source {
        device: Hex(a.device),
        rank,
    }]
}

fn numbered_object(a: &Account, n: u64, kind: ObjectType) -> (PublishClaim, Vec<u8>) {
    let context = ObjectContext {
        account_id: a.id,
        keyset_id: [0x33; 16],
        key_epoch: 0,
        object_type: kind,
        object_id: numbered(n),
        encoding: Encoding::Raw,
    };
    let wire = envelope::seal(&[9; 32], &context, &[7; 24], &n.to_be_bytes()).unwrap();
    (
        PublishClaim {
            object_id: numbered(n),
            object_type: kind as u8,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        },
        wire,
    )
}

impl Account {
    /// Staging and restarting around a large commit can take over a minute.
    fn reserve_for_an_hour(&self, p: u8, bytes: u64, sources: Vec<Source>) {
        self.ok(Request::Reserve {
            pub_id: Hex([p; 16]),
            bytes,
            expires_at: now() + 3_600_000,
            sources,
        });
    }
    /// Fixture work and cleanup steps can take longer than an ordinary request.
    fn slow_hook(&self, body: Value) -> runtime::HttpResponse {
        let response = self
            .client
            .post_v2_with_timeout(
                self.id,
                "test-v3",
                &body,
                V2Credential::WorkerToken,
                Duration::from_secs(300),
            )
            .unwrap();
        assert_eq!(response.status, 200, "{body}: {}", response.text());
        response
    }
    fn sweep_data(&self, data: Value) -> Value {
        self.slow_hook(json!({"operation":"sweep_fixture","data":data}))
            .json()
            .unwrap()
    }
    fn retention_data(&self, data: Value) {
        self.slow_hook(json!({"operation":"retention_fixture","data":data}));
    }
    fn rows(&self, sql: &str) -> Value {
        self.sweep_data(json!({"action":"query","sql":sql}))
    }
    fn alarm(&self, task: &str) {
        self.slow_hook(json!({"operation":"run_alarm","task":task}));
    }
    fn retain(&self) {
        self.retention_data(json!({"action":"arm"}));
        self.alarm("Retention");
    }
    fn generation_state(&self, rank: u64) -> Option<u64> {
        self.rows(&format!(
            "SELECT state FROM v3_generations WHERE rank={rank}"
        ))[0]["state"]
            .as_u64()
    }
    fn freeze(&self, at: u64) {
        self.hook(json!({"operation":"freeze_clock","now":at}));
    }
    /// A cold isolate at the frozen time, so its memory shows only what follows.
    fn reopen_at(&mut self, at: u64) {
        self.reopen();
        self.freeze(at);
    }
    fn restore(&self, body: Value) -> runtime::HttpResponse {
        self.client
            .post_v2_with_header(
                self.id,
                "restore",
                &body,
                V2Credential::WorkerToken,
                "x-engram-protocol",
                "3",
            )
            .unwrap()
    }
    fn pinned_get(&self, n: u64, pin: [u8; 16]) -> Vec<u8> {
        let response = self
            .http()
            .get(format!(
                "{}/o/{}",
                self.harness.base_url(),
                hex(&numbered(n))
            ))
            .bearer_auth(self.client.worker_token().unwrap())
            .header("x-engram-restore-pin", hex(&pin))
            .send()
            .unwrap();
        assert_eq!(response.status(), 200, "object {n}");
        response.bytes().unwrap().to_vec()
    }
    fn in_r2(&self, n: u64) -> bool {
        let key = format!("{}/{}", hex(&self.id), hex(&numbered(n)));
        self.sweep_data(json!({"action":"head","key":key}))["exists"]
            .as_bool()
            .unwrap()
    }
    /// Run the daily cleanup that is due at `at` to its end. Returns how many
    /// objects it deleted.
    fn clean_up_at(&mut self, at: u64) -> u64 {
        self.reopen_at(at);
        let held = |a: &Account| {
            a.rows("SELECT claimed_objects AS n FROM v2_registers WHERE id=1")[0]["n"]
                .as_u64()
                .unwrap()
        };
        let before = held(self);
        let started = std::time::Instant::now();
        let mut wasm: BTreeMap<String, u64> = BTreeMap::new();
        let mut requests = 0;
        let mut phase = "Mark".to_string();
        loop {
            let response = self.slow_hook(json!({"operation":"run_sweep_phase","phase":phase}));
            let bytes = response
                .header("x-engram-wasm-memory-bytes")
                .unwrap()
                .parse()
                .unwrap();
            wasm.insert(phase, bytes);
            requests += 1;
            assert!(requests < 1000, "the cleanup does not end");
            let progress = self.sweep_data(json!({"action":"inspect"}))["progress"].clone();
            assert_eq!(progress["epoch"], at);
            assert_eq!(progress["health_reason"], Value::Null, "{progress}");
            assert_eq!(progress["anomalies"], 0);
            if progress["finished"] == true {
                assert_eq!(progress["audit"]["delta"], 0, "{progress}");
                break;
            }
            phase = progress["phase"].as_str().unwrap().into();
        }
        let gone = before - held(self);
        eprintln!(
            "OBJECT_CAP_CLEANUP deleted={gone} requests={requests} wall_ms={} wasm_linear_bytes_by_phase={wasm:?}",
            started.elapsed().as_millis()
        );
        assert!(
            wasm.values().all(|bytes| *bytes < 96 * 1024 * 1024),
            "{wasm:?}"
        );
        gone
    }
}

#[test]
fn commits_at_the_object_and_membership_caps_fit_the_isolate() {
    let mut a = measure_fleet_commit(MAX_CLOSURE, MAX_MEMBERSHIPS as usize);
    // The second generation reuses every member and uploads only a manifest, so
    // it is as large as the first and also loads the first to prove the reuse.
    let manifest = numbered_object(&a, MAX_CLOSURE + 1, ObjectType::Manifest);
    a.reserve_for_an_hour(2, manifest.0.wire_len, source(&a, 1));
    let id = manifest.0.object_id;
    let uploads = a.upload(2, 0, &[manifest]);
    let declaration = Declaration {
        entries: fleet_entries(MAX_CLOSURE, MAX_MEMBERSHIPS as usize),
        uploads,
    };
    let begin = a.stage_pages(2, 2, id, Some(numbered(1)), &declaration);
    a.commit_within_memory("reused", &begin);
}

#[test]
fn a_generation_at_the_object_cap_is_reused_restored_and_cleaned_up() {
    largest_generation_lifecycle(2);
}

#[test]
#[ignore = "takes about ten minutes: seven simulated days delete every object of the largest generation"]
fn cleanup_deletes_every_object_of_a_generation_at_the_object_cap() {
    largest_generation_lifecycle(7);
}

/// Publish, reuse, restore and retire the largest generation, then run up to
/// `most_days` daily cleanups that delete its objects.
fn largest_generation_lifecycle(most_days: u32) {
    let mut a = Account::with_quota(1024 * 1024 * 1024);
    a.hook(json!({"operation":"manual_alarms","paused":true}));
    a.sweep_data(json!({"action":"init"}));

    // Every object is claimed through the production route, in 32 full batches.
    let real: BTreeMap<_, _> = REAL
        .iter()
        .map(|&n| {
            let kind = if n == 1 {
                ObjectType::Manifest
            } else {
                ObjectType::Chunk
            };
            (n, numbered_object(&a, n, kind))
        })
        .collect();
    let claims: Vec<_> = (1..=MAX_CLOSURE)
        .map(|n| match real.get(&n) {
            Some((claim, _)) => claim.clone(),
            None => PublishClaim {
                object_id: numbered(n),
                object_type: ObjectType::Chunk as u8,
                wire_len: PLACEHOLDER_LEN,
                wire_b3: [0; 32],
            },
        })
        .collect();
    let bytes: u64 = claims.iter().map(|claim| claim.wire_len).sum();
    a.reserve_for_an_hour(1, bytes + 1, vec![]);
    let mut uploads = Vec::new();
    for (seq, batch) in claims.chunks(BATCH as usize).enumerate() {
        let (batch_id, expires_at, macs) = a.claim(1, seq as u64, batch.to_vec());
        let (minted_batch, receipts) = a.minted_receipts(1, seq as u64);
        assert_eq!(minted_batch, batch_id);
        for ((claim, mac), receipt) in batch.iter().zip(macs).zip(receipts) {
            let n = u128::from_be_bytes(claim.object_id) as u64;
            if let Some((_, wire)) = real.get(&n) {
                let header = ClaimHeader {
                    batch_id: batch_id.0,
                    object_type: claim.object_type,
                    wire_len: claim.wire_len,
                    wire_b3: claim.wire_b3,
                    expires_at,
                    mac: mac.0,
                };
                let stored: Stored =
                    serde_json::from_str(&a.put(claim, wire, &header).text().unwrap()).unwrap();
                assert_eq!(
                    stored.receipt, receipt,
                    "minted receipts are the edge's own"
                );
            }
            uploads.push(Upload {
                claim: claim.clone(),
                batch_id: batch_id.0,
                receipt: receipt.0,
            });
        }
    }
    assert_eq!(uploads.len() as u64, MAX_CLOSURE);
    // The reservation now holds every batch it may. One more object is refused
    // whether it is claimed or only counted in the declaration.
    refusal(
        a.post(Request::ClaimBatch {
            pub_id: Hex([1; 16]),
            batch_seq: MAX_CLOSURE / BATCH,
            claims: vec![PublishClaim {
                object_id: numbered(MAX_CLOSURE + 1),
                object_type: ObjectType::Chunk as u8,
                wire_len: 1,
                wire_b3: [0; 32],
            }],
        }),
        "too_many_open_claims",
    );
    let everything = fleet_entries(MAX_CLOSURE, MAX_CLOSURE as usize - 1);
    let declaration = Declaration {
        entries: everything.clone(),
        uploads,
    };
    let begin = a.stage_pages(1, 1, numbered(1), None, &declaration);
    a.reserve_for_an_hour(9, 0, vec![]);
    let mut over = begin.clone();
    over.pub_id = Hex([9; 16]);
    over.upload_count += 1;
    refusal(a.post(Request::CommitBegin(over)), "invalid_input");
    a.commit_within_memory("new", &begin);

    for (from, to) in REAL.iter().zip(&REAL[1..]) {
        let mut start = from + 1;
        while start < *to {
            let count = (to - start).min(BATCH);
            a.sweep_data(json!({"action":"objects","start":start,"count":count}));
            start += count;
        }
    }

    // The next generation keeps all members and uploads only its own manifest.
    let next = |a: &Account, p: u8, rank: u64, reused: u64, expected: u64, entries: Vec<Entry>| {
        let object = numbered_object(a, MAX_CLOSURE + rank, ObjectType::Manifest);
        a.reserve_for_an_hour(p, object.0.wire_len, source(a, reused));
        let id = object.0.object_id;
        let uploads = a.upload(p, 0, &[object]);
        a.stage_pages(
            p,
            rank,
            id,
            Some(numbered(expected)),
            &Declaration { entries, uploads },
        )
    };
    let begin = next(&a, 2, 2, 1, 1, everything.clone());
    a.commit_within_memory("reused", &begin);
    assert_eq!(
        a.rows("SELECT rank,object_count FROM v3_generations ORDER BY rank"),
        json!([
            {"rank":1,"object_count":MAX_CLOSURE},
            {"rank":2,"object_count":MAX_CLOSURE},
        ])
    );

    // Also keeping the first manifest makes one object too many.
    let mut one_more = everything;
    one_more[0].members.insert(0, numbered(1));
    let begin = next(&a, 3, 3, 1, MAX_CLOSURE + 2, one_more);
    refusal(a.post(Account::commit_request(&begin)), "invalid_input");
    assert_eq!(a.generation_state(3), None);
    assert_eq!(a.generation_state(2), Some(0));

    // A small generation takes over all entries, so that nothing but a restore
    // can still need the large ones.
    let small = (1..=170)
        .map(|n| Entry {
            pseudonym: numbered(n),
            disposition: 0,
            members: vec![numbered(2)],
        })
        .collect();
    let begin = next(&a, 4, 4, 2, MAX_CLOSURE + 2, small);
    a.ok(Account::commit_request(&begin));
    // The refused publication's manifest was uploaded. It is settled as an
    // abandoned upload, which the first cleanup may delete at once.
    let start = now().div_ceil(DAY) * DAY + 11 * 60 * 60 * 1000;
    a.freeze(start);
    a.alarm("ResolveAbandoned");
    a.retention_data(json!({"action":"policy","keep":1,"days":null}));
    a.retain();
    assert_eq!(a.generation_state(1), Some(1));
    assert_eq!(a.generation_state(2), Some(1));

    let pin = [0x77; 16];
    a.reopen_at(start + 2 * DAY - 60_000);
    let pinned = a.restore(
        json!({"operation":"pin_set","pin_id":pin,"device":a.device,"rank":1,
        "expires_at":start + 3 * DAY - 120_000}),
    );
    assert_eq!(pinned.status, 200, "{}", pinned.text());
    eprintln!(
        "OBJECT_CAP_PIN wasm_linear_bytes={}",
        pinned.header("x-engram-wasm-memory-bytes").unwrap()
    );
    for (n, (_, wire)) in &real {
        assert_eq!(a.pinned_get(*n, pin), *wire);
    }
    // Two days in quarantine have passed. The pin alone still holds rank 1, and
    // with it every object, through a whole cleanup.
    let mut at = start + 2 * DAY + 1;
    a.freeze(at);
    a.retain();
    assert_eq!(a.generation_state(1), Some(1));
    assert_eq!(a.generation_state(2), Some(2));
    assert_eq!(a.clean_up_at(at), 1, "only the abandoned manifest");
    assert!(!a.in_r2(MAX_CLOSURE + 3));
    for (n, (_, wire)) in &real {
        assert_eq!(a.pinned_get(*n, pin), *wire);
    }
    let released = a.restore(json!({"operation":"pin_release","pin_id":pin}));
    assert_eq!(released.status, 200, "{}", released.text());
    a.retain();
    assert_eq!(a.generation_state(1), Some(2));

    // Everything but object 2 and the newest manifest goes: the other objects of
    // the first generation, and the manifest of the second. The first cleanup
    // only sees them unused, and no later one may delete them for two days.
    at += DAY;
    a.freeze(at);
    a.retain();
    assert_eq!(a.clean_up_at(at), 0);
    a.alarm("GenerationRemoval");
    at += 2 * DAY;
    let mut left = MAX_CLOSURE;
    let mut days = 0;
    while left > 0 && days < most_days {
        days += 1;
        at += DAY;
        a.freeze(at);
        a.retain();
        assert_eq!(
            a.clean_up_at(at),
            left.min(20_000),
            "one day deletes at most 20 batches of 1,000"
        );
        left = left.saturating_sub(20_000);
        assert!(a.in_r2(2), "a live object was deleted");
        a.alarm("GenerationRemoval");
    }
    eprintln!("OBJECT_CAP_CLEANUP_TOTAL days={days} left={left}");
    // Deletion goes through the ids in ascending order.
    for n in [1, 3, 65_535, 65_536, 65_537, MAX_CLOSURE - 1, MAX_CLOSURE] {
        assert_eq!(a.in_r2(n), n > MAX_CLOSURE + 1 - left, "object {n}");
    }
    assert!(a.in_r2(MAX_CLOSURE + 4));
    assert_eq!(
        a.rows("SELECT rank,state FROM v3_generations"),
        json!([{"rank":4,"state":0}])
    );
    assert_eq!(
        a.rows("SELECT COUNT(*) AS n FROM v3_set_chunks WHERE hex(substr(owner_key,1,1)) IN ('01','81')")[0]["n"],
        2,
        "only the live generation keeps its stored sets"
    );
}
