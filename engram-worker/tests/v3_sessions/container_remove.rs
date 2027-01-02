//! Deleting a container: what goes at once, what the sweep takes later, and
//! everything that must refuse it.
use super::*;

const DAY: u64 = 86_400_000;

impl Fixture {
    pub(crate) fn head(&self) -> Value {
        self.read()["container"]["head"].clone()
    }
    pub(crate) fn remove(&self, head: Value, gen: u64) -> Value {
        json!({"operation":"v3.container_remove","session_ref":hex(&SESSION),"term":1,
            "instance_id":hex(&INSTANCE),"expected_head":head,"expected_bind_gen":gen})
    }
    pub(crate) fn hook(&self, body: Value) -> Value {
        let reply = self
            .client
            .post_v2(ACCOUNT, "test-v3", &body, V2Credential::AccountJwt)
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
        reply.json().unwrap_or(Value::Null)
    }
    pub(crate) fn fixture(&self, data: Value) -> Value {
        self.hook(json!({"operation":"sweep_fixture","data":data}))
    }
    pub(crate) fn number(&self, sql: &str) -> u64 {
        let row = self.fixture(json!({"action":"query","sql":format!("SELECT ({sql}) AS n")}));
        row[0]["n"].as_u64().unwrap()
    }
    pub(crate) fn used(&self) -> u64 {
        self.number("SELECT used_bytes FROM v2_registers WHERE id=1")
    }
    pub(crate) fn stored(&self, id: u8) -> bool {
        let key = format!("{}/{}", hex(&ACCOUNT), hex(&[id; 16]));
        self.fixture(json!({"action":"head","key":key}))["exists"] == true
    }
    fn phase(&self, phase: &str) {
        let reply = self
            .client
            .post_v2(
                ACCOUNT,
                "test-v3",
                &json!({"operation":"run_sweep_phase","phase":phase}),
                V2Credential::AccountJwt,
            )
            .unwrap();
        assert_eq!(reply.status, 200, "{phase}: {}", reply.text());
    }
    fn day(&self, day: u64) {
        self.hook(json!({"operation":"clock_offset","offset_ms":day * DAY}));
    }
    pub(crate) fn sweep(&self, day: u64) {
        self.day(day);
        for phase in ["Mark", "Scan", "Delete", "Verify"] {
            self.phase(phase);
        }
        assert_eq!(self.number("SELECT halted FROM v2_registers WHERE id=1"), 0);
    }
    /// Rows that belong to this session in any table that names sessions.
    fn session_rows(&self) -> u64 {
        [
            "v3_containers",
            "v3_chat_tails",
            "v3_session_headers",
            "v3_index_sets",
            "v3_session_indexes",
            "v3_session_index_chunks",
            // Owner kinds 2 and 3 are container sets and index sets.
            "v3_set_chunks WHERE substr(owner_key,1,1) IN (x'02',x'03')",
        ]
        .iter()
        .map(|table| self.number(&format!("SELECT COUNT(*) FROM {table}")))
        .sum()
    }
    /// A head whose set names one leaf index with one member.
    pub(crate) fn indexed_head(&self) {
        let objects = vec![
            self.object(1, ObjectType::Slab),
            self.object(2, ObjectType::PageMap),
            self.object(3, ObjectType::Token),
        ];
        let uploads = self.upload(1, &objects);
        ok(self.send(self.request(Request::IndexDeclare {
            index: uploads[1].clone(),
            kind: IndexKind::Leaf,
            count: 1,
            digest: Hex(idset::content_digest(&[[1; 16]])),
        })));
        ok(self.send(self.request(Request::IndexChunk {
            index_id: Hex([2; 16]),
            chunk: 0,
            members: vec![Hex([1; 16])],
            receipts: vec![uploads[0].clone()],
        })));
        ok(self.send(self.request(Request::IndexFinalize {
            index_id: Hex([2; 16]),
        })));
        let mut cas = self.cas(
            &uploads[2],
            objects[2].0.wire_b3,
            vec![[2; 16]],
            uploads[..2].to_vec(),
        );
        cas["closure_digest"] = json!(hex(&idset::content_digest(&[[1; 16], [2; 16], [3; 16]])));
        ok(self.send(cas));
    }
}

#[test]
fn container_remove_deletes_its_rows_at_once_and_the_sweep_frees_its_bytes() {
    let f = Fixture::new();
    let empty = f.used();
    f.setup();
    f.indexed_head();
    let charged = f.used();
    assert!(charged > empty);
    let rows = f.session_rows();
    // Container, tail, header interval, index set, declaration and two set chunks.
    assert_eq!(rows, 7);

    let events = f.number("SELECT event_seq FROM v2_registers WHERE id=1");
    let removed = f.send(f.remove(f.head(), 1));
    assert_eq!(
        removed.row_counters().unwrap().rows_written,
        rows,
        "a removal writes the rows it deletes and nothing else"
    );
    assert_eq!(ok(removed), json!({"ok":"container_removed"}));
    assert!(f.read()["container"].is_null());
    assert_eq!(f.session_rows(), 0);
    assert_eq!(
        f.number("SELECT event_seq FROM v2_registers WHERE id=1"),
        events
    );
    // The objects stay stored and charged until a sweep deletes them.
    assert!([1, 2, 3].into_iter().all(|id| f.stored(id)));
    assert_eq!(f.used(), charged);

    // The first completed sweep drops the committed claim batch, the next one
    // sees the objects unreferenced, and the grace period follows.
    for day in 1..=6 {
        f.sweep(day);
    }
    assert!([1, 2, 3].into_iter().all(|id| !f.stored(id)));
    assert_eq!(f.used(), empty);
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_claim_batches"), 0);
    assert_eq!(f.session_rows(), 0);
}

#[test]
fn container_remove_repeated_after_a_lost_reply_is_done() {
    let f = Fixture::new();
    f.setup();
    let (cas, _) = f.first();
    ok(f.send(cas));
    let request = f.remove(f.head(), 1);
    let first = ok(f.send(request.clone()));
    let again = f.send(request.clone());
    assert_eq!(again.row_counters().unwrap().rows_written, 0);
    assert_eq!(ok(again), first);
    // A session that never had a container is answered the same way.
    let mut unknown = request;
    unknown["session_ref"] = hex(&[0x99; 16]).into();
    let unknown = f.send(unknown);
    assert_eq!(unknown.row_counters().unwrap().rows_written, 0);
    assert_eq!(ok(unknown), first);
    // Binding starts a new container.
    f.bind();
    assert_eq!(f.read()["container"]["bind_gen"], 1);
    assert_eq!(f.read()["container"]["head"]["seq"], 0);
}

#[test]
fn a_late_container_remove_does_not_delete_the_container_created_after_it() {
    let f = Fixture::new();
    f.setup();
    let (cas, _) = f.first();
    ok(f.send(cas));
    let old = f.head();
    let request = f.remove(old.clone(), 1);
    ok(f.send(request.clone()));

    f.bind();
    let objects = vec![
        f.object(11, ObjectType::Slab),
        f.object(12, ObjectType::Token),
    ];
    let uploads = f.upload(11, &objects);
    ok(f.send(f.cas(
        &uploads[1],
        objects[1].0.wire_b3,
        vec![[11; 16]],
        vec![uploads[0].clone()],
    )));
    let live = f.read()["container"].clone();
    assert_eq!(live["bind_gen"], 1);
    assert_eq!(
        live["head"]["seq"], old["seq"],
        "the new container has reached the numbers of the removed one"
    );
    refused(f.send(request), "head_conflict");
    assert_eq!(f.read()["container"], live);
}

#[test]
fn container_remove_is_fenced_like_a_bound_writer() {
    let f = Fixture::new();
    refused(
        f.send(f.remove(
            json!({"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}),
            1,
        )),
        "device_lease_not_active",
    );
    f.setup();
    let (cas, _) = f.first();
    ok(f.send(cas));
    let head = f.head();
    let good = f.remove(head.clone(), 1);
    for (field, value, code) in [
        ("term", json!(2), "device_lease_not_active"),
        (
            "instance_id",
            json!(hex(&[0x55; 16])),
            "device_lease_not_active",
        ),
        ("expected_bind_gen", json!(2), "taken_over"),
        (
            "expected_head",
            json!({"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}),
            "head_conflict",
        ),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        refused(f.send(bad), code);
    }
    // The same sequence number under another token is another head.
    let mut bad = good.clone();
    bad["expected_head"]["token_object_id"] = hex(&[0x77; 16]).into();
    refused(f.send(bad), "head_conflict");
    // The device lease ended.
    refused(
        f.send_with(&f.client, f.now + 900_000, good.clone()),
        "device_lease_not_active",
    );
    // Another device.
    let other = hex(&[0x55; 16]);
    ok(f.send_with(
        &f.second,
        f.now,
        json!({"operation":"v3.device_lease","instance_id":other}),
    ));
    let mut foreign = good.clone();
    foreign["instance_id"] = other.into();
    refused(f.send_with(&f.second, f.now, foreign), "taken_over");
    // An upload that has not settled still expects the container.
    ok(f.send(f.claim(9, vec![f.object(9, ObjectType::Slab).0])));
    refused(f.send(good.clone()), "claim_batch_conflict");
    assert_eq!(f.head(), head);
    assert!(f.session_rows() > 0);
}

#[test]
fn container_remove_refuses_released_and_handed_off_containers() {
    let f = Fixture::new();
    f.setup();
    let (cas, _) = f.first();
    ok(f.send(cas));
    let head = f.head();
    ok(f.send(json!({"operation":"v3.container_release","session_ref":hex(&SESSION),"term":1,"instance_id":hex(&INSTANCE),"expected_seq":1,"expected_bind_gen":1})));
    refused(f.send(f.remove(head.clone(), 2)), "taken_over");
    ok(f.send(json!({"operation":"v3.container_bind","session_ref":hex(&SESSION),"term":1,"instance_id":hex(&INSTANCE),"expected_head":head,"expected_bind_gen":2})));
    let receiver = device_pseudonym(
        &SigningKey::from_bytes(&[0xe4; 32])
            .verifying_key()
            .to_bytes(),
    );
    ok(f.send(f.request(Request::Handoff {
        receiver: Hex(receiver),
        cut_id: Hex([7; 16]),
        expected_seq: 1,
        expected_bind_gen: 3,
    })));
    refused(f.send(f.remove(head.clone(), 3)), "container_handed_off");
    assert_eq!(f.head(), head);
}

/// The sweep reads references once, when it takes its mark, and lists R2 over
/// several pages after that. A container may disappear and come back between.
#[test]
fn container_remove_and_a_new_claim_race_a_running_sweep() {
    let f = Fixture::new();
    f.setup();
    f.indexed_head();
    // The claim batches of the removed head must not hide its objects.
    f.sweep(1);

    f.day(2);
    f.phase("Mark");
    // The device lease is from day 0, so the writer's requests keep that time.
    f.day(0);
    ok(f.send(f.remove(f.head(), 1)));
    f.bind();
    let objects = vec![
        f.object(11, ObjectType::Slab),
        f.object(12, ObjectType::Token),
    ];
    let uploads = f.upload(11, &objects);
    f.day(2);
    for phase in ["Scan", "Delete", "Verify"] {
        f.phase(phase);
    }
    f.day(0);
    assert!(
        [1, 2, 3].into_iter().all(|id| f.stored(id)),
        "the mark from before the removal still protects the old head"
    );
    ok(f.send(f.cas(
        &uploads[1],
        objects[1].0.wire_b3,
        vec![[11; 16]],
        vec![uploads[0].clone()],
    )));
    for day in 3..=8 {
        f.sweep(day);
    }
    assert!([1, 2, 3].into_iter().all(|id| !f.stored(id)));
    assert!([11, 12].into_iter().all(|id| f.stored(id)));
    assert_eq!(f.read()["container"]["head"]["seq"], 1);
}

/// What a daemon hears from a Worker that is older than an operation. It must
/// stay different from every refusal of a known one.
#[test]
fn an_unknown_session_operation_is_answered_like_an_unknown_path() {
    let f = Fixture::new();
    f.setup();
    let mut request = f.remove(f.head(), 1);
    request["operation"] = "v3.container_from_the_future".into();
    let reply = f.send(request);
    assert_eq!((reply.status, reply.text().as_str()), (404, "not found"));
}
