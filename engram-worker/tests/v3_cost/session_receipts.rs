use super::*;

const INSTANCE: [u8; 16] = [0x46; 16];
const SESSION: [u8; 16] = [0x36; 16];

/// One flush as the daemon sends it: claim a slab and a token, upload both,
/// then CAS with the full set and every receipt it still holds for objects
/// in the closure. The daemon keeps those receipts while the container stays
/// bound, so the receipt count grows by two with every flush.
struct DaemonSession {
    seq: u64,
    set: Vec<[u8; 16]>,
    header_hash: [u8; 32],
    held: Vec<Uploaded>,
}

fn sealed(acct: &Acct, id: [u8; 16], kind: ObjectType) -> (PublishClaim, Vec<u8>) {
    let context = ObjectContext {
        account_id: acct.id,
        keyset_id: [0x21; 16],
        key_epoch: 0,
        object_type: kind,
        object_id: id,
        encoding: Encoding::Raw,
    };
    let wire = envelope::seal(&[9; 32], &context, &[id[15]; 24], &[id[14]; 32]).unwrap();
    (
        PublishClaim {
            object_id: id,
            object_type: kind as u8,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        },
        wire,
    )
}

fn flush_id(tag: u8, k: u64) -> [u8; 16] {
    let mut id = SESSION;
    id[0] = tag;
    id[8..].copy_from_slice(&k.to_be_bytes());
    id
}

impl DaemonSession {
    /// Runs one flush and returns its CAS request, ready to send.
    fn prepare(&mut self, acct: &Acct) -> Value {
        let k = self.seq + 1;
        let objects = [
            sealed(acct, flush_id(0x10, k), ObjectType::Slab),
            sealed(acct, flush_id(0x20, k), ObjectType::Token),
        ];
        let claim = acct.post_json(
            "session",
            &serde_json::to_value(session_wire::Envelope {
                session_ref: Hex(SESSION),
                term: 1,
                instance_id: Hex(INSTANCE),
                request: session_wire::Request::ClaimBatch {
                    client_key: Hex(flush_id(0x30, k)),
                    claims: objects.iter().map(|(c, _)| c.clone()).collect(),
                },
            })
            .unwrap(),
        );
        let status = claim.status();
        let text = claim.text().unwrap();
        assert_eq!(status, 200, "{text}");
        let session_wire::Reply::Claimed {
            batch_id,
            expires_at,
            receipts,
        } = serde_json::from_str(&text).unwrap()
        else {
            panic!("session claim reply");
        };
        let mut uploads = Vec::new();
        for ((object, wire), receipt) in objects.iter().zip(receipts) {
            let header = ClaimHeader {
                batch_id: batch_id.0,
                object_type: object.object_type,
                wire_len: object.wire_len,
                wire_b3: object.wire_b3,
                expires_at,
                mac: receipt.0,
            };
            let put = acct
                .http
                .put(format!("{}/o/{}", acct.base, hex_of(&object.object_id)))
                .bearer_auth(acct.token())
                .header(CLAIM_HEADER, header.encode())
                .body(wire.clone())
                .send()
                .unwrap();
            let status = put.status();
            let text = put.text().unwrap();
            assert_eq!(status, 200, "{text}");
            let body: Value = serde_json::from_str(&text).unwrap();
            uploads.push(Uploaded {
                object_id: Hex(object.object_id),
                batch_id,
                receipt: serde_json::from_value(body["receipt"].clone()).unwrap(),
            });
        }
        let token = uploads[1].clone();
        self.held.extend(uploads);
        let mut set = self.set.clone();
        set.push(objects[0].0.object_id);
        set.sort();
        let mut closure = set.clone();
        closure.push(token.object_id.0);
        closure.sort();
        let header = AncestryHeader::sign(
            TokenHeaderBody {
                fmt: 1,
                account_id: acct.id,
                session_ref: SESSION,
                term: 1,
                account_generation: 0,
                holder: acct.device,
                token_seq: k,
                predecessor_token_hash: [0; 32],
                predecessor_header_hash: self.header_hash,
                control_head: acct.head,
                lineage_id: [0; 16],
                last_seq: 0,
                fence_epoch: 0,
                folded_commit: None,
            },
            objects[1].0.wire_b3,
            None,
            &acct.key,
        )
        .unwrap();
        let header_hash = header.hash().unwrap();
        let request = SessionRequest::SessionCas {
            session_ref: Hex(SESSION),
            term: 1,
            instance_id: Hex(INSTANCE),
            expected_seq: self.seq,
            seq: k,
            token,
            header: Box::new(Header(header)),
            fold_marker: None,
            set: SetUpdate::Full(set.iter().copied().map(Hex).collect()),
            // Like the daemon, include the token's own receipt among them.
            receipts: self
                .held
                .iter()
                .filter(|u| closure.binary_search(&u.object_id.0).is_ok())
                .cloned()
                .collect(),
            new_set_digest: Hex(idset::content_digest(&set)),
            closure_digest: Hex(idset::content_digest(&closure)),
        };
        self.seq = k;
        self.set = set;
        self.header_hash = header_hash;
        let mut request = serde_json::to_value(request).unwrap();
        request.as_object_mut().unwrap().remove("op");
        request["operation"] = "v3.session_cas".into();
        request
    }
}

/// A session CAS must read a bounded number of rows however long its
/// container has been bound. Each receipt used to re-read every claim batch
/// of the session, so a CAS cost receipts × batches rows, and both grow with
/// every flush while the container stays bound.
#[test]
fn v3_cost_session_cas_reads_do_not_grow_with_held_receipts() {
    let h = WorkerHarness::start(
        runtime_or_skip().expect("session costs require workerd"),
        &[],
    )
    .unwrap();
    let acct = open(&h, [0x57; 16], [0x67; 32]);
    for body in [
        json!({"operation":"v3.device_lease","instance_id":hex_of(&INSTANCE)}),
        json!({"operation":"v3.container_bind","session_ref":hex_of(&SESSION),"term":1,"instance_id":hex_of(&INSTANCE),"expected_bind_gen":0,
            "expected_head":{"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}}),
    ] {
        let response = acct.post_json("session", &body);
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    }
    let mut session = DaemonSession {
        seq: 0,
        set: vec![],
        header_hash: [0; 32],
        held: vec![],
    };
    let mut cells = Vec::new();
    for k in 1..=40u64 {
        let request = session.prepare(&acct);
        if [5, 40].contains(&k) {
            let cell = measure(&acct, &format!("daemon session CAS/{k}"), || {
                acct.post_json("session", &request)
            });
            cells.push(cell);
        } else {
            let cas = acct.post_json("session", &request);
            assert_eq!(cas.status(), 200, "{}", cas.text().unwrap());
        }
    }
    let batches = acct.fixture(json!({"action":"query",
        "sql":"SELECT COUNT(*) AS n FROM v3_claim_batches WHERE domain=1"}));
    assert_eq!(
        batches[0]["n"], 40,
        "committed session batches stay until the sweep"
    );
    say(format!(
        "daemon session CAS rows read: 6 receipts and 5 batches={}, 41 receipts and 40 batches={}",
        cells[0].rows_read, cells[1].rows_read
    ));
    assert_eq!(
        cells[0].rows_read, cells[1].rows_read,
        "held receipts and committed batches must not add CAS reads"
    );
    for cell in &cells {
        cell.gate_session_statements("daemon session CAS", 40, 9);
        // Every object of the old and the new set is checked against the index
        // table. One statement answers for the carried set and one for what
        // this flush adds. A check that finds no index costs no row.
        assert_eq!(
            statement_reads(cell, |sql| sql.starts_with("SELECT")
                && sql.contains("v3_index_sets")),
            (2, 0),
            "daemon session CAS: index lookups must not grow with the set"
        );
    }
}
