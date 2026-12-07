//! V3 publication fixtures for account, object, purge and metering scenarios.
use super::*;
use engram_core::cloud::v3::{
    claim::{ClaimHeader, CLAIM_HEADER},
    publication::{self, Counts, Declaration, Entry, Page, Upload},
    publish_wire::{Begin, Envelope, Reply, Request, Source, Stored},
    session::Hex,
};
use std::sync::Mutex;

pub(super) struct TestClient {
    inner: real_worker::WorkerClient,
    base_url: String,
    uploads: Mutex<BTreeMap<[u8; 16], Upload>>,
}

impl std::ops::Deref for TestClient {
    type Target = real_worker::WorkerClient;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}
impl std::ops::DerefMut for TestClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

#[derive(Clone)]
pub(super) struct ClaimBatch {
    pub expires_at: u64,
    headers: BTreeMap<[u8; 16], ClaimHeader>,
}

fn response(
    r: reqwest::blocking::Response,
    method: &str,
    path: String,
    started: std::time::Instant,
) -> Result<real_worker::HttpResponse, String> {
    Ok(real_worker::HttpResponse {
        status: r.status().as_u16(),
        headers: r.headers().clone(),
        body: r.bytes().map_err(|e| e.to_string())?.to_vec(),
        method: method.into(),
        path,
        elapsed: started.elapsed(),
    })
}

impl ClaimBatch {
    pub(super) fn corrupt(&mut self) {
        self.headers.values_mut().next().unwrap().mac[0] ^= 1;
    }
}

impl TestClient {
    pub(super) fn new(inner: real_worker::WorkerClient, base_url: &str) -> Self {
        Self {
            inner,
            base_url: base_url.into(),
            uploads: Mutex::new(BTreeMap::new()),
        }
    }
    pub(super) fn put_signed_wrapper(
        &self,
        locator: &[u8; 32],
        wire: &[u8],
        epoch: u64,
        signature: &[u8; 64],
    ) -> Result<real_worker::HttpResponse, String> {
        use engram_core::wrapper_put::{EPOCH_HEADER, SIGNATURE_HEADER};

        let token = self.worker_token().ok_or("missing worker token")?;
        let http = real_worker::local_http_client()
            .build()
            .map_err(|e| e.to_string())?;
        let path = format!("/wrapper/{}", hex(locator));
        let started = std::time::Instant::now();
        let reply = http
            .put(format!("{}{path}", self.base_url))
            .bearer_auth(token)
            .header(EPOCH_HEADER, epoch.to_string())
            .header(SIGNATURE_HEADER, engram_core::jwt::b64url_encode(signature))
            .body(wire.to_vec())
            .send()
            .map_err(|e| e.to_string())?;
        response(reply, "PUT", path, started)
    }
    pub(super) fn put_object(
        &self,
        id: &str,
        wire: &[u8],
        receipt: Option<(&ClaimBatch, &[PublishClaim])>,
    ) -> Result<real_worker::HttpResponse, String> {
        let http = real_worker::local_http_client()
            .build()
            .map_err(|e| e.to_string())?;
        let path = format!("/o/{id}");
        let mut r = http
            .put(format!("{}{path}", self.base_url))
            .bearer_auth(self.worker_token().unwrap_or_else(|| self.account_jwt()))
            .body(wire.to_vec());
        if let Some((batch, claims)) = receipt {
            if let Some(claim) = claims
                .iter()
                .find(|c| hex(&c.object_id).eq_ignore_ascii_case(id))
            {
                if let Some(header) = batch.headers.get(&claim.object_id) {
                    r = r.header(CLAIM_HEADER, header.encode());
                }
            }
        }
        let started = std::time::Instant::now();
        let r = response(r.send().map_err(|e| e.to_string())?, "PUT", path, started)?;
        if r.status == 200 {
            let stored: Stored = serde_json::from_slice(&r.body).map_err(|e| e.to_string())?;
            let (batch, claims) = receipt.ok_or("successful PUT without a claim")?;
            let claim = claims
                .iter()
                .find(|c| hex(&c.object_id).eq_ignore_ascii_case(id))
                .ok_or("missing claim")?;
            self.uploads.lock().unwrap().insert(
                claim.object_id,
                Upload {
                    claim: claim.clone(),
                    batch_id: batch.headers[&claim.object_id].batch_id,
                    receipt: stored.receipt.0,
                },
            );
        }
        Ok(r)
    }
}

impl Account {
    pub(super) fn publish_v3(&self, request: Request) -> Result<real_worker::HttpResponse, String> {
        self.client.post_v2(
            self.id,
            "publish",
            &serde_json::to_value(Envelope {
                control_head: Hex(self.control_head),
                request,
            })
            .map_err(|e| e.to_string())?,
            V2Credential::WorkerToken,
        )
    }
    fn reserve_sources(
        &self,
        pub_id: [u8; 16],
        expires_at: u64,
        claims: Vec<PublishClaim>,
        sources: Vec<Source>,
    ) -> Result<ClaimBatch, String> {
        assert_response(
            &self.publish_v3(Request::Reserve {
                pub_id: Hex(pub_id),
                bytes: claims.iter().map(|c| c.wire_len).sum(),
                expires_at,
                sources,
            })?,
            200,
            "v3 reserve",
        )?;
        let request = Request::ClaimBatch {
            pub_id: Hex(pub_id),
            batch_seq: 0,
            claims: claims.clone(),
        };
        let r = self.publish_v3(request.clone())?;
        assert_response(&r, 200, "v3 claim batch")?;
        let replay = self.publish_v3(request)?;
        assert_response(&replay, 200, "exact claim replay")?;
        assert_equal(replay.body, r.body.clone(), "claim receipt replay")?;
        let Reply::Claimed {
            batch_id,
            expires_at,
            receipts,
        } = serde_json::from_slice(&r.body).map_err(|e| e.to_string())?
        else {
            return Err("not a claim reply".into());
        };
        Ok(ClaimBatch {
            expires_at,
            headers: claims
                .into_iter()
                .zip(receipts)
                .map(|(c, mac)| {
                    (
                        c.object_id,
                        ClaimHeader {
                            batch_id: batch_id.0,
                            object_type: c.object_type,
                            wire_len: c.wire_len,
                            wire_b3: c.wire_b3,
                            expires_at,
                            mac: mac.0,
                        },
                    )
                })
                .collect(),
        })
    }
    pub(super) fn reserve_and_claim(
        &mut self,
        pub_id: [u8; 16],
        expires_at: u64,
        mut claims: Vec<PublishClaim>,
    ) -> Result<ClaimBatch, String> {
        claims.sort_by_key(|c| c.object_id);
        self.reserve_sources(pub_id, expires_at, claims, vec![])
    }
    pub(super) fn publish_then_drop_entries(
        &mut self,
        marker: u8,
        entries: &[RosterEntry<'_>],
    ) -> Result<(), String> {
        let first = self.publish_roster_generation(1, None, marker, entries)?;
        self.publish_roster_generation(2, Some(first.id), marker.wrapping_add(1), &[])?;
        Ok(())
    }

    pub(super) fn publish_roster_generation(
        &mut self,
        rank: u64,
        expected: Option<[u8; 16]>,
        marker: u8,
        entries: &[RosterEntry<'_>],
    ) -> Result<GenObject, String> {
        let mut pub_id = [marker; 16];
        pub_id[1] = 0xbb;
        let mut manifest_id = [marker; 16];
        manifest_id[1] = 0xaa;
        let manifest = GenObject {
            id: manifest_id,
            wire: object_wire(self.id, manifest_id, marker, ObjectType::Manifest),
        };
        let mut objects = BTreeMap::from([(manifest.id, (&manifest, ObjectType::Manifest))]);
        for (_, _, members) in entries {
            for object in members {
                objects.insert(object.id, (object, ObjectType::Chunk));
            }
        }
        let claims = objects
            .values()
            .filter(|(o, _)| !self.client.uploads.lock().unwrap().contains_key(&o.id))
            .map(|(o, k)| claim_for(o.id, *k, &o.wire))
            .collect::<Vec<_>>();
        let sources = expected
            .map(|_| {
                vec![Source {
                    device: Hex(self.pseudonym),
                    rank: rank - 1,
                }]
            })
            .unwrap_or_default();
        let batch = self.reserve_sources(pub_id, now_ms() + 600_000, claims.clone(), sources)?;
        for c in &claims {
            let object = objects[&c.object_id].0;
            assert_response(
                &self
                    .client
                    .put_object(&hex(&object.id), &object.wire, Some((&batch, &claims)))?,
                200,
                "v3 fixture PUT",
            )?;
        }
        let declaration = Declaration {
            entries: entries
                .iter()
                .map(|(id, d, members)| {
                    let mut ids = members.iter().map(|o| o.id).collect::<Vec<_>>();
                    ids.sort();
                    ids.dedup();
                    Entry {
                        pseudonym: *id,
                        disposition: match d {
                            PublicationDisposition::Captured => 0,
                            PublicationDisposition::Skipped(_) => 1,
                            PublicationDisposition::Excluded(_) => 2,
                        },
                        members: ids,
                    }
                })
                .collect(),
            uploads: claims
                .iter()
                .map(|c| self.client.uploads.lock().unwrap()[&c.object_id].clone())
                .collect(),
        };
        self.commit_declaration(
            pub_id,
            rank,
            manifest_id,
            expected,
            declaration,
            [marker.wrapping_add(0x40); 32],
        )?;
        Ok(manifest)
    }
    fn commit_declaration(
        &self,
        pub_id: [u8; 16],
        rank: u64,
        manifest_id: [u8; 16],
        expected: Option<[u8; 16]>,
        declaration: Declaration,
        head_hash: [u8; 32],
    ) -> Result<(), String> {
        let (begin, page) =
            self.declaration_page(pub_id, rank, manifest_id, expected, &declaration, head_hash)?;
        assert_response(
            &self.publish_v3(Request::CommitBegin(begin))?,
            200,
            "v3 fixture begin",
        )?;
        self.send_declaration_page(page)?;
        assert_response(
            &self.publish_v3(Request::Commit {
                pub_id: Hex(pub_id),
                device: Hex(self.pseudonym),
                rank,
                manifest_id: Hex(manifest_id),
                head_hash: Hex(head_hash),
            })?,
            200,
            "v3 fixture commit",
        )
    }

    pub(super) fn declaration_page(
        &self,
        pub_id: [u8; 16],
        rank: u64,
        manifest_id: [u8; 16],
        expected: Option<[u8; 16]>,
        declaration: &Declaration,
        head_hash: [u8; 32],
    ) -> Result<(Begin, Vec<u8>), String> {
        let counts = Counts {
            entries: declaration.entries.len() as u64,
            members: declaration
                .entries
                .iter()
                .map(|e| e.members.len() as u64)
                .sum(),
            uploads: declaration.uploads.len() as u64,
        };
        let page = Page {
            pub_id,
            page_index: 0,
            control_head: self.control_head,
            payload: declaration.encode().map_err(|e| format!("{e:?}"))?,
        }
        .encode()
        .map_err(|e| format!("{e:?}"))?;
        let begin = Begin {
            size_bytes: None,
            pub_id: Hex(pub_id),
            device: Hex(self.pseudonym),
            rank,
            manifest_id: Hex(manifest_id),
            expected_manifest_id: expected.map(Hex),
            head_hash: Hex(head_hash),
            entry_count: counts.entries,
            member_count: counts.members,
            upload_count: counts.uploads,
            page_count: 1,
            commitment: Hex(publication::commitment(
                pub_id,
                self.pseudonym,
                rank,
                counts,
                self.control_head,
                std::slice::from_ref(&page),
            )
            .map_err(|e| format!("{e:?}"))?),
        };
        Ok((begin, page))
    }

    pub(super) fn send_declaration_page(&self, page: Vec<u8>) -> Result<(), String> {
        let started = std::time::Instant::now();
        let path = format!("/a/{}/publish", hex(&self.id));
        let r = real_worker::local_http_client()
            .build()
            .map_err(|e| e.to_string())?
            .post(format!("{}{path}", self.client.base_url))
            .bearer_auth(self.client.worker_token().ok_or("missing worker token")?)
            .header("content-type", "application/octet-stream")
            .header("x-engram-operation", "v3.commit_page")
            .body(page)
            .send()
            .map_err(|e| e.to_string())?;
        assert_response(&response(r, "POST", path, started)?, 200, "v3 fixture page")
    }

    pub(super) fn upload_proof(&self, object_id: &[u8; 16]) -> Result<Upload, String> {
        self.client
            .uploads
            .lock()
            .unwrap()
            .get(object_id)
            .cloned()
            .ok_or_else(|| "fixture has no recorded upload proof".into())
    }
    pub(super) fn publish_skipped_generation(
        &mut self,
        rank: u64,
        expected: Option<[u8; 16]>,
    ) -> Result<[u8; 16], String> {
        Ok(self
            .publish_roster_generation(
                rank,
                expected,
                rank as u8,
                &[(
                    [rank as u8; 16],
                    PublicationDisposition::Skipped("fixture".into()),
                    vec![],
                )],
            )?
            .id)
    }
    pub(super) fn publish_captured_generation(
        &mut self,
        rank: u64,
        expected: Option<[u8; 16]>,
        marker: u8,
    ) -> Result<([u8; 16], [u8; 16]), String> {
        let entry = [marker.wrapping_add(3); 16];
        let object = gen_object(self.id, marker, 2);
        self.publish_roster_generation(
            rank,
            expected,
            marker,
            &[(entry, PublicationDisposition::Captured, vec![&object])],
        )?;
        Ok((entry, object.id))
    }
}

impl Account {
    pub(super) fn settle_session_tail(&self, marker: u8) -> Result<usize, String> {
        use engram_core::{
            cloud::token::{AncestryHeader, TokenHeaderBody},
            cloud::v3::{
                idset,
                session::{Header, SessionRequest, SetUpdate, Uploaded},
                session_wire::{
                    Envelope as SessionEnvelope, Reply as SessionReply, Request as SessionClaim,
                },
            },
        };
        let instance = [marker; 16];
        let session = [marker; 16];
        let send = |body: serde_json::Value| {
            self.client
                .post_v2(self.id, "session", &body, V2Credential::WorkerToken)
        };
        assert_response(
            &send(serde_json::json!({"operation":"v3.device_lease","instance_id":hex(&instance)}))?,
            200,
            "metered device lease",
        )?;
        assert_response(
            &send(
                serde_json::json!({"operation":"v3.container_bind","session_ref":hex(&session),"instance_id":hex(&instance),"term":1,"expected_bind_gen":0,"expected_head":{"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}}),
            )?,
            200,
            "metered container bind",
        )?;
        let tail = [marker; 16];
        let token = [marker.wrapping_add(1); 16];
        let objects = [(tail, ObjectType::Slab), (token, ObjectType::Token)].map(|(id, kind)| {
            let wire = object_wire(self.id, id, marker, kind);
            (claim_for(id, kind, &wire), wire)
        });
        let claim = serde_json::to_value(SessionEnvelope {
            session_ref: Hex(session),
            term: 1,
            instance_id: Hex(instance),
            request: SessionClaim::ClaimBatch {
                client_key: Hex([marker; 16]),
                claims: objects.iter().map(|(c, _)| c.clone()).collect(),
            },
        })
        .map_err(|e| e.to_string())?;
        let claimed = send(claim)?;
        assert_response(&claimed, 200, "metered session claims")?;
        let SessionReply::Claimed {
            batch_id,
            expires_at,
            receipts,
        } = serde_json::from_slice(&claimed.body).map_err(|e| e.to_string())?
        else {
            return Err("not session claimed".into());
        };
        let batch = ClaimBatch {
            expires_at,
            headers: objects
                .iter()
                .zip(receipts)
                .map(|((c, _), mac)| {
                    (
                        c.object_id,
                        ClaimHeader {
                            batch_id: batch_id.0,
                            object_type: c.object_type,
                            wire_len: c.wire_len,
                            wire_b3: c.wire_b3,
                            expires_at,
                            mac: mac.0,
                        },
                    )
                })
                .collect(),
        };
        let claims = objects.iter().map(|(c, _)| c.clone()).collect::<Vec<_>>();
        let mut uploaded = Vec::new();
        for (c, wire) in &objects {
            let stored =
                self.client
                    .put_object(&hex(&c.object_id), wire, Some((&batch, &claims)))?;
            assert_response(&stored, 200, "metered session PUT")?;
            let stored: Stored = serde_json::from_slice(&stored.body).map_err(|e| e.to_string())?;
            uploaded.push(Uploaded {
                object_id: Hex(c.object_id),
                batch_id,
                receipt: stored.receipt,
            });
        }
        let header = AncestryHeader::sign(
            TokenHeaderBody {
                fmt: 1,
                account_id: self.id,
                session_ref: session,
                term: 1,
                account_generation: 1,
                holder: self.pseudonym,
                token_seq: 1,
                predecessor_token_hash: [0; 32],
                predecessor_header_hash: [0; 32],
                control_head: self.control_head,
                lineage_id: [0; 16],
                last_seq: 0,
                fence_epoch: 0,
                folded_commit: None,
            },
            objects[1].0.wire_b3,
            None,
            &self.device,
        )
        .map_err(|e| format!("{e:?}"))?;
        let request = SessionRequest::SessionCas {
            session_ref: Hex(session),
            term: 1,
            instance_id: Hex(instance),
            expected_seq: 0,
            seq: 1,
            token: uploaded[1].clone(),
            header: Box::new(Header(header)),
            fold_marker: None,
            set: SetUpdate::Full(vec![Hex(tail)]),
            receipts: vec![uploaded[0].clone()],
            new_set_digest: Hex(idset::content_digest(&[tail])),
            closure_digest: Hex(idset::content_digest(&[tail, token])),
        };
        let mut body = serde_json::to_value(request).map_err(|e| e.to_string())?;
        body.as_object_mut().unwrap().remove("op");
        body["operation"] = "v3.session_cas".into();
        assert_response(&send(body.clone())?, 200, "session CAS settles uploads")?;
        assert_refusal(
            &send(body)?,
            409,
            "head_conflict",
            "stale session CAS retry does not recharge uploads",
        )?;
        Ok(objects.iter().map(|(_, w)| w.len()).sum())
    }
}
