//! Reads of history that only the cloud still holds, against heads written by
//! the real fold and compaction planners.

use super::*;
use crate::cloud::object_test_server::Server;
use engram_core::commit::ObjRef;
use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
use session::state::{retention, FoldInput, FoldLimits};
use session::writer::{StoreWalSource, WriterLoop};
use std::collections::BTreeMap;

const U: &str = "reserved:late";

struct Random(u64);
impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        // xorshift64*: repeatable, so a failing seed can be run again.
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % limit
    }
}

/// One computer's conversation and the cloud copy it has published so far.
struct History {
    dir: session::TestDirectory,
    state: EngramState,
    server: Server,
    body: engram_core::cloud::token::TokenBody,
    limits: FoldLimits,
    objects: u64,
    /// Every byte ever admitted, and each stream's record starts.
    data: BTreeMap<&'static str, (Vec<u8>, Vec<u64>)>,
    /// Stream ends in the signed commit.
    folded: BTreeMap<&'static str, u64>,
    floors: BTreeMap<&'static str, u64>,
    /// Slabs that trims removed from the index.
    dropped: usize,
}

impl History {
    fn new(id: [u8; 16], limits: FoldLimits) -> Self {
        let (dir, state) = fixture();
        let mut body = session::state::tests::body();
        body.session_ref = id;
        Self {
            dir,
            state,
            server: Server::new(),
            body,
            limits,
            objects: 0,
            data: BTreeMap::new(),
            folded: BTreeMap::new(),
            floors: BTreeMap::new(),
            dropped: 0,
        }
    }

    fn store(&self) -> &engram_store::EngramStore {
        self.state.store.as_ref().unwrap()
    }

    fn append(&mut self, stream: &'static str, bytes: &[u8]) {
        self.store()
            .append_session_record(
                self.body.session_ref,
                stream,
                None,
                bytes.len() as u64,
                |offset| {
                    session::records::encode(&session::records::Record {
                        stream: stream.into(),
                        offset,
                        bytes: bytes.to_vec(),
                    })
                },
            )
            .unwrap();
        let (data, starts) = self.data.entry(stream).or_default();
        starts.push(data.len() as u64);
        data.extend_from_slice(bytes);
    }

    fn put(&mut self, raw: &[u8], object_type: ObjectType) -> ObjRef {
        self.objects += 1;
        let ks = session::state::tests::keystore();
        let mut object_id = [0x6e; 16];
        object_id[..8].copy_from_slice(&self.objects.to_le_bytes());
        let context = ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id,
            object_type,
            key_epoch: 0,
            encoding: Encoding::Raw,
        };
        let mut nonce = [0; 24];
        nonce[..8].copy_from_slice(&self.objects.to_le_bytes());
        let wire = envelope::seal(&ks.bmks[0].1, &context, &nonce, raw).unwrap();
        self.upload(object_id, wire.clone());
        ObjRef {
            object_id,
            digest: *blake3::hash(raw).as_bytes(),
            encoding_id: 0,
            key_epoch: 0,
            raw_len: raw.len() as u64,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        }
    }

    fn upload(&self, object_id: [u8; 16], wire: Vec<u8>) {
        self.server
            .objects
            .lock()
            .unwrap()
            .insert(format!("/o/{}", crate::hex16(&object_id)), wire);
    }

    /// Publish everything admitted since the last tail as one new tail.
    fn tail(&mut self) {
        let id = self.body.session_ref;
        let end = self.store().session_wal_watermark(id).unwrap();
        if end == self.body.last_seq {
            return;
        }
        let raw = self
            .store()
            .read_session_wal(id, self.body.last_seq + 1, end)
            .unwrap();
        let tail = self.put(&raw, ObjectType::Slab);
        self.body.tails.push(tail);
        self.body.last_seq = end;
    }

    fn with_writer<T>(
        &self,
        run: impl FnOnce(&mut WriterLoop<StoreWalSource<'_>, session::state::tests::NoUpload>) -> T,
    ) -> T {
        let id = self.body.session_ref;
        run(&mut WriterLoop::new_with_claim_seq(
            id,
            StoreWalSource::new(self.store(), id),
            session::state::tests::NoUpload,
            std::time::Instant::now(),
            self.store().writer_claim_seq(id).unwrap().unwrap_or(0),
        ))
    }

    /// Fold every tail. Plane version 2 writes the old index without summaries.
    fn fold(&mut self, plane: u64, archive: bool) {
        let archives: Vec<_> = archive
            .then(|| {
                self.put(
                    b"old token headers",
                    session::state::SESSION_ARCHIVE_OBJECT_TYPE,
                )
            })
            .into_iter()
            .collect();
        let plan = self
            .with_writer(|writer| {
                session::state::plan_incremental_fold_with_plane(
                    &self.server.target,
                    &session::state::tests::keystore(),
                    &self.body,
                    writer,
                    self.store(),
                    &archives,
                    self.limits,
                    FoldInput::UploadedTails,
                    plane,
                )
            })
            .unwrap();
        for upload in &plan.uploads {
            self.upload(upload.object_id, upload.bytes.clone());
        }
        self.body.folded_commit = Some(plan.commit_ref.clone());
        self.body.tails.clear();
        self.folded = self
            .data
            .iter()
            .map(|(stream, (data, _))| (*stream, data.len() as u64))
            .collect();
    }

    /// Raise a stream's signed floor and compact until the sweep is finished.
    fn trim(&mut self, stream: &'static str, floor: u64) {
        let end = self.folded[stream];
        let mut sha = engram_core::session_index::RunningSha256::new();
        sha.update(&self.data[stream].0[..floor as usize]);
        let mut request = retention::CompactionRequest {
            plane_version: 3,
            header_interval: 0,
            cursor: None,
            floors: vec![retention::FloorProposal {
                stream: stream.into(),
                floor,
                checkpoint_end: end,
                sha_chaining: sha.chaining_value(),
                sha_tail: sha.tail().to_vec(),
            }],
            release_open: floor == end,
        };
        loop {
            let step = self
                .with_writer(|writer| {
                    retention::plan_compaction_step(
                        &self.server.target,
                        &session::state::tests::keystore(),
                        &self.body,
                        writer,
                        self.store(),
                        &request,
                    )
                })
                .unwrap()
                .unwrap();
            for upload in &step.uploads {
                self.upload(upload.object_id, upload.bytes.clone());
            }
            self.dropped += step.dropped_entries.len();
            if let Some(commit) = &step.commit_ref {
                self.body.folded_commit = Some(commit.clone());
            }
            request.floors.clear();
            request.cursor = step.next_compaction_seq;
            if request.cursor.is_none() {
                break;
            }
        }
        self.floors.insert(stream, floor);
    }

    fn publish(&self) -> CloudGuard {
        use_cloud(&self.server, Some(self.body.clone()))
    }

    /// Objects fetched since the last call, with their sizes.
    fn fetched(&self) -> Vec<(String, usize)> {
        let objects = self.server.objects.lock().unwrap();
        std::mem::take(&mut *self.server.requests.lock().unwrap())
            .into_iter()
            .filter(|(method, path, _)| method == "GET" && path.starts_with("/o/"))
            .map(|(_, path, _)| {
                let size = objects[&path].len();
                (path, size)
            })
            .collect()
    }

    fn forget_local(&self, which: &str) {
        rusqlite::Connection::open(self.dir.0.join("store.db"))
            .unwrap()
            .execute(
                &format!(
                    "DELETE FROM {records} WHERE session_ref=?1 AND {which}",
                    records = engram_store::test_history_tables().records
                ),
                [self.body.session_ref],
            )
            .unwrap();
    }
}

/// `read_range` as it was when it replayed the whole history for every page.
fn read_by_replay(
    state: &EngramState,
    session_ref: [u8; 16],
    stream: &str,
    from: u64,
    limit: usize,
) -> Result<Value> {
    let store = state.store.as_ref().unwrap();
    local_floor(store, session_ref, stream)?.refuse_below(from)?;
    let mut end = store
        .session_stream_offsets(session_ref)
        .map_err(storage)?
        .get(stream)
        .copied()
        .unwrap_or(0);
    let mut bytes = Vec::new();
    let position = store
        .session_read_position(session_ref, stream)
        .map_err(storage)?;
    let local_end = position.through;
    let local = |bytes: &mut Vec<u8>| {
        copy_held_wal(store, session_ref, &position, stream, from, limit, bytes)
    };
    local(&mut bytes)?;
    let requested = end.saturating_sub(from).min(limit as u64) as usize;
    if bytes.len() != requested
        || (local_end == 0 && end == 0)
        || (from > end && checked_enrollment(state)?.is_some())
    {
        if let Some(head) = cloud_head(state, session_ref)? {
            let caller = crate::ObjectReadCaller::SessionRead;
            let cache = head.cache.as_ref();
            let commit = head
                .body
                .folded_commit
                .as_ref()
                .map(|reference| {
                    session::state::read_authenticated_commit(
                        &head.target,
                        &head.ks,
                        reference,
                        cache,
                        caller,
                    )
                })
                .transpose()
                .map_err(storage)?;
            let floor = match &commit {
                Some(engram_core::commit::DecodedSessionCommit::V2(signed)) => {
                    Floor::of(&signed.body.streams, stream)?
                }
                _ => Floor::zero(),
            };
            floor.refuse_below(from)?;
            let mut cloud_bytes = Vec::new();
            let ends = session::state::visit_records(
                &head.target,
                &head.ks,
                &head.body,
                cache,
                caller,
                |_, record| {
                    copy_range(&record, stream, from, limit, &mut cloud_bytes);
                    Ok(())
                },
            )
            .map_err(storage)?;
            end = end.max(ends.get(stream).copied().unwrap_or(0));
            local(&mut cloud_bytes)?;
            bytes = cloud_bytes;
        }
    }
    if from > end {
        return Err(json!({"error":"offset_out_of_range","streamEnd":end}));
    }
    if bytes.len() as u64 != end.saturating_sub(from).min(limit as u64) {
        return Err(refusal("unavailable"));
    }
    Ok(
        json!({"bytes":crate::hex_bytes(&bytes),"fromOffset":from,"endOffset":from+bytes.len() as u64,"streamEnd":end}),
    )
}

/// Three interleaved streams, folded and trimmed at random. Heads before
/// `upgrade` folds are written in the old format without summaries.
fn random_history(seed: u64, random: &mut Random) -> History {
    let mut history = History::new(
        [seed as u8; 16],
        FoldLimits {
            tail_byte_budget: 150,
            fanout: 8,
            slots: 8,
        },
    );
    let upgrade = [0, 0, 4, u64::MAX][(seed % 4) as usize];
    let steps = 40 + random.below(40);
    let mut folds = 0;
    let mut unfolded = 0;
    for step in 0..steps {
        for _ in 0..=random.below(3) {
            let stream = if step > 25 { [S, T, U] } else { [S, T, S] }[random.below(3) as usize];
            let bytes: Vec<u8> = (0..=random.below(40))
                .map(|_| random.below(256) as u8)
                .collect();
            history.append(stream, &bytes);
            unfolded += 1;
        }
        if random.below(3) > 0 || unfolded > 7 {
            history.tail();
        }
        if !history.body.tails.is_empty() && (random.below(4) == 0 || unfolded > 7) {
            history.tail();
            history.fold(if folds < upgrade { 2 } else { 3 }, random.below(3) == 0);
            folds += 1;
            unfolded = 0;
            if folds > upgrade && random.below(2) == 0 {
                let stream = [S, T, U][random.below(3) as usize];
                let end = history.folded.get(stream).copied().unwrap_or(0);
                let floor = history.floors.get(stream).copied().unwrap_or(0);
                let mut cuts: Vec<_> = history
                    .data
                    .get(stream)
                    .map(|(_, starts)| starts.clone())
                    .unwrap_or_default();
                cuts.push(end);
                cuts.retain(|cut| (floor + 1..=end).contains(cut));
                if !cuts.is_empty() {
                    // Mostly near the old floor, so that something stays.
                    let near = random.below(cuts.len() as u64) * random.below(3) / 2;
                    history.trim(stream, cuts[(near as usize).min(cuts.len() - 1)]);
                }
            }
        }
    }
    history
}

fn without_message(reply: Result<Value>) -> Result<Value> {
    reply.map_err(|mut error| {
        error.as_object_mut().unwrap().remove("message");
        error
    })
}

#[test]
fn random_ranges_read_the_same_as_a_replay_of_the_whole_history() {
    let mut seen = BTreeMap::<&str, usize>::new();
    for seed in 1..=12 {
        let mut random = Random(seed * 0x9E37_79B9);
        let mut history = random_history(seed, &mut random);
        let id = history.body.session_ref;
        let uploaded = history.body.last_seq;
        for _ in 0..random.below(3) {
            history.append(S, b"admitted offline");
        }
        let _cloud = history.publish();
        if !history.body.tails.is_empty() {
            *seen.entry("tails").or_default() += 1;
        }
        *seen.entry("trimmed slabs").or_default() += history.dropped;
        let (_empty_dir, empty) = fixture();
        // A computer without any of it, then the writer's own computer while
        // its log loses more and more of the history.
        for (at, loses) in [
            None,
            Some("0".to_owned()),
            Some(format!("seq <= {}", random.below(uploaded))),
            Some(format!("seq <= {uploaded} AND seq % 3 = 0")),
            Some(format!("seq <= {uploaded}")),
            Some("1".to_owned()),
        ]
        .into_iter()
        .enumerate()
        {
            let state = match &loses {
                None => &empty,
                Some(which) => {
                    history.forget_local(which);
                    &history.state
                }
            };
            for _ in 0..12 {
                let stream = [S, T, U, "reserved:none"][random.below(13) as usize / 4];
                let data = history.data.get(stream).map_or(&[][..], |(data, _)| data);
                let from = random.below(data.len() as u64 + 4);
                let limit = match random.below(4) {
                    0 => MAX_CALL_BYTES,
                    1 => random.below(3) as usize,
                    _ => random.below(200) as usize,
                };
                let got = without_message(read_range(state, id, stream, from, limit));
                let context = format!("seed {seed} log {at} {stream} from {from} limit {limit}");
                assert_eq!(
                    got,
                    without_message(read_by_replay(state, id, stream, from, limit)),
                    "{context}"
                );
                let kind = match &got {
                    Ok(reply) => {
                        let from = from as usize;
                        let end = data.len().min(from + limit);
                        // Without the offline appends the stream just ends
                        // earlier; what is returned is right either way.
                        let bytes = crate::hex_decode(reply["bytes"].as_str().unwrap()).unwrap();
                        assert_eq!(bytes, data[from..from + bytes.len()], "{context}");
                        if from + bytes.len() == end && !bytes.is_empty() {
                            "bytes"
                        } else {
                            "short"
                        }
                    }
                    Err(error) => match error["error"].as_str().unwrap() {
                        "below_floor" => "below_floor",
                        "offset_out_of_range" => "offset_out_of_range",
                        "unavailable" => "unavailable",
                        other => panic!("{context}: {other}"),
                    },
                };
                *seen.entry(kind).or_default() += 1;
            }
        }
    }
    println!("compared: {seen:?}");
    for (kind, least) in [
        ("tails", 4),
        ("trimmed slabs", 10),
        ("bytes", 300),
        ("below_floor", 50),
        ("offset_out_of_range", 20),
    ] {
        assert!(seen.get(kind).copied().unwrap_or(0) >= least, "{seen:?}");
    }
}

/// 3.75 MiB in about 80 slabs, plus one tail that is not folded yet.
fn long_history(id: [u8; 16]) -> History {
    let mut history = History::new(
        id,
        FoldLimits {
            tail_byte_budget: 64 * 1024,
            ..FoldLimits::production()
        },
    );
    for at in 0..240u32 {
        let stream = if at % 6 == 5 { T } else { S };
        history.append(stream, &at.to_le_bytes().repeat(4096));
        if at % 8 == 7 {
            history.tail();
            history.fold(3, false);
        }
    }
    history.append(S, b"not folded yet");
    history.tail();
    history.fetched();
    history
}

fn total(fetched: &[(String, usize)]) -> usize {
    fetched.iter().map(|(_, size)| size).sum()
}

#[test]
fn a_page_of_a_long_history_fetches_only_the_slabs_that_cover_it() {
    let history = long_history([0x71; 16]);
    let id = history.body.session_ref;
    let _cloud = history.publish();
    let from = 1_000_000;
    let page = 32 * 1024;
    let expected = &history.data[S].0[from..from + page];

    let (_dir, replayed) = fixture();
    let started = std::time::Instant::now();
    read_by_replay(&replayed, id, S, from as u64, page).unwrap();
    let before = (history.fetched(), started.elapsed());

    let (_dir, state) = fixture();
    let started = std::time::Instant::now();
    let reply = read_range(&state, id, S, from as u64, page).unwrap();
    let after = (history.fetched(), started.elapsed());
    assert_eq!(reply["bytes"], crate::hex_bytes(expected));
    for (way, (fetched, took)) in [("replay", &before), ("range", &after)] {
        println!(
            "one page by {way}: {} requests, {} bytes, {took:?}",
            fetched.len(),
            total(fetched)
        );
    }
    // The commit, its index and the tail, then at most three slabs: a page of
    // two records can touch three, and the other stream adds none.
    assert!(after.0.len() <= 6, "{} requests", after.0.len());
    assert!(total(&after.0) < 5 * 64 * 1024, "{} bytes", total(&after.0));
    assert!(before.0.len() > 80, "the history is long");
}

#[test]
fn reading_a_history_page_after_page_fetches_no_object_twice() {
    let history = long_history([0x72; 16]);
    let id = history.body.session_ref;
    let _cloud = history.publish();
    // Room for a few slabs only, as 64 MiB has for a conversation of gigabytes.
    let cap = 6 * 64 * 1024;
    TEST_READ_CACHE_CAP.set(Some(cap));
    let (_dir, state) = fixture();
    let mut got = Vec::new();
    loop {
        let reply = read_range(&state, id, S, got.len() as u64, 24 * 1024).unwrap();
        let bytes = crate::hex_decode(reply["bytes"].as_str().unwrap()).unwrap();
        if bytes.is_empty() {
            break;
        }
        got.extend(bytes);
    }
    TEST_READ_CACHE_CAP.set(None);
    assert!(got == history.data[S].0, "the pages make up the stream");
    let fetched = history.fetched();
    println!(
        "whole stream in pages: {} requests, {} bytes",
        fetched.len(),
        total(&fetched)
    );
    let mut times = BTreeMap::<&str, usize>::new();
    for (path, _) in &fetched {
        *times.entry(path).or_default() += 1;
    }
    assert!(times.values().all(|times| *times == 1), "{times:?}");
    let kept: u64 = std::fs::read_dir(read_cache_dir(&state.keystore.as_ref().unwrap().data_dir()))
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum();
    assert!(kept <= cap, "the cache keeps {kept} bytes");
}
