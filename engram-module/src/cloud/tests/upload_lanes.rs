//! Publishes against a local edge that keeps connections open and can delay,
//! pace, refuse or drop each upload.

use super::super::cut_off::{CutOffClient, StepAside};
use super::super::upload_lanes::{
    LaneLimit, Pause, PendingUpload, Sent, UploadLanes, UploadPolicy, LANE_RECOVERY_UPLOADS,
    TEST_LANES_LOWERED, TEST_UPLOAD_POLICY, UPLOAD_LANES,
};
use super::*;
use engram_core::backup_source::HEADER_NAME;
use engram_core::cloud::v3::{
    claim::{ClaimHeader, CLAIM_HEADER},
    publish_wire::{Envelope, Reply, Request, Stored},
    session::Hex,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod backup_source;

const PUB_ID: [u8; 16] = [0x5E; 16];
const MANIFEST_ID: [u8; 16] = [0xAA; 16];
const ONE_MINUTE: Duration = Duration::from_secs(60);
const HOUR_MS: u64 = 60 * 60 * 1_000;
const MINTED: (u16, &str) = (200, r#"{"token":"hdr.eyJleHAiOjQxMDI0NDQ4MDB9.sig"}"#);
const CLAIM_EXPIRED: &str = r#"{"code":"claim_expired"}"#;

/// What the edge does with one PUT whose body it has read.
enum PutReply {
    Stored,
    Status(u16, &'static str),
    /// Never answer; wait for the client to give up.
    Silence,
    /// Close the connection without an answer.
    Drop,
}

type OnPut = dyn Fn(&Edge, &Put) -> PutReply + Send + Sync;

#[derive(Clone, Debug)]
struct Put {
    id: String,
    backup_source: Option<String>,
    /// PUTs in flight when this one arrived, itself included.
    in_flight: usize,
}

/// A link that carries `bytes_per_second` in total, shared fairly: every sender
/// queues one small chunk at a time.
struct Link {
    bytes_per_second: u64,
    free_at: Mutex<Instant>,
}

impl Link {
    fn new(bytes_per_second: u64) -> Self {
        Self {
            bytes_per_second,
            free_at: Mutex::new(Instant::now()),
        }
    }

    fn carry(&self, bytes: usize) {
        let done = {
            let mut free_at = self.free_at.lock().unwrap();
            *free_at = (*free_at).max(Instant::now())
                + Duration::from_nanos(bytes as u64 * 1_000_000_000 / self.bytes_per_second);
            *free_at
        };
        std::thread::sleep(done.saturating_duration_since(Instant::now()));
    }
}

/// The time by which this thread's publishes and its edge judge a reservation.
struct Clock(Arc<AtomicU64>);

impl Clock {
    fn start() -> Self {
        let clock = Arc::new(AtomicU64::new(now_ms()));
        TEST_RESERVATION_CLOCK.set(Some(Arc::clone(&clock)));
        Self(clock)
    }
}

impl Drop for Clock {
    fn drop(&mut self) {
        TEST_RESERVATION_CLOCK.set(None);
    }
}

/// The reservation as the Worker keeps it, on an edge that has a clock.
#[derive(Default)]
struct Held {
    until: Option<u64>,
    /// Every expiry asked for, in arrival order.
    asked: Vec<u64>,
    /// Refuse every change to a stored reservation, as an older Worker does.
    no_extensions: bool,
    /// How many more extensions to grant, if there is a limit.
    extensions_left: Option<usize>,
    /// Requests for an extension that get lost on their way here.
    lose_requests: usize,
    /// Store what the next request asks for, but lose the answer.
    lose_answer: bool,
    /// How long the answer to a commit takes.
    commit_takes: Duration,
    /// The newest record of the account's signed history, once another computer
    /// has added one. Requests that name an older record are refused.
    newest_record: Option<[u8; 32]>,
}

#[derive(Default)]
struct Seen {
    clock: Option<Arc<AtomicU64>>,
    held: Mutex<Held>,
    connections: AtomicUsize,
    in_flight: AtomicUsize,
    most_in_flight: AtomicUsize,
    mints: AtomicUsize,
    puts: Mutex<Vec<Put>>,
    stored: Mutex<Vec<String>>,
    /// Claim and commit request bodies, in arrival order.
    publish_bodies: Mutex<Vec<Vec<u8>>>,
    commit_arrived: AtomicBool,
    head: Mutex<Option<([u8; 16], [u8; 32])>>,
}

struct Edge {
    seen: Seen,
    uplink: Option<Link>,
    one_connection: Option<u64>,
    mint_reply: (u16, &'static str),
    on_put: Box<OnPut>,
}

impl Edge {
    fn answering(
        on_put: impl Fn(&Edge, &Put) -> PutReply + Send + Sync + 'static,
    ) -> (Arc<Self>, String) {
        Self::start(None, None, on_put)
    }

    fn start(
        uplink: Option<Link>,
        one_connection: Option<u64>,
        on_put: impl Fn(&Edge, &Put) -> PutReply + Send + Sync + 'static,
    ) -> (Arc<Self>, String) {
        Self::serve(Self {
            seen: Seen::default(),
            uplink,
            one_connection,
            mint_reply: MINTED,
            on_put: Box::new(on_put),
        })
    }

    /// An edge that refuses expired claims and ended reservations.
    fn with_clock(
        clock: &Clock,
        on_put: impl Fn(&Edge, &Put) -> PutReply + Send + Sync + 'static,
    ) -> (Arc<Self>, String) {
        Self::serve(Self {
            seen: Seen {
                clock: Some(Arc::clone(&clock.0)),
                ..Seen::default()
            },
            uplink: None,
            one_connection: None,
            mint_reply: MINTED,
            on_put: Box::new(on_put),
        })
    }

    fn over(&self, end: Option<u64>) -> bool {
        self.seen
            .clock
            .as_ref()
            .is_some_and(|clock| end.is_some_and(|end| end <= clock.load(SeqCst)))
    }

    fn serve(self) -> (Arc<Self>, String) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let edge = Arc::new(self);
        let accepting = Arc::clone(&edge);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                accepting.seen.connections.fetch_add(1, SeqCst);
                let edge = Arc::clone(&accepting);
                std::thread::spawn(move || while edge.answer_one(&stream).is_some() {});
            }
        });
        (edge, url)
    }

    /// Serve one request, or `None` when the connection is finished.
    fn answer_one(&self, stream: &std::net::TcpStream) -> Option<()> {
        let mut reader = BufReader::new(stream);
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).ok()? == 0 {
            return None;
        }
        let mut length = 0;
        let mut claim_end = None;
        let mut backup_source = None;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).ok()?;
            let Some((name, value)) = line.split_once(':') else {
                break;
            };
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap();
            }
            if name.eq_ignore_ascii_case(CLAIM_HEADER) {
                claim_end = ClaimHeader::decode(value.trim())
                    .ok()
                    .map(|claim| claim.expires_at);
            }
            if name.eq_ignore_ascii_case(HEADER_NAME) {
                backup_source = Some(value.trim().to_owned());
            }
        }
        let mut words = request_line.split(' ');
        let (method, path) = (words.next()?, words.next()?);
        let put = method == "PUT";
        let arrived = if put {
            let in_flight = self.seen.in_flight.fetch_add(1, SeqCst) + 1;
            self.seen.most_in_flight.fetch_max(in_flight, SeqCst);
            in_flight
        } else {
            0
        };
        let mut left = InFlight(put.then_some(&self.seen.in_flight));
        let mut body = vec![0; length];
        let connection = self.one_connection.filter(|_| put).map(Link::new);
        for chunk in body.chunks_mut(16 * 1024) {
            reader.read_exact(chunk).ok()?;
            if let Some(uplink) = self.uplink.as_ref().filter(|_| put) {
                uplink.carry(chunk.len());
            }
            if let Some(connection) = &connection {
                connection.carry(chunk.len());
            }
        }
        let (status, reply) = if put {
            let put = Put {
                id: path.trim_start_matches("/o/").to_string(),
                in_flight: arrived,
                backup_source,
            };
            self.seen.puts.lock().unwrap().push(put.clone());
            let reply = if self.over(claim_end) {
                PutReply::Status(409, CLAIM_EXPIRED)
            } else {
                (self.on_put)(self, &put)
            };
            match reply {
                // The upload may have outlasted its claim.
                PutReply::Stored if self.over(claim_end) => {
                    (409, CLAIM_EXPIRED.as_bytes().to_vec())
                }
                PutReply::Stored => {
                    let reply = serde_json::to_vec(&Stored {
                        stored: true,
                        receipt: Hex(*hex_to_array(&put.id).as_ref().unwrap()),
                    })
                    .unwrap();
                    self.seen.stored.lock().unwrap().push(put.id);
                    (200, reply)
                }
                PutReply::Status(status, body) => (status, body.as_bytes().to_vec()),
                PutReply::Drop => return None,
                PutReply::Silence => {
                    let _ = reader.read(&mut [0]);
                    return None;
                }
            }
        } else if path.ends_with("/auth") {
            self.seen.mints.fetch_add(1, SeqCst);
            std::thread::sleep(Duration::from_millis(150));
            (self.mint_reply.0, self.mint_reply.1.as_bytes().to_vec())
        } else if path.ends_with("/state") {
            let head = *self.seen.head.lock().unwrap();
            let head = head.map(|(manifest, hash)| {
                serde_json::json!({"manifest_id": hex(&manifest), "head_hash": hex(&hash)})
            });
            let state = serde_json::json!({ "calling_device_head": head });
            (200, serde_json::to_vec(&state).unwrap())
        } else {
            match self.publish(body)? {
                Ok(reply) => (200, serde_json::to_vec(&reply).unwrap()),
                Err(refusal) => (409, refusal.as_bytes().to_vec()),
            }
        };
        left.leave();
        let mut answer = format!(
            "HTTP/1.1 {status} Answer\r\nContent-Length: {}\r\n\r\n",
            reply.len()
        )
        .into_bytes();
        answer.extend(reply);
        let mut stream = stream;
        stream.write_all(&answer).ok()
    }

    /// Answer a publish request, or `None` to lose the answer.
    fn publish(&self, body: Vec<u8>) -> Option<Result<Reply, &'static str>> {
        if body.starts_with(b"ECP3") {
            self.seen.publish_bodies.lock().unwrap().push(body);
            return Some(Ok(Reply::Staged));
        }
        let envelope: Envelope = serde_json::from_slice(&body).unwrap();
        if !matches!(envelope.request, Request::Reserve { .. }) {
            self.seen.publish_bodies.lock().unwrap().push(body);
        }
        let mut held = self.seen.held.lock().unwrap();
        if held
            .newest_record
            .is_some_and(|newest| newest != envelope.control_head.0)
        {
            return Some(Err(r#"{"code":"head_conflict"}"#));
        }
        Some(Ok(match envelope.request {
            Request::Reserve {
                pub_id, expires_at, ..
            } => {
                held.asked.push(expires_at);
                let changed = held.until.is_some_and(|until| until != expires_at);
                if changed && held.lose_requests > 0 {
                    held.lose_requests -= 1;
                    return None;
                }
                if self.over(held.until)
                    || (changed && (held.no_extensions || held.extensions_left == Some(0)))
                {
                    return Some(Err(r#"{"code":"claim_batch_conflict"}"#));
                }
                if let Some(left) = held.extensions_left.as_mut().filter(|_| changed) {
                    *left -= 1;
                }
                held.until = held.until.max(Some(expires_at));
                if std::mem::take(&mut held.lose_answer) {
                    return None;
                }
                Reply::Reserved { pub_id }
            }
            Request::ClaimBatch {
                batch_seq, claims, ..
            } => Reply::Claimed {
                batch_id: Hex([batch_seq as u8 + 1; 16]),
                expires_at: match &self.seen.clock {
                    Some(_) => held.until.unwrap(),
                    None => now_ms() + 43_200_000,
                },
                receipts: claims.iter().map(|_| Hex([0x32; 16])).collect(),
            },
            Request::CommitBegin(_) => Reply::Staged,
            Request::Commit {
                manifest_id,
                head_hash,
                rank,
                ..
            } => {
                self.seen.commit_arrived.store(true, SeqCst);
                std::thread::sleep(held.commit_takes);
                *self.seen.head.lock().unwrap() = Some((manifest_id.0, head_hash.0));
                Reply::HeadCasCommitted { manifest_id, rank }
            }
        }))
    }

    /// The objects that were stored, which must be `count` different ones.
    fn assert_stored_once(&self, count: usize) {
        let stored = self.seen.stored.lock().unwrap();
        let different: BTreeSet<_> = stored.iter().collect();
        assert_eq!(
            (stored.len(), different.len()),
            (count, count),
            "{stored:?}"
        );
    }

    fn put_ids(&self) -> Vec<String> {
        let puts = self.seen.puts.lock().unwrap();
        puts.iter().map(|put| put.id.clone()).collect()
    }
}

/// Counts a PUT out exactly once, before its reply lets the client send another.
struct InFlight<'a>(Option<&'a AtomicUsize>);

impl InFlight<'_> {
    fn leave(&mut self) {
        if let Some(count) = self.0.take() {
            count.fetch_sub(1, SeqCst);
        }
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.leave();
    }
}

/// A staged publication and the store that tracks it.
struct Publication {
    directory: std::path::PathBuf,
    store: engram_store::EngramStore,
}

impl Publication {
    /// Stage one object of each size, plus the manifest.
    fn staged(name: &str, sizes: &[usize]) -> (crate::session::TestDirectory, Self) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "engram-upload-lanes-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, SeqCst)
        ));
        std::fs::create_dir_all(directory.join("staging")).unwrap();
        let mut index = Vec::new();
        for (n, size) in sizes.iter().enumerate() {
            let mut wire = vec![n as u8; *size];
            wire[..8].copy_from_slice(&(n as u64).to_be_bytes());
            std::fs::write(directory.join("staging").join(object_id(n)), &wire).unwrap();
            index.push((*size as u64, *blake3::hash(&wire).as_bytes()));
        }
        std::fs::write(directory.join("staging").join(hex(&MANIFEST_ID)), b"root").unwrap();
        std::fs::write(
            directory.join("claims.json"),
            serde_json::to_vec(&index).unwrap(),
        )
        .unwrap();
        (
            crate::session::TestDirectory(directory.clone()),
            Self::open(directory),
        )
    }

    fn open(directory: std::path::PathBuf) -> Self {
        use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
        let store = engram_store::EngramStore::open(&StorageDescriptor {
            module_id: "upload-lanes".into(),
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: directory.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        Self { directory, store }
    }

    /// Publish with `lanes`, whose uploads may take `timeout` when alone.
    fn publish(
        &self,
        url: &str,
        lanes: usize,
        timeout: Duration,
    ) -> Result<serde_json::Value, CloudError> {
        self.publish_with_history(url, lanes, timeout, None, None)
    }

    /// `newest_record` reads the account's signed history again.
    fn publish_with_history(
        &self,
        url: &str,
        lanes: usize,
        timeout: Duration,
        newest_record: Option<&dyn Fn() -> Result<Option<[u8; 32]>, CloudError>>,
        step_aside: Option<StepAside<'_>>,
    ) -> Result<serde_json::Value, CloudError> {
        let index: Vec<(u64, [u8; 32])> =
            serde_json::from_slice(&std::fs::read(self.directory.join("claims.json")).unwrap())
                .unwrap();
        let closure: Vec<_> = index
            .into_iter()
            .enumerate()
            .map(|(n, (wire_len, wire_b3))| client_ops::PublishClaim {
                object_id: hex_to_array(&object_id(n)).unwrap(),
                object_type: engram_core::envelope::ObjectType::Slab as u8,
                wire_len,
                wire_b3,
            })
            .collect();
        let declaration = client_ops::PublicationDeclaration {
            entries: vec![client_ops::PublicationEntry {
                entry_pseudonym: [0xEE; 16],
                disposition: client_ops::PublicationDisposition::Captured,
                object_count: closure.len() as u64,
            }],
            support: closure
                .iter()
                .map(|claim| client_ops::PublicationSupport {
                    entry_pseudonym: [0xEE; 16],
                    object_id: claim.object_id,
                })
                .collect(),
            closure,
        };
        TEST_UPLOAD_POLICY.set(Some(UploadPolicy {
            lanes,
            one_lane_timeout: timeout,
        }));
        let result = publish_blocking(
            &CloudTarget::new(url.into(), "unused".into(), None),
            PublishArgs {
                size_bytes: None,
                account_id: [1; 16],
                journal_cursor: (0, [0; 16]),
                commit_hash: [0xC0; 32],
                control_head: [0xC1; 32],
                device_pseudonym: [2; 16],
                pub_id: PUB_ID,
                rank: 1,
                declaration: &declaration,
                reused_object_ids: &[],
                store: &self.store,
                staging_dir: self.directory.join("staging"),
                expected_head: None,
                head_checked_before_attempt: false,
                new_head: WireRefOwned {
                    object_id: MANIFEST_ID,
                },
                authenticate_manifest: &|_| Ok(()),
                test_expire_after_reserve: false,
                test_lapse_stored_reservation: false,
                test_stop_after_first_upload: false,
                progress: None,
                activity: None,
                refresh_control_head: newest_record,
                step_aside,
            },
        );
        TEST_UPLOAD_POLICY.set(None);
        result.map(|(response, _)| response)
    }

    fn receipts(&self) -> BTreeSet<String> {
        let receipts = self.store.publication_upload_receipts(PUB_ID).unwrap();
        receipts.keys().map(|id| hex(id)).collect()
    }
}

fn object_id(n: usize) -> String {
    hex(&(n as u128 + 1).to_be_bytes())
}

fn number(id: &str) -> usize {
    (u128::from_str_radix(id, 16).unwrap() - 1) as usize
}

#[test]
fn eight_uploads_run_at_once_on_reused_connections() {
    let (edge, url) = Edge::answering(|_, _| {
        std::thread::sleep(Duration::from_millis(40));
        PutReply::Stored
    });
    let (_directory, publication) = Publication::staged("bound", &[2_000; 159]);
    let response = publication.publish(&url, UPLOAD_LANES, ONE_MINUTE).unwrap();
    assert_eq!(response["transferredObjects"], 160);
    assert_eq!(edge.seen.puts.lock().unwrap().len(), 160);
    assert_eq!(edge.seen.most_in_flight.load(SeqCst), UPLOAD_LANES);
    // Every lane keeps its connection. The claim and commit requests may add
    // one more, because an idle connection returns to the pool a moment after
    // its reply is read.
    let connections = edge.seen.connections.load(SeqCst);
    assert!(
        connections <= 2 * UPLOAD_LANES,
        "{connections} connections carried 160 uploads"
    );
}

#[test]
fn an_upload_of_six_days_sends_every_object_once() {
    let clock = Clock::start();
    let started = clock.0.load(SeqCst);
    let time = Arc::clone(&clock.0);
    let (edge, url) = Edge::with_clock(&clock, move |_, _| {
        time.fetch_add(18 * HOUR_MS, SeqCst);
        PutReply::Stored
    });
    let (_directory, publication) = Publication::staged("six-days", &[2_000; 8]);
    let response = publication.publish(&url, 1, ONE_MINUTE).unwrap();
    assert!(clock.0.load(SeqCst) - started >= 3 * 48 * HOUR_MS);
    assert_eq!(response["transferredObjects"], 9);
    assert_eq!(edge.put_ids().len(), 9);
    edge.assert_stored_once(9);
    let held = edge.seen.held.lock().unwrap();
    assert_eq!(
        held.asked.len(),
        9,
        "the first request and eight extensions"
    );
    let stored = publication.store.publication_reservation(PUB_ID).unwrap();
    assert_eq!(stored.map(|row| row.expires_at), held.until);
}

#[test]
fn an_upload_is_extended_after_another_computer_changed_the_account() {
    let clock = Clock::start();
    let time = Arc::clone(&clock.0);
    let (edge, url) = Edge::with_clock(&clock, move |edge, _| {
        time.fetch_add(9 * HOUR_MS, SeqCst);
        edge.seen.held.lock().unwrap().newest_record = Some([0xC2; 32]);
        PutReply::Stored
    });
    let (_directory, publication) = Publication::staged("changed-account", &[2_000; 8]);
    let reads = AtomicUsize::new(0);
    let newest_record = || {
        reads.fetch_add(1, SeqCst);
        Ok(Some([0xC2; 32]))
    };
    publication
        .publish_with_history(&url, 1, ONE_MINUTE, Some(&newest_record), None)
        .unwrap();
    edge.assert_stored_once(9);
    assert_eq!(reads.load(SeqCst), 1);
}

/// Upload `hours` objects, each of which takes an hour of the simulated time.
/// So an extension is asked for exactly when it is due, which gains the least.
fn upload_for(
    hours: usize,
    name: &str,
    held: Held,
) -> (Arc<Edge>, Result<serde_json::Value, CloudError>) {
    let clock = Clock::start();
    let time = Arc::clone(&clock.0);
    let (edge, url) = Edge::with_clock(&clock, move |_, _| {
        time.fetch_add(HOUR_MS, SeqCst);
        PutReply::Stored
    });
    *edge.seen.held.lock().unwrap() = held;
    // The manifest is one of the objects.
    let (_directory, publication) = Publication::staged(name, &vec![2_000; hours - 1]);
    let result = publication.publish(&url, 1, ONE_MINUTE);
    (edge, result)
}

/// The estimate for the most objects that one publication may upload, in hours.
fn largest_estimate_hours(factor: u64) -> usize {
    use engram_core::cloud::v3::publish_wire::{MAX_CLOSURE, MAX_PAGES};
    (publication_replay_required_ms(MAX_CLOSURE, MAX_PAGES) * factor).div_ceil(HOUR_MS) as usize
}

fn assert_never_committed(edge: &Edge, result: Result<serde_json::Value, CloudError>) {
    result.unwrap_err();
    assert!(!edge.seen.commit_arrived.load(SeqCst));
    assert!(edge.seen.head.lock().unwrap().is_none());
}

#[test]
fn three_renewals_carry_the_largest_upload_through_twice_its_estimate() {
    let hours = largest_estimate_hours(2);
    assert_eq!(hours, 65);
    let three = || Held {
        extensions_left: Some(3),
        ..Held::default()
    };
    let (edge, result) = upload_for(hours, "three-renewals", three());
    assert_eq!(result.unwrap()["transferredObjects"], hours);
    edge.assert_stored_once(hours);
    let held = edge.seen.held.lock().unwrap();
    assert_eq!(held.extensions_left, Some(0));
    let gains: Vec<_> = held
        .asked
        .windows(2)
        .map(|ends| ends[1] - ends[0])
        .collect();
    assert_eq!(gains, [6 * HOUR_MS; 4], "the fourth was refused");
    drop(held);

    // A request that never arrives is repeated, and the upload still finishes.
    let (edge, result) = upload_for(
        hours,
        "lost-renewal",
        Held {
            lose_requests: 1,
            ..three()
        },
    );
    assert_eq!(result.unwrap()["transferredObjects"], hours);
    edge.assert_stored_once(hours);
}

#[test]
fn an_upload_that_outlasts_its_renewals_is_never_reported_as_done() {
    let hours = largest_estimate_hours(2);
    let two = Held {
        extensions_left: Some(2),
        ..Held::default()
    };
    let (edge, result) = upload_for(hours, "two-renewals", two);
    assert_never_committed(&edge, result);
    // Two reservations' gains end at 59 h 50 min, during the 60th upload.
    edge.assert_stored_once(59);

    let unreachable = Held {
        lose_requests: usize::MAX,
        ..Held::default()
    };
    let (edge, result) = upload_for(hours, "no-renewal", unreachable);
    assert_never_committed(&edge, result);
    // The first reservation ends at 47 h 50 min, during the 48th upload.
    edge.assert_stored_once(47);
}

#[test]
fn the_largest_upload_needs_no_renewal_at_its_estimated_speed() {
    let hours = largest_estimate_hours(1);
    assert_eq!(hours, 33);
    let older_worker = Held {
        no_extensions: true,
        ..Held::default()
    };
    let (edge, result) = upload_for(hours, "estimated-speed", older_worker);
    assert_eq!(result.unwrap()["transferredObjects"], hours);
    edge.assert_stored_once(hours);
}

/// An upload of nine objects that stopped after three. Returns the switch that
/// lets the edge accept the others.
fn interrupted(name: &str, clock: &Clock) -> Interrupted {
    let accept = Arc::new(AtomicBool::new(false));
    let accepting = Arc::clone(&accept);
    let (edge, url) = Edge::with_clock(clock, move |edge, _| {
        if accepting.load(SeqCst) || edge.seen.stored.lock().unwrap().len() < 3 {
            PutReply::Stored
        } else {
            PutReply::Status(400, r#"{"code":"invalid_request"}"#)
        }
    });
    let (directory, publication) = Publication::staged(name, &[2_000; 8]);
    publication.publish(&url, 1, ONE_MINUTE).unwrap_err();
    assert_eq!(publication.receipts().len(), 3);
    let end = edge.seen.held.lock().unwrap().until.unwrap();
    Interrupted {
        edge,
        url,
        accept,
        end,
        publication,
        _directory: directory,
    }
}

struct Interrupted {
    edge: Arc<Edge>,
    url: String,
    accept: Arc<AtomicBool>,
    end: u64,
    publication: Publication,
    _directory: crate::session::TestDirectory,
}

impl Interrupted {
    fn resume(&self) -> Result<serde_json::Value, CloudError> {
        self.publication.publish(&self.url, 1, ONE_MINUTE)
    }

    fn finish(&self) {
        self.accept.store(true, SeqCst);
        let response = self.resume().unwrap();
        assert_eq!(response["resumedObjects"], 3);
        self.edge.assert_stored_once(9);
    }
}

#[test]
fn a_resumed_upload_asks_for_more_time_before_it_judges_what_is_left() {
    let clock = Clock::start();
    let upload = interrupted("little-left", &clock);
    // Less than the rest of any upload is expected to take.
    clock.0.store(upload.end - 20 * 60 * 1_000, SeqCst);
    upload.finish();
}

#[test]
fn a_lost_answer_to_an_extension_costs_no_uploaded_object() {
    let clock = Clock::start();
    let upload = interrupted("lost-answer", &clock);
    let lose_answer = || upload.edge.seen.held.lock().unwrap().lose_answer = true;
    clock.0.fetch_add(7 * HOUR_MS, SeqCst);
    lose_answer();
    upload.resume().unwrap_err();
    let stored = upload.publication.store.publication_reservation(PUB_ID);
    assert_eq!(stored.unwrap().unwrap().expires_at, upload.end);

    // The end stored here has passed, but the cloud holds a later one. While
    // that isn't known, nothing is given up.
    clock.0.store(upload.end + HOUR_MS, SeqCst);
    lose_answer();
    let error = upload.resume().unwrap_err();
    assert!(!matches!(error, CloudError::PublishRefusal(_)), "{error:?}");
    upload.finish();
}

#[test]
fn an_older_worker_is_asked_once_and_changes_nothing() {
    let clock = Clock::start();
    let time = Arc::clone(&clock.0);
    let (edge, url) = Edge::with_clock(&clock, move |_, _| {
        time.fetch_add(9 * HOUR_MS, SeqCst);
        PutReply::Stored
    });
    edge.seen.held.lock().unwrap().no_extensions = true;
    let (_directory, publication) = Publication::staged("older-worker", &[2_000; 4]);
    publication.publish(&url, 1, ONE_MINUTE).unwrap();
    edge.assert_stored_once(5);
    assert_eq!(edge.seen.held.lock().unwrap().asked.len(), 2);

    let upload = interrupted("older-worker-resumed", &clock);
    upload.edge.seen.held.lock().unwrap().no_extensions = true;
    clock.0.store(upload.end - 20 * 60 * 1_000, SeqCst);
    let error = upload.resume().unwrap_err();
    assert!(
        matches!(&error, CloudError::PublishRefusal(refusal)
            if refusal.kind == PublishRefusalKind::ReservationExpired),
        "{error:?}"
    );
}

#[test]
fn the_declaration_is_the_same_bytes_with_one_lane_and_with_eight() {
    let bodies = [1, UPLOAD_LANES].map(|lanes| {
        // The first object of every eight is answered last.
        let (edge, url) = Edge::answering(|_, put| {
            let place = number(&put.id) as u64 % 8;
            std::thread::sleep(Duration::from_millis(2 * (8 - place)));
            PutReply::Stored
        });
        let (_directory, publication) = Publication::staged("order", &[300; 100]);
        publication.publish(&url, lanes, ONE_MINUTE).unwrap();
        let in_order = edge.seen.stored.lock().unwrap().is_sorted();
        assert_eq!(in_order, lanes == 1, "eight lanes must finish out of order");
        let bodies = edge.seen.publish_bodies.lock().unwrap().clone();
        bodies
    });
    assert!(
        bodies[0].len() >= 4,
        "a claim, a begin, a page and a commit"
    );
    assert!(bodies[0] == bodies[1], "lane count changed a request body");
}

const CRASH_DIRECTORY: &str = "ENGRAM_TEST_UPLOAD_CRASH_DIR";
const CRASH_URL: &str = "ENGRAM_TEST_UPLOAD_CRASH_URL";

/// The process that `a_crash_with_uploads_in_flight_...` kills. Does nothing
/// in an ordinary test run.
#[test]
fn crash_child_publishes_until_killed() {
    let Some(directory) = std::env::var_os(CRASH_DIRECTORY) else {
        return;
    };
    let url = std::env::var(CRASH_URL).unwrap();
    let result = Publication::open(directory.into()).publish(&url, UPLOAD_LANES, ONE_MINUTE);
    panic!("the publish must be killed, not finish: {result:?}");
}

#[test]
fn a_crash_with_uploads_in_flight_resends_only_objects_without_receipts() {
    const CONFIRMED: usize = 20;
    let killed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let revived = Arc::clone(&killed);
    let (edge, url) = Edge::answering(move |edge, _| {
        if revived.load(SeqCst) || edge.seen.puts.lock().unwrap().len() <= CONFIRMED {
            PutReply::Stored
        } else {
            PutReply::Silence
        }
    });
    let (_directory, publication) = Publication::staged("crash", &[500; 63]);
    let directory = publication.directory.clone();
    drop(publication);

    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "cloud::tests::upload_lanes::crash_child_publishes_until_killed",
            "--exact",
        ])
        .env(CRASH_DIRECTORY, &directory)
        .env(CRASH_URL, &url)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + ONE_MINUTE;
    while edge.seen.puts.lock().unwrap().len() < CONFIRMED + UPLOAD_LANES {
        assert!(child.try_wait().unwrap().is_none(), "the publish ended");
        assert!(Instant::now() < deadline, "the uploads never got in flight");
        std::thread::sleep(Duration::from_millis(5));
    }
    child.kill().unwrap();
    child.wait().unwrap();

    let publication = Publication::open(directory);
    let confirmed: BTreeSet<_> = edge.seen.stored.lock().unwrap().iter().cloned().collect();
    assert_eq!(confirmed.len(), CONFIRMED);
    assert_eq!(
        publication.receipts(),
        confirmed,
        "only the uploads in flight may lack a receipt"
    );
    edge.seen.puts.lock().unwrap().clear();
    killed.store(true, SeqCst);
    let response = publication.publish(&url, UPLOAD_LANES, ONE_MINUTE).unwrap();
    let resent = edge.put_ids();
    assert_eq!(resent.len(), 64 - CONFIRMED);
    assert!(resent.iter().all(|id| !confirmed.contains(id)));
    assert_eq!(response["resumedObjects"], CONFIRMED);
    assert_eq!(response["transferredObjects"], 64 - CONFIRMED);
}

#[test]
fn a_refusal_among_successes_records_them_and_outranks_a_lost_connection() {
    // Object 0 runs out of retries while object 1's refusal is still on its
    // way, so the refusal is the later of the two failures.
    let (edge, url) = Edge::answering(|_, put| match number(&put.id) {
        0 => PutReply::Status(500, "Error: Network connection lost."),
        1 => {
            std::thread::sleep(Duration::from_millis(1_500));
            PutReply::Status(409, r#"{"code":"object_being_deleted"}"#)
        }
        _ => {
            std::thread::sleep(Duration::from_millis(100));
            PutReply::Stored
        }
    });
    let (_directory, publication) = Publication::staged("refusal", &[400; 300]);
    let error = publication
        .publish(&url, UPLOAD_LANES, ONE_MINUTE)
        .unwrap_err();
    let CloudError::PublishRefusal(refusal) = &error else {
        panic!("expected the refusal, got {error:?}");
    };
    assert_eq!(refusal.kind, PublishRefusalKind::StaleObjectId);
    assert_eq!(
        refusal.candidate_object_ids,
        vec![hex_to_array(&object_id(1)).unwrap()]
    );
    let stored: BTreeSet<_> = edge.seen.stored.lock().unwrap().iter().cloned().collect();
    assert!(stored.len() >= 6, "the uploads beside the failures finish");
    assert_eq!(publication.receipts(), stored);
    assert!(
        stored.len() < 100,
        "no new work after a failure: {} stored",
        stored.len()
    );
    let batches = publication.store.publication_uploaded_claim_batches(PUB_ID);
    assert!(batches.unwrap().is_empty());
}

#[test]
fn a_staged_object_that_no_longer_matches_its_claim_is_refused_unsent() {
    let (edge, url) = Edge::answering(|_, _| PutReply::Stored);
    let (_directory, publication) = Publication::staged("mismatch", &[400; 30]);
    let staged = publication.directory.join("staging").join(object_id(4));
    std::fs::write(staged, vec![9; 400]).unwrap();
    let error = publication
        .publish(&url, UPLOAD_LANES, ONE_MINUTE)
        .unwrap_err();
    assert!(
        matches!(&error, CloudError::Http(detail) if detail == "staged object differs from claim"),
        "{error:?}"
    );
    assert!(!edge.put_ids().contains(&object_id(4)));
}

#[test]
fn lanes_sharing_a_slow_uplink_do_not_time_out() {
    // Alone, each object takes 300 ms of its 1,000 ms. Eight at once take
    // 2,400 ms, which must not be mistaken for a lost connection.
    let (edge, url) = Edge::start(Some(Link::new(1_000_000)), None, |_, _| PutReply::Stored);
    let (_directory, publication) = Publication::staged("slow", &[300_000; 16]);
    let started = Instant::now();
    let response = publication
        .publish(&url, UPLOAD_LANES, Duration::from_millis(1_000))
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(4_800));
    assert_eq!(edge.seen.most_in_flight.load(SeqCst), UPLOAD_LANES);
    assert_eq!(response["objectUploadRetries"], 0);
    assert_eq!(edge.seen.puts.lock().unwrap().len(), 17);
}

#[test]
fn uploads_that_time_out_together_fall_back_to_one_lane() {
    // This uplink completes an upload only while nothing else shares it.
    let (edge, url) = Edge::answering(|_, put| {
        if put.in_flight > 1 {
            return PutReply::Silence;
        }
        std::thread::sleep(Duration::from_millis(20));
        PutReply::Stored
    });
    let (_directory, publication) = Publication::staged("fallback", &[400; 40]);
    let response = publication
        .publish(&url, UPLOAD_LANES, Duration::from_millis(400))
        .unwrap();
    assert_eq!(edge.seen.most_in_flight.load(SeqCst), UPLOAD_LANES);
    let puts = edge.seen.puts.lock().unwrap();
    let last = &puts[puts.len() - 30..];
    assert!(last.iter().all(|put| put.in_flight == 1), "{puts:?}");
    // Eight, four and two uploads can time out before one lane is left. Allow
    // a few more for a retry that arrives before the server has noticed that
    // the attempt before it was abandoned.
    let retries = response["objectUploadRetries"].as_u64().unwrap();
    assert!((1..=18).contains(&retries), "{retries} retries: {puts:?}");
    let stored: BTreeSet<_> = edge.seen.stored.lock().unwrap().iter().cloned().collect();
    assert_eq!(stored.len(), 41);
}

#[test]
fn clean_uploads_give_lost_lanes_back_one_at_a_time() {
    let store = |limit: &mut LaneLimit, uploads: u32| {
        for _ in 0..uploads {
            limit.stored(true);
            if limit.may_rise() {
                limit.rise();
            }
        }
        limit.current()
    };
    let mut limit = LaneLimit::new(UPLOAD_LANES);
    // Eight uploads that fail together halve the limit once.
    for _ in 0..8 {
        limit.lost(8);
    }
    assert_eq!(limit.current(), 4);
    assert_eq!(store(&mut limit, LANE_RECOVERY_UPLOADS - 1), 4);
    assert_eq!(store(&mut limit, 1), 5);
    // An upload that needed a transport retry starts the count again.
    assert_eq!(store(&mut limit, LANE_RECOVERY_UPLOADS - 1), 5);
    limit.stored(false);
    assert_eq!(store(&mut limit, LANE_RECOVERY_UPLOADS - 1), 5);
    // So does another loss, which halves the raised limit.
    limit.lost(5);
    assert_eq!(limit.current(), 2);
    assert_eq!(store(&mut limit, LANE_RECOVERY_UPLOADS - 1), 2);
    assert_eq!(store(&mut limit, 1), 3);
    assert_eq!(store(&mut limit, 5 * LANE_RECOVERY_UPLOADS), UPLOAD_LANES);
    assert_eq!(
        store(&mut limit, 2 * LANE_RECOVERY_UPLOADS),
        UPLOAD_LANES,
        "never more lanes than the publish started with"
    );
}

#[test]
fn a_publish_regains_its_lanes_after_stray_lost_connections() {
    // Object 0 loses its connection three times, which leaves one lane. Seven
    // hundred clean uploads then bring back all eight.
    let recovered = 7 * LANE_RECOVERY_UPLOADS as usize;
    let (edge, url) = Edge::answering(move |edge, put| {
        let puts = edge.seen.puts.lock().unwrap().clone();
        let attempts = puts.iter().filter(|seen| seen.id == put.id).count();
        if number(&put.id) == 0 && attempts <= 3 {
            return PutReply::Drop;
        }
        // Hold eight requests near the end until all have arrived. A fixed delay
        // can expire before a slow runner schedules the remaining lanes.
        let last_data_attempt = recovered + 200 + 3;
        if puts.len() > last_data_attempt - UPLOAD_LANES {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while edge.seen.puts.lock().unwrap().len() < last_data_attempt
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(5));
            }
        } else {
            std::thread::sleep(Duration::from_millis(1));
        }
        PutReply::Stored
    });
    let (_directory, publication) = Publication::staged("recovery", &vec![100; recovered + 200]);
    let response = publication.publish(&url, UPLOAD_LANES, ONE_MINUTE).unwrap();
    assert_eq!(response["objectUploadRetries"], 3);
    let puts = edge.seen.puts.lock().unwrap();
    let most = |range: &[Put]| range.iter().map(|put| put.in_flight).max().unwrap();
    let mut first_object = puts.iter().enumerate().filter(|(_, p)| number(&p.id) == 0);
    let last_drop = first_object.nth(2).unwrap().0;
    let after_drop = &puts[last_drop + UPLOAD_LANES..];
    assert_eq!(
        most(&after_drop[..80]),
        1,
        "one lane until a hundred succeed"
    );
    assert_eq!(most(&after_drop[after_drop.len() - 80..]), UPLOAD_LANES);
}

/// Eight lanes that wait for two places would use up their own time limits.
#[test]
fn a_priority_refused_during_a_backup_leaves_two_lanes_for_its_rest() {
    let (_edge, url) = Edge::answering(|_, _| PutReply::Stored);
    let target = CloudTarget::new(url, "unused".into(), None);
    *target.mint_creds.lock().unwrap() = Some(credentials_at_head([3; 32]));
    let wire = CutOffClient::new().unwrap();
    with_one_object_per_lane(&target, &wire, |lanes, objects| {
        lanes
            .send(&objects[..1], |_| Ok(()), Pause::default)
            .unwrap();
        assert_eq!(lanes.most_at_once(), UPLOAD_LANES);
        wire.refuse_priority_for_test();
        lanes
            .send(&objects[1..], |_| Ok(()), Pause::default)
            .unwrap();
        assert_eq!(lanes.most_at_once(), 2);
    });
}

/// Send one small object per lane through `UploadLanes` alone.
fn send_one_object_per_lane(target: &CloudTarget) -> (usize, Result<(), CloudError>) {
    let (confirmed, sent) = send_one_object_per_lane_until(target, Pause::default);
    (
        confirmed,
        sent.map(|sent| assert_eq!(sent, Sent::Everything)),
    )
}

/// Send one small object per lane, and ask `pause` whether to go on.
fn send_one_object_per_lane_until(
    target: &CloudTarget,
    pause: impl FnMut() -> Pause,
) -> (usize, Result<Sent, CloudError>) {
    let mut confirmed = 0;
    let wire = CutOffClient::new().unwrap();
    let result = with_one_object_per_lane(target, &wire, |lanes, objects| {
        lanes.send(
            objects,
            |_| {
                confirmed += 1;
                Ok(())
            },
            pause,
        )
    });
    (confirmed, result)
}

fn with_one_object_per_lane<T>(
    target: &CloudTarget,
    wire: &CutOffClient,
    test: impl FnOnce(&mut UploadLanes<'_>, &[PendingUpload<'_>]) -> T,
) -> T {
    let (directory, publication) = Publication::staged("mint", &[100; UPLOAD_LANES]);
    let claims: Vec<_> = (0..UPLOAD_LANES)
        .map(|n| {
            let staged = publication.directory.join("staging").join(object_id(n));
            client_ops::PublishClaim {
                object_id: hex_to_array(&object_id(n)).unwrap(),
                object_type: engram_core::envelope::ObjectType::Slab as u8,
                wire_len: 100,
                wire_b3: *blake3::hash(&std::fs::read(staged).unwrap()).as_bytes(),
            }
        })
        .collect();
    let pending: Vec<_> = claims
        .iter()
        .map(|claim| PendingUpload {
            claim,
            claim_header: "claim".into(),
            claim_expires_at: now_ms() + 3_600_000,
        })
        .collect();
    let staging = directory.0.join("staging");
    let mut lanes = UploadLanes::new(
        target,
        wire,
        &staging,
        (MANIFEST_ID, Bytes::new()),
        UploadPolicy::current(),
    );
    test(&mut lanes, &pending)
}

/// A moment so long ago that an upload asked to stop then has used up its time.
fn long_ago() -> Instant {
    Instant::now().checked_sub(ONE_MINUTE).unwrap()
}

/// As far as is known, a cut-off object isn't stored. If its batch counted as
/// finished, the backup would name an object that may not be in the cloud.
#[test]
fn a_batch_with_a_cut_off_upload_is_not_finished() {
    let (edge, url) = Edge::answering(|_, _| PutReply::Silence);
    let target = CloudTarget::new(url, "unused".into(), None);
    *target.mint_creds.lock().unwrap() = Some(credentials_at_head([3; 32]));
    let (confirmed, sent) = send_one_object_per_lane_until(&target, || Pause {
        now: false,
        stop_since: (edge.seen.in_flight.load(SeqCst) > 0).then(long_ago),
    });
    assert_eq!((confirmed, sent.unwrap()), (0, Sent::Paused));
}

/// The answer to the commit decides whether the backup is in the cloud, so a
/// pause waits for it.
#[test]
fn a_pause_does_not_cut_off_the_commit() {
    let (edge, url) = Edge::answering(|_, _| PutReply::Stored);
    edge.seen.held.lock().unwrap().commit_takes = Duration::from_secs(1);
    let (_directory, publication) = Publication::staged("commit", &[100; 3]);
    let paused = || edge.seen.commit_arrived.load(SeqCst).then(long_ago);
    publication
        .publish_with_history(&url, UPLOAD_LANES, ONE_MINUTE, None, Some(&paused))
        .unwrap();
    assert!(paused().is_some());
}

#[test]
fn eight_lanes_without_a_token_mint_one_between_them() {
    let (edge, url) = Edge::answering(|_, _| PutReply::Stored);
    let target = CloudTarget::new(url, "unused".into(), None);
    *target.mint_creds.lock().unwrap() = Some(credentials_at_head([3; 32]));
    let (confirmed, result) = send_one_object_per_lane(&target);
    result.unwrap();
    assert_eq!(confirmed, UPLOAD_LANES);
    assert_eq!(edge.seen.mints.load(SeqCst), 1);
}

#[test]
fn the_lanes_of_a_backup_give_way_as_the_backup_does() {
    let (_edge, url) = Edge::answering(|_, _| PutReply::Stored);
    let send = || {
        let target = CloudTarget::new(url.clone(), "unused".into(), None);
        *target.mint_creds.lock().unwrap() = Some(credentials_at_head([3; 32]));
        let lowered = Arc::new(Mutex::new(Vec::new()));
        TEST_LANES_LOWERED.set(Some(Arc::clone(&lowered)));
        send_one_object_per_lane(&target).1.unwrap();
        TEST_LANES_LOWERED.set(None);
        let lowered = lowered.lock().unwrap().clone();
        lowered
    };
    assert_eq!(crate::backup_thread::run(send), [true; UPLOAD_LANES]);
    assert_eq!(send(), [false; UPLOAD_LANES]);
}

#[test]
fn eight_lanes_share_a_refused_mint() {
    let (edge, url) = Edge {
        seen: Seen::default(),
        uplink: None,
        one_connection: None,
        mint_reply: (403, r#"{"code":"device_not_enrolled"}"#),
        on_put: Box::new(|_, _| PutReply::Stored),
    }
    .serve();
    let target = CloudTarget::new(url, "unused".into(), None);
    *target.mint_creds.lock().unwrap() = Some(credentials_at_head([3; 32]));
    let (confirmed, result) = send_one_object_per_lane(&target);
    assert!(
        matches!(&result, Err(error) if error.is_device_not_enrolled_refusal()),
        "{result:?}"
    );
    assert_eq!(confirmed, 0);
    // A lane that waited for the refused mint may start one more before the
    // coordinator hears of the refusal.
    let mints = edge.seen.mints.load(SeqCst);
    assert!(mints <= 2, "{mints} mints");
}

#[test]
fn a_late_refusal_of_an_older_bearer_keeps_the_token_that_replaced_it() {
    let target = CloudTarget::new("http://unused".into(), "unused".into(), None);
    *target.worker_tokens.token.lock().unwrap() = Some(TokenState {
        token: "new".into(),
        exp_unix: u64::MAX,
        credentials: credentials_at_head([3; 32]),
    });
    target.discard_stale_bearer(401, "expired", "old");
    assert!(target.worker_tokens.token.lock().unwrap().is_some());
    target.discard_stale_bearer(401, "expired", "new");
    assert!(target.worker_tokens.token.lock().unwrap().is_none());
}

/// Time a publish shaped like a production night: 2,000 objects averaging
/// 600 KB, 280 ms in the Worker and 150 ms of network round trip per request,
/// 17 MB/s per connection and 35 MB/s in total. One lane takes a quarter of an
/// hour, so this runs only by name, with the lane count in
/// `ENGRAM_MEASURE_UPLOAD_LANES`.
#[test]
#[ignore = "measurement: takes up to 17 minutes with one lane"]
fn measure_a_realistic_publish() {
    let lanes: usize = std::env::var("ENGRAM_MEASURE_UPLOAD_LANES")
        .expect("name the lane count")
        .parse()
        .unwrap();
    let sizes: Vec<usize> = (0..2_000)
        .map(|n| 100_000 + (n * 7 % 11) * 100_000)
        .collect();
    let (edge, url) = Edge::start(Some(Link::new(35_000_000)), Some(17_000_000), |_, _| {
        std::thread::sleep(Duration::from_millis(280 + 150));
        PutReply::Stored
    });
    let (_directory, publication) = Publication::staged("measure", &sizes);
    let started = Instant::now();
    let response = publication
        .publish(&url, lanes, Duration::from_secs(120))
        .unwrap();
    let elapsed = started.elapsed();
    let bytes = response["transferredBytes"].as_u64().unwrap();
    eprintln!(
        "measured lanes={lanes} objects={} bytes={bytes} elapsed_s={:.1} ms_per_object={:.1} mb_per_s={:.1} connections={} most_in_flight={} retries={}",
        response["transferredObjects"],
        elapsed.as_secs_f64(),
        elapsed.as_secs_f64() * 1_000.0 / 2_001.0,
        bytes as f64 / 1e6 / elapsed.as_secs_f64(),
        edge.seen.connections.load(SeqCst),
        edge.seen.most_in_flight.load(SeqCst),
        response["objectUploadRetries"],
    );
}

#[test]
fn an_upload_timeout_covers_its_share_of_the_uplink_and_ends_before_the_claim() {
    use super::super::upload_lanes::upload_timeout;
    let one = Duration::from_secs(120);
    let cases: BTreeMap<(usize, u64), u64> = BTreeMap::from([
        ((1, 43_200_000), 120),
        ((8, 43_200_000), 960),
        // Ten minutes of claim left: stop a minute before it ends.
        ((8, 600_000), 540),
        // The least the claim check admits still allows one lane's timeout.
        ((8, EDGE_UPLOAD_ADMISSION_MARGIN_MS), 120),
    ]);
    for ((sharing, claim_left_ms), seconds) in cases {
        assert_eq!(
            upload_timeout(one, sharing, claim_left_ms),
            Duration::from_secs(seconds),
            "{sharing} uploads, {claim_left_ms} ms left"
        );
    }
}
