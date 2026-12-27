use super::*;
use crate::hub_cut_jobs::{
    source_status,
    tests::{append, append_to, lifecycle::call, seal, setup, FixtureHub, A, ID, SESSION},
    Driver,
};
use engram_core::cloud::session_lease::LEASE_TTL_MS;
use engram_core::cloud::v3::session::{Hex, SessionReply};
use engram_store::{LeasePubOk, LeaseRow, LeaseState};
use serde_json::json;

const SECOND: [u8; 16] = [8; 16];
const DEVICE: [u8; 16] = [9; 16];
const RECORDED: u64 = 17;

fn lease(store: &EngramStore, session_ref: [u8; 16], term: u64) {
    store
        .put_lease_state(&LeaseRow {
            session_ref,
            state: LeaseState::Active,
            classification_term: Some(term),
            classification_token_hash: None,
            classification_cloud_durable: None,
            pub_ok: LeasePubOk::Ok,
            last_token_hash: None,
            acquire_id: None,
            ack_through_seq: 0,
            renewal_deadline_unix_ms: None,
        })
        .unwrap();
}

fn container(device: [u8; 16], term: u64) -> Container {
    Container {
        holder_device: Hex(device),
        holder_term: term,
        holder_instance_id: Hex([5; 16]),
        holder_lease_expires_at: 500,
        holder_lease_unexpired: true,
        released: false,
        bind_gen: 16,
        head: device_lease::empty_head(),
        set_version: 0,
        set: vec![],
        closure_digest: Hex([0; 16]),
        header_interval: vec![],
        cumulative_archive_index: vec![],
        last_cas_was_fold: false,
        plane: 2,
        handoff_to: None,
        cut_id: None,
        parked: false,
        forked: false,
        moved: None,
    }
}

struct Fake {
    container: Container,
    fail_read: Option<[u8; 16]>,
    fail: Option<[u8; 16]>,
    reads: Vec<[u8; 16]>,
    releases: Vec<([u8; 16], u64)>,
}

impl Fake {
    fn new() -> Self {
        Self {
            container: container(DEVICE, RECORDED),
            fail_read: None,
            fail: None,
            reads: vec![],
            releases: vec![],
        }
    }
    fn drive(&mut self, state: &EngramState, store: &EngramStore) {
        self.drive_at(state, store, Instant::now());
    }

    fn drive_at(&mut self, state: &EngramState, store: &EngramStore, now: Instant) {
        pass_with(state, store, || now, |step| Ok(release(step, self))).unwrap();
    }
}

impl Binding for Fake {
    fn device(&self) -> [u8; 16] {
        DEVICE
    }
    fn read(&mut self, session: [u8; 16]) -> Result<Option<Container>, ()> {
        self.reads.push(session);
        if self.fail_read == Some(session) {
            Err(())
        } else {
            Ok(Some(self.container.clone()))
        }
    }
    fn release(&mut self, session: [u8; 16], binding: &Container) -> Result<(), ()> {
        self.releases.push((session, binding.holder_term));
        if self.fail == Some(session) {
            Err(())
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn failed_second_release_retries_only_that_container_after_restart_or_expires_after_unenroll()
{
    for unenroll in [false, true] {
        let (_dir, descriptor, state) = setup();
        let store = state.store.as_ref().unwrap();
        let hub = FixtureHub::default();
        lease(store, SESSION, RECORDED);
        lease(store, SECOND, RECORDED);
        seal(
            &state,
            ID,
            &[
                append(store, A, b"first"),
                append_to(store, SECOND, A, b"second"),
            ],
        )
        .unwrap();
        Driver::default().tick(store, &hub).await.unwrap();
        store.start_hub_source_handoff(ID, true).unwrap();
        store.release_hub_source(ID, false).unwrap();
        assert_eq!(
            source_status(store, ID).unwrap(),
            json!({"state":"released","handoff":{"state":"in_progress"}})
        );
        let mut fake = Fake::new();
        fake.fail = Some(SECOND);
        fake.drive(&state, store);
        assert_eq!(fake.releases, [(SESSION, RECORDED), (SECOND, RECORDED)]);
        assert_eq!(
            source_status(store, ID).unwrap(),
            json!({"state":"released","handoff":{"state":"failed","sessionRef":crate::hex16(&SECOND),"code":"unavailable"}})
        );
        assert!(store.session_reserving_cuts(SECOND).unwrap().is_empty());
        assert_eq!(store.session_cut_fence(SECOND).unwrap(), Some((ID, true)));
        drop(state);
        let state = EngramState {
            store: Some(EngramStore::open(&descriptor).unwrap()),
            ..Default::default()
        };
        let store = state.store.as_ref().unwrap();
        assert_eq!(
            store
                .hub_source_cut(ID)
                .unwrap()
                .unwrap()
                .handoff
                .get(&crate::hex16(&SESSION))
                .unwrap(),
            "released"
        );
        if unenroll {
            store.clear_for_unenroll().unwrap();
            pass(&state, store).unwrap();
            assert_eq!(
                call(&state, "cut.handoff", ID).unwrap(),
                json!({"state":"expiring"})
            );
            assert_eq!(store.session_cut_fence(SECOND).unwrap(), Some((ID, true)));
        } else {
            assert_eq!(store.pending_hub_handoffs().unwrap()[0].session_ref, SECOND);
            fake.fail = None;
            fake.drive(&state, store);
            assert_eq!(
                fake.releases,
                [(SESSION, RECORDED), (SECOND, RECORDED), (SECOND, RECORDED)]
            );
            assert_eq!(
                call(&state, "cut.handoff", ID).unwrap(),
                json!({"state":"released"})
            );
        }
    }
}

#[tokio::test]
async fn current_source_latch_releases_newer_own_term_and_reports_unconfirmed_release() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    lease(store, SESSION, RECORDED);
    seal(&state, ID, &[append(store, A, b"a")]).unwrap();
    Driver::default()
        .tick(store, &FixtureHub::default())
        .await
        .unwrap();
    store.start_hub_source_handoff(ID, true).unwrap();
    assert_eq!(
        store.pending_hub_handoffs().unwrap()[0].lease_term,
        Some(RECORDED)
    );
    lease(store, SESSION, RECORDED + 1);
    let mut fake = Fake::new();
    fake.container.holder_term = RECORDED + 1;
    fake.container.holder_instance_id = Hex(device_lease::instance_id());
    fake.fail = Some(SESSION);
    fake.drive(&state, store);
    assert_eq!(fake.releases, [(SESSION, RECORDED + 1)]);
    let metrics = state.health_report().2;
    let detail = metrics["hubCutHandoffErrors"][0].as_str().unwrap();
    assert!(
        detail.contains(&crate::hex16(&SESSION))
            && detail.contains("term 18")
            && detail.contains("bind_gen 16")
    );
    assert_eq!(store.session_cut_fence(SESSION).unwrap(), Some((ID, true)));
    assert_eq!(call(&state, "cut.handoff", ID).unwrap()["state"], "failed");
    fake.fail = None;
    fake.drive(&state, store);
    assert_eq!(fake.reads, [SESSION, SESSION]);
    assert_eq!(fake.releases, [(SESSION, RECORDED + 1); 2]);
    assert_eq!(
        call(&state, "cut.handoff", ID).unwrap(),
        json!({"state":"released"})
    );
    assert_eq!(
        store.get_lease_state(SESSION).unwrap().unwrap().state,
        LeaseState::LocalOnly
    );
    assert!(state.health_report().2.get("hubCutHandoffErrors").is_none());
}

#[tokio::test]
async fn delayed_handoff_does_not_read_or_release_after_source_latch_is_lifted() {
    let (dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    lease(store, SESSION, RECORDED);
    seal(&state, ID, &[append(store, A, b"a")]).unwrap();
    Driver::default()
        .tick(store, &FixtureHub::default())
        .await
        .unwrap();
    store.start_hub_source_handoff(ID, true).unwrap();
    // Leave the old progress row behind, as when accepting a returned cut.
    rusqlite::Connection::open(dir.0.join("store.db"))
        .unwrap()
        .execute(
            "DELETE FROM session_handed_off WHERE session_ref=?1",
            [SESSION],
        )
        .unwrap();
    let mut fake = Fake::new();
    fake.drive(&state, store);
    assert!(fake.reads.is_empty() && fake.releases.is_empty());
    assert_eq!(
        store.get_lease_state(SESSION).unwrap().unwrap().state,
        LeaseState::Active
    );
}

#[tokio::test]
async fn handoff_retries_back_off_to_five_minutes_and_only_wake_the_requested_cut() {
    const OTHER_CUT: [u8; 16] = [12; 16];
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    for (cut, session) in [(ID, SESSION), (OTHER_CUT, SECOND)] {
        lease(store, session, RECORDED);
        seal(&state, cut, &[append_to(store, session, A, b"a")]).unwrap();
    }
    Driver::default()
        .tick(store, &FixtureHub::default())
        .await
        .unwrap();
    store.start_hub_source_handoff(ID, true).unwrap();
    store.start_hub_source_handoff(OTHER_CUT, true).unwrap();

    let mut fake = Fake::new();
    fake.fail_read = Some(SESSION);
    fake.fail = Some(SECOND);
    let start = Instant::now();
    let tick = |seconds, expected: &[[u8; 16]], fake: &mut Fake| {
        let before = fake.reads.len();
        fake.drive_at(&state, store, start + Duration::from_secs(seconds));
        assert_eq!(&fake.reads[before..], expected, "reads at second {seconds}");
    };
    // A failed read and a failed release both cap at one attempt every five
    // minutes rather than one every local scan.
    for second in 0..1200 {
        let expected: &[[u8; 16]] = match second {
            0 | 1 | 3 | 7 | 15 | 31 | 63 | 127 | 255 | 511 | 811 | 1111 => &[SESSION, SECOND],
            _ => &[],
        };
        tick(second, expected, &mut fake);
    }
    assert_eq!(fake.releases, [(SECOND, RECORDED); 12]);
    assert_eq!(
        source_status(store, ID).unwrap()["handoff"]["state"],
        "failed"
    );
    assert_eq!(
        source_status(store, OTHER_CUT).unwrap()["handoff"]["state"],
        "failed"
    );

    assert_eq!(
        call(&state, "cut.handoff", ID).unwrap(),
        json!({"state":"failed","sessionRef":crate::hex16(&SESSION),"code":"unavailable"})
    );
    tick(1199, &[SESSION], &mut fake);
    tick(1200, &[SESSION], &mut fake);
    tick(1201, &[], &mut fake);
    fake.fail_read = None;
    fake.container.holder_device = Hex([20; 16]);
    tick(1202, &[SESSION], &mut fake);
    assert_eq!(
        source_status(store, ID).unwrap()["handoff"]["state"],
        "taken_over"
    );
    assert!(!state
        .hub_cuts
        .handoff_retries
        .lock()
        .unwrap()
        .steps
        .contains_key(&(ID, SESSION)));
    tick(1411, &[SECOND], &mut fake);
}

#[test]
fn handoff_releases_with_the_current_writer_and_rereads_after_a_fence_refusal() {
    use crate::test_support::{mock_read_request, mock_respond};
    use engram_core::cloud::v3::lease_wire::DeviceLeaseReply;
    use std::{io::Write, net::TcpListener};

    let _kdf_slot = crate::test_support::kdf();
    let (_path, enrolled) = crate::test_support::ceremony_test_state();
    enrolled.keystore.as_ref().unwrap().enroll_for_test();
    let ks = enrolled.enrollment_checked().unwrap().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let instance = device_lease::instance_id();
    let mut observed = container(ks.device_pseudonym, 1);
    observed.holder_instance_id = Hex(instance);
    let server = std::thread::spawn(move || {
        let accept = || {
            let mut socket = listener.accept().unwrap().0;
            let (_, path, body) = mock_read_request(&mut socket);
            (socket, path, body)
        };
        let (mut socket, path, _) = accept();
        assert!(path.ends_with("/auth"));
        use base64::Engine;
        let claims =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"exp":4102444800}"#);
        let token = json!({"token":format!("header.{claims}.signature")});
        mock_respond(
            &mut socket,
            "application/json",
            &serde_json::to_vec(&token).unwrap(),
        );
        let (mut socket, _, body) = accept();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            json!({"operation":"v3.device_lease","instance_id":Hex(instance)})
        );
        let grant = DeviceLeaseReply {
            term: 1,
            instance_id: Hex(instance),
            previous_instance_id: None,
            expires_at: 60_000,
            renewed_at: 0,
        };
        mock_respond(
            &mut socket,
            "application/json",
            &serde_json::to_vec(&grant).unwrap(),
        );
        for head in [32, 33] {
            observed.head.seq = head;
            let (mut socket, _, body) = accept();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["operation"], "v3.container_read");
            assert_eq!(body["session_ref"], crate::hex16(&SESSION));
            let response = SessionReply::ContainerRead {
                now_do_ms: 100,
                container: Some(observed.clone()),
            };
            mock_respond(
                &mut socket,
                "application/json",
                &serde_json::to_vec(&response).unwrap(),
            );
            let (mut socket, _, body) = accept();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                body,
                json!({"operation":"v3.container_release","session_ref":crate::hex16(&SESSION),
                "term":1,"instance_id":crate::hex16(&instance),"expected_seq":head,"expected_bind_gen":16})
            );
            if head == 32 {
                let body = r#"{"error":"head_conflict"}"#;
                write!(socket, "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            } else {
                let reply = SessionReply::ContainerReleased {
                    head: observed.head.clone(),
                    bind_gen: 17,
                };
                mock_respond(
                    &mut socket,
                    "application/json",
                    &serde_json::to_vec(&reply).unwrap(),
                );
            }
        }
    });
    let target = CloudTarget::new(url, String::new(), None);
    target.ensure_worker_token(&ks).unwrap();
    device_lease::runtime(&target, ks.account_id, ks.device_pseudonym)
        .lock()
        .unwrap()
        .acquire(&target, ks.account_id)
        .unwrap();
    let mut binding = CloudBinding {
        target,
        account: ks.account_id,
        device: ks.device_pseudonym,
        pending: || true,
    };
    let step = HubHandoffStep {
        cut_id: ID,
        session_ref: SESSION,
        lease_term: Some(RECORDED),
    };
    assert_eq!(release(&step, &mut binding).0, Outcome::Unavailable);
    assert_eq!(release(&step, &mut binding), (Outcome::Released, None));
    server.join().unwrap();
}

#[test]
fn hub_handoff_acquires_device_writer_before_releasing_real_worker() {
    use crate::test_support::*;
    use engram_worker_harness::proxy::RecordingProxy;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS.lock().unwrap_or_else(|e| e.into_inner());
    let Some((worker, path, source, target, _)) = session_fix_worker(SESSION) else {
        return;
    };
    session_fix_acquire(&source, &target, SESSION);
    let ks = source.enrollment().unwrap();
    let read = || {
        device_lease::read(&target, ks.account_id, SESSION)
            .unwrap()
            .1
            .unwrap()
    };
    let before = read();
    assert!(!before.released && before.holder_lease_unexpired);

    let store = source.store.as_ref().unwrap();
    seal(&source, ID, &[append(store, A, b"prefix")]).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(Driver::default().tick(store, &FixtureHub::default()))
        .unwrap();
    store.start_hub_source_handoff(ID, true).unwrap();

    // Lose the local grant while the Worker still recognizes this instance.
    device_lease::forget_account(ks.account_id, ks.device_pseudonym);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    source.settings.test_cloud_url(&proxy.url());
    let observed = CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    let runtime = device_lease::runtime(&observed, ks.account_id, ks.device_pseudonym);
    assert!(runtime.lock().unwrap().writer().is_err());

    pass(&source, store).unwrap();
    let requests = proxy.take_requests();
    let operations: Vec<_> = requests
        .iter()
        .filter_map(|r| r.json_body.as_ref()?.get("operation")?.as_str())
        .collect();
    assert_eq!(
        operations,
        [
            "v3.container_read",
            "v3.device_lease",
            "v3.container_release"
        ]
    );
    assert_eq!(
        source_status(store, ID).unwrap()["handoff"]["state"],
        "released"
    );
    let after = read();
    assert!(after.released);
    assert_eq!(after.holder_term, before.holder_term);
    assert_eq!(after.bind_gen, before.bind_gen + 1);
    // The global lease registry and the local `runtime` handle both keep the
    // `DeviceLease` alive, whose cached release target holds this store.
    device_lease::forget_account(ks.account_id, ks.device_pseudonym);
    drop(runtime);
    drop(source);
    std::fs::remove_dir_all(path).unwrap();
}

/// A Worker from before a container could be marked as moved.
fn older_worker() -> engram_worker_harness::proxy::FaultRule {
    Box::new(|request| {
        let body = request.json_body.as_ref()?;
        (body["with_moved"] == true || body["moved"] == true)
            .then_some(engram_worker_harness::proxy::ProxyFault::UnknownMember)
    })
}

#[test]
fn with_an_older_worker_the_scheduler_repairs_a_binding_at_an_older_term_real_worker() {
    use crate::{cloud, session_wall_now_ms, test_support::*, SessionWriterScheduler};
    use engram_store::LeaseLossCause;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS.lock().unwrap_or_else(|e| e.into_inner());
    let Some((worker, path, source, target, _)) = session_fix_worker(SESSION) else {
        return;
    };
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session_fix_acquire(&source, &target, SESSION);
    let ks = source.enrollment().unwrap();
    let read = || {
        device_lease::read(&target, ks.account_id, SESSION)
            .unwrap()
            .1
            .unwrap()
    };
    let before = read();
    let store = source.store.as_ref().unwrap();
    seal(&source, ID, &[append(store, A, b"prefix")]).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(Driver::default().tick(store, &FixtureHub::default()))
        .unwrap();
    let local = store.get_lease_state(SESSION).unwrap().unwrap();
    assert!(store
        .record_cut_lease_loss(&local, before.holder_term, [0; 32], false)
        .unwrap());
    store.start_hub_source_handoff(ID, true).unwrap();
    drop(source);

    let mut instance = device_lease::instance_id();
    instance[0] ^= 1;
    device_lease::TEST_INSTANCE_ID.set(Some(instance));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    let (path, source) = ceremony_test_state_at(path);
    let store = source.store.as_ref().unwrap();
    assert_eq!(store.session_cut_fence(SESSION).unwrap(), Some((ID, true)));
    assert_eq!(
        store.lease_loss_cause(SESSION).unwrap(),
        Some(LeaseLossCause::Expired)
    );
    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    proxy.set_fault(Some(older_worker()));
    source.settings.test_cloud_url(&proxy.url());
    let observed = CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    observed.ensure_worker_token(&ks).unwrap();
    let runtime = device_lease::runtime(&observed, ks.account_id, ks.device_pseudonym);
    let mut lease = runtime.lock().unwrap();
    lease.acquire(&observed, ks.account_id).unwrap();
    let (term, _) = lease.writer().unwrap();
    drop(lease);
    assert_eq!(term, before.holder_term + 1);
    let stale = read();
    assert_eq!(stale.holder_term, before.holder_term);
    assert!(!stale.released && stale.holder_lease_unexpired);

    proxy.take_requests();
    pass(&source, store).unwrap();
    let operations: Vec<_> = proxy
        .take_requests()
        .into_iter()
        .filter_map(|r| {
            let body = r.json_body?;
            let op = body["operation"].as_str()?;
            op.starts_with("v3.").then(|| op.to_owned())
        })
        .collect();
    assert_eq!(
        operations,
        ["v3.container_read", "v3.container_read"],
        "Hub must not rebind or release a container at an older term"
    );
    assert_eq!(
        source_status(store, ID).unwrap()["handoff"]["state"],
        "failed"
    );
    let after_hub = read();
    assert_eq!(after_hub.bind_gen, before.bind_gen);
    assert!(!after_hub.released);

    source.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    let after_repair = read();
    assert_eq!(after_repair.holder_term, term);
    assert_eq!(after_repair.bind_gen, before.bind_gen + 2);
    assert!(after_repair.released);
    let marked = device_lease::moved::read_with_moved(&target, ks.account_id, SESSION);
    assert_eq!(marked.unwrap().unwrap().moved, Some(false));
    device_lease::worker_features::forget_answers();
    device_lease::forget_account(ks.account_id, ks.device_pseudonym);
    drop(runtime);
    drop(source);
    std::fs::remove_dir_all(path).unwrap();
    device_lease::TEST_INSTANCE_ID.set(None);
    cloud::SESSION_TEST_NOW_MS.set(None);
}

/// How the cloud finds the container when the conversation moves away.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Holding {
    Bound,
    /// The conversation was quiet for half an hour.
    IdleReleased,
    /// The computer slept, or its daemon was started again since.
    Lapsed,
}

struct Moving {
    worker: engram_worker_harness::WorkerHarness,
    proxy: engram_worker_harness::proxy::RecordingProxy,
    path: std::path::PathBuf,
    state: EngramState,
    target: CloudTarget,
}

impl Moving {
    /// A conversation with its latch set, so that the hub handed it over.
    fn new(holding: Holding) -> Option<Self> {
        use crate::{cloud, session_wall_now_ms, test_support::*};
        device_lease::worker_features::forget_answers();
        let (worker, path, state, direct, _) = session_fix_worker(SESSION)?;
        let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
        state.settings.test_cloud_url(&proxy.url());
        let target = CloudTarget::new(proxy.url(), direct.jwt.clone(), None);
        let started = session_wall_now_ms();
        cloud::SESSION_TEST_NOW_MS.set(Some(started));
        session_fix_acquire(&state, &target, SESSION);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        seal(&state, ID, &[append(store, A, b"prefix")]).unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(Driver::default().tick(store, &FixtureHub::default()))
            .unwrap();
        match holding {
            Holding::Bound => {}
            Holding::IdleReleased => {
                let mut row = store.get_lease_state(SESSION).unwrap().unwrap();
                device_lease::runtime(&target, ks.account_id, ks.device_pseudonym)
                    .lock()
                    .unwrap()
                    .release(&target, ks.account_id, SESSION, 1, Some(1))
                    .unwrap();
                row.state = LeaseState::Inactive;
                store.put_lease_state(&row).unwrap();
            }
            Holding::Lapsed => {
                let row = store.get_lease_state(SESSION).unwrap().unwrap();
                assert!(store
                    .record_cut_lease_loss(&row, 1, [0; 32], false)
                    .unwrap());
                let mut instance = device_lease::instance_id();
                instance[0] ^= 1;
                device_lease::TEST_INSTANCE_ID.set(Some(instance));
                cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
            }
        }
        store.start_hub_source_handoff(ID, true).unwrap();
        proxy.take_requests();
        Some(Self {
            worker,
            proxy,
            path,
            state,
            target,
        })
    }

    fn store(&self) -> &EngramStore {
        self.state.store.as_ref().unwrap()
    }

    fn container(&self) -> Container {
        let ks = self.state.enrollment().unwrap();
        let direct = CloudTarget::new(self.worker.base_url(), self.target.jwt.clone(), None);
        direct.ensure_worker_token(&ks).unwrap();
        device_lease::moved::read_with_moved(&direct, ks.account_id, SESSION)
            .unwrap()
            .unwrap()
    }

    fn operations(&self) -> Vec<String> {
        self.proxy
            .take_requests()
            .into_iter()
            .filter_map(|r| {
                let operation = r.json_body?["operation"].as_str()?.to_owned();
                operation.starts_with("v3.").then_some(operation)
            })
            .collect()
    }

    fn tick(&self) {
        self.state.session_writer_scheduler_tick(
            &self.target,
            &mut crate::SessionWriterScheduler::default(),
        );
    }

    fn close(self) {
        let ks = self.state.enrollment().unwrap();
        // Release the global lease registry's hold on the store target before
        // dropping the state that opened the store.
        device_lease::forget_account(ks.account_id, ks.device_pseudonym);
        drop(self.state);
        std::fs::remove_dir_all(self.path).unwrap();
    }
}

struct Clock;
impl Drop for Clock {
    fn drop(&mut self) {
        device_lease::TEST_INSTANCE_ID.set(None);
        crate::cloud::SESSION_TEST_NOW_MS.set(None);
        device_lease::worker_features::forget_answers();
    }
}

#[test]
fn a_move_is_marked_in_the_cloud_however_the_container_was_held_real_worker() {
    let _kdf = crate::test_support::kdf();
    let _serial = crate::test_support::SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _clock = Clock;
    for holding in [Holding::Bound, Holding::IdleReleased, Holding::Lapsed] {
        let Some(moving) = Moving::new(holding) else {
            return;
        };
        assert_eq!(moving.container().moved, Some(false));
        assert_eq!(
            moving.container().released,
            holding == Holding::IdleReleased,
            "{holding:?}"
        );
        moving.proxy.take_requests();
        pass(&moving.state, moving.store()).unwrap();
        assert_eq!(
            source_status(moving.store(), ID).unwrap()["handoff"]["state"],
            "released",
            "{holding:?}"
        );
        let marked = moving.container();
        assert!(marked.released, "{holding:?}");
        assert_eq!(marked.moved, Some(true), "{holding:?}");

        // Nothing is left for the repair, and it finds that out once.
        moving.proxy.take_requests();
        moving.tick();
        assert_eq!(moving.operations(), ["v3.container_read"], "{holding:?}");
        assert_eq!(moving.container().bind_gen, marked.bind_gen);
        moving.close();
        drop(Clock);
    }
}

/// The program that handed the conversation over didn't know the mark.
#[test]
fn the_next_start_marks_what_an_older_program_handed_over_real_worker() {
    let _kdf = crate::test_support::kdf();
    let _serial = crate::test_support::SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _clock = Clock;
    for came_back in [false, true] {
        let Some(moving) = Moving::new(Holding::IdleReleased) else {
            return;
        };
        moving
            .store()
            .record_hub_handoff_result(
                &moving.store().pending_hub_handoffs().unwrap()[0],
                Outcome::Released,
            )
            .unwrap();
        assert_eq!(moving.container().moved, Some(false));
        let path = moving.path.join("store.db");
        let lift = move || {
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute(
                    "DELETE FROM session_handed_off WHERE session_ref=?1",
                    [SESSION],
                )
                .unwrap();
        };
        if came_back {
            // The way back is accepted while the repair reads the container.
            let mut lift = Some(lift);
            moving.proxy.set_fault(Some(Box::new(move |request| {
                if request.json_body.as_ref()?["operation"] == "v3.container_read" {
                    if let Some(lift) = lift.take() {
                        lift();
                    }
                }
                None
            })));
        }
        moving.proxy.take_requests();
        moving.tick();
        let operations = moving.operations();
        let container = moving.container();
        assert_eq!(container.moved, Some(!came_back));
        assert_eq!(
            operations.contains(&"v3.container_release".into()),
            !came_back,
            "{operations:?}"
        );
        moving.close();
    }
}

/// Whether the Worker can mark a container as moved is asked once, not again for
/// every conversation.
#[test]
fn an_older_worker_gets_the_ordinary_release_and_one_question_real_worker() {
    let _kdf = crate::test_support::kdf();
    let _serial = crate::test_support::SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _clock = Clock;
    let Some(moving) = Moving::new(Holding::Bound) else {
        return;
    };
    moving.proxy.set_fault(Some(older_worker()));
    pass(&moving.state, moving.store()).unwrap();
    assert_eq!(
        moving.operations(),
        [
            "v3.container_read",
            "v3.container_read",
            "v3.container_release"
        ]
    );
    let container = moving.container();
    assert!(container.released);
    assert_eq!(container.moved, Some(false));
    // The direct read above went to the same Worker under another address.
    moving.tick();
    assert_eq!(moving.operations(), ["v3.container_read"]);
    assert_eq!(moving.container().bind_gen, container.bind_gen);

    // The Worker is updated, and its answer from before has expired.
    moving.proxy.set_fault(None);
    device_lease::worker_features::forget_answers();
    moving.tick();
    assert_eq!(moving.container().moved, Some(true));
    moving.close();
}

/// The receiver reads the row, the old computer marks it, and the receiver's
/// take names the row from before.
#[test]
fn a_receiver_takes_the_container_although_it_was_marked_in_between_real_worker() {
    use crate::test_support::*;
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS.lock().unwrap_or_else(|e| e.into_inner());
    let _clock = Clock;
    let Some(moving) = Moving::new(Holding::IdleReleased) else {
        return;
    };
    let keys = crate::fold_scale_worker::second_device(&moving.worker, &moving.state);
    let (path, receiver) = ceremony_test_state();
    receiver
        .keystore
        .as_ref()
        .unwrap()
        .write_legacy_for_test(&keys);
    let target = CloudTarget::new(moving.proxy.url(), moving.target.jwt.clone(), None);
    target
        .ensure_worker_token(&receiver.enrollment().unwrap())
        .unwrap();
    let direct = CloudTarget::new(moving.worker.base_url(), moving.target.jwt.clone(), None);
    let ks = moving.state.enrollment().unwrap();
    direct.ensure_worker_token(&ks).unwrap();
    let mut mark = Some(move || {
        let found = device_lease::moved::read_with_moved(&direct, ks.account_id, SESSION)
            .unwrap()
            .unwrap();
        device_lease::moved::give_away(
            &direct,
            ks.account_id,
            ks.device_pseudonym,
            SESSION,
            &found,
            "test",
            device_lease::moved::ObservedRelease::CurrentTermOnly,
        )
        .unwrap();
    });
    let mut takes = 0;
    let (seen, taken) = std::sync::mpsc::channel();
    moving.proxy.set_fault(Some(Box::new(move |request| {
        if request.json_body.as_ref()?["operation"] == "v3.container_take" {
            takes += 1;
            seen.send(takes).unwrap();
            if let Some(mark) = mark.take() {
                mark();
            }
        }
        None
    })));
    let mut transport = crate::session::lease_driver::CloudLeaseTransport {
        target,
        account_id: keys.account_id,
        session_ref: SESSION,
        holder: keys.device_pseudonym,
    };
    use crate::session::lease_driver::LeaseTransport;
    transport.acquire(SESSION, [2; 16], false).unwrap();
    assert_eq!(taken.try_iter().last(), Some(2), "refused once");
    let container = moving.container();
    assert_eq!(container.holder_device.0, keys.device_pseudonym);
    assert_eq!(container.moved, Some(false));
    assert_eq!(
        moving.state.health_report().2["sessionBackupBlocked"],
        false
    );
    drop(receiver);
    std::fs::remove_dir_all(path).unwrap();
    moving.close();
}
