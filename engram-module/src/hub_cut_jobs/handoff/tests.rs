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
    drop(source);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn hub_handoff_leaves_older_term_for_scheduler_repair_real_worker() {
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
        ["v3.container_read"],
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
    drop(source);
    std::fs::remove_dir_all(path).unwrap();
    device_lease::TEST_INSTANCE_ID.set(None);
    cloud::SESSION_TEST_NOW_MS.set(None);
}
