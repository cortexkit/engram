//! While backups are paused or the network is metered, conversations are saved
//! on this computer and their uploads wait. Leases and hand-offs go on.
use super::container_removal::{is_remove, operation, Rig};
use super::session_status::{serial, SAID};
use crate::backup_app::now_ms;
use crate::test_support::*;
use crate::*;
use engram_worker_harness::proxy::{ProxiedRequest, ProxyFault};
use signals::Network;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const MORE: &[u8] = b" and more";

/// What this test's computer is connected to.
#[derive(Clone, Default)]
struct Connection {
    metered: Arc<AtomicBool>,
    looks: Arc<AtomicUsize>,
}

impl Connection {
    fn of(state: &EngramState) -> Self {
        let connection = Self::default();
        let answers = connection.clone();
        *state.signals.test_network.lock().unwrap() = Some(Box::new(move || {
            answers.looks.fetch_add(1, Ordering::SeqCst);
            if answers.metered.load(Ordering::SeqCst) {
                Network::Metered
            } else {
                Network::Unmetered
            }
        }));
        connection
    }

    /// The computer changes to another network, and the last look was a while ago.
    fn change(&self, signals: &SignalsSnapshot, metered: bool) {
        self.metered.store(metered, Ordering::SeqCst);
        signals.last.lock().unwrap().take();
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Reason {
    Metered,
    Paused,
}

fn hold(state: &EngramState, connection: &Connection, reason: Reason, on: bool) {
    match reason {
        Reason::Metered => connection.change(&state.signals, on),
        Reason::Paused => {
            let account = state.enrollment().unwrap().account_id;
            state
                .store
                .as_ref()
                .unwrap()
                .with_backup_app_write(account, |write| {
                    if on {
                        write.put_pause(engram_store::BackupPause {
                            started_at_ms: now_ms(),
                            until_at_ms: None,
                        })
                    } else {
                        write.clear_pause().map(drop)
                    }
                })
                .unwrap();
        }
    }
}

fn puts(sent: &[ProxiedRequest]) -> usize {
    sent.iter()
        .filter(|request| request.method == "PUT")
        .count()
}

fn offsets(durable: usize, cloud: usize) -> serde_json::Value {
    json!({"durableOffset":durable,"cloudOffset":cloud,"cloudBackup":true})
}

#[test]
fn conversations_are_saved_here_and_wait_with_their_uploads_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    for reason in [Reason::Metered, Reason::Paused] {
        let Some(rig) = Rig::new(*b"held-uploads-one") else {
            return;
        };
        let connection = Connection::of(&rig.state);
        rig.said(0, SAID);
        door_admit(&rig.state, rig.id, SAID.len() as u64, SAID).unwrap();
        session_idle_settle(&rig.state, &rig.target, rig.id);
        let before = 2 * SAID.len();
        let all = before + MORE.len();
        hold(&rig.state, &connection, reason, true);

        let mut scheduler = SessionWriterScheduler::default();
        // An upload that is due at once.
        let sent = rig.requests(|| {
            door_admit(&rig.state, rig.id, before as u64, MORE).unwrap();
            // A module may give up the older part, although it can't be deleted
            // from the cloud yet.
            for (method, params) in [
                (
                    "session.checkpoint",
                    json!({"start":SAID.len(),"end":before}),
                ),
                ("session.trim", json!({"floor":SAID.len()})),
            ] {
                let answer = rig.door(method, params);
                assert!(answer.get("error").is_none(), "{method}: {answer}");
            }
            request_session_flush(&rig.state, rig.id).unwrap();
            assert_eq!(
                rig.door("session.cover", json!({})),
                offsets(all, before),
                "{reason:?}"
            );
            assert_eq!(rig.door("session.offsets", json!({})), offsets(all, before));
            let read = rig.door("session.read", json!({"fromOffset":before,"limit":100}));
            assert_eq!(read["bytes"], hex_bytes(MORE), "{read}");
            for _ in 0..5 {
                rig.state
                    .session_writer_scheduler_tick(&rig.target, &mut scheduler);
            }
        });
        // A checkpoint and a trim ask for the version of the cloud, as always.
        let asked: Vec<_> = sent
            .iter()
            .filter(|request| request.path != "/health")
            .map(|request| (&request.method, &request.path))
            .collect();
        assert!(asked.is_empty(), "{reason:?}: {asked:?}");
        assert_eq!(
            connection.looks.load(Ordering::SeqCst),
            usize::from(reason == Reason::Metered),
            "one look serves everybody, and none is needed during a pause"
        );
        assert_eq!(rig.lease(), Some(engram_store::LeaseState::Active));
        rig.assert_healthy();
        // Health and the overview say so by this.
        assert!(rig.state.conversations_wait_to_upload());

        hold(&rig.state, &connection, reason, false);
        for _ in 0..8 {
            rig.state
                .session_writer_scheduler_tick(&rig.target, &mut scheduler);
            if !session_trim_pending(rig.store(), rig.id).unwrap() {
                break;
            }
            // The least time between two changes in the cloud.
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        assert_eq!(rig.door("session.offsets", json!({})), offsets(all, all));
        assert!(!session_trim_pending(rig.store(), rig.id).unwrap());
        assert!(!rig.state.conversations_wait_to_upload());
        rig.close();
    }
}

/// The lease is given back and a hand-off goes through, because they end
/// something and are tiny.
#[test]
fn leases_and_hand_offs_go_on_while_uploads_wait_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    for reason in [Reason::Metered, Reason::Paused] {
        let Some(rig) = Rig::new(*b"held-uploads-two") else {
            return;
        };
        let connection = Connection::of(&rig.state);
        rig.said(0, SAID);
        hold(&rig.state, &connection, reason, true);
        session_idle_age(&rig.state, rig.id);
        rig.tick();
        assert_eq!(
            rig.lease(),
            Some(engram_store::LeaseState::Inactive),
            "{reason:?}"
        );

        // A module writes again, for which the container has to be taken.
        rig.admit(SAID.len(), MORE);
        session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
        let handed_off = rig
            .state
            .session_handoff(&json!({"sessionRef":hex16(&rig.id)}));
        assert!(handed_off.is_ok(), "{reason:?}: {handed_off:?}");
        assert_eq!(
            rig.door("session.offsets", json!({}))["cloudOffset"],
            SAID.len() + MORE.len()
        );
        rig.close();
    }
}

/// Giving back the lease of an idle conversation can need one more upload. That
/// waits, too, and the cloud is asked about it only once.
#[test]
fn an_idle_conversation_that_needs_a_last_upload_waits_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(rig) = Rig::new(*b"held-uploads-idl") else {
        return;
    };
    let connection = Connection::of(&rig.state);
    rig.said(0, SAID);
    door_admit(&rig.state, rig.id, SAID.len() as u64, MORE).unwrap();
    // An ordinary upload, after which the cloud's last change isn't a fold.
    rig.state
        .drive_session_writer(&rig.target, &rig.ks(), rig.id, false)
        .unwrap();
    session_idle_settle_publications(&rig.state, &rig.target, rig.id);
    hold(&rig.state, &connection, Reason::Metered, true);
    session_idle_age(&rig.state, rig.id);
    let first = rig.requests(|| rig.tick());
    assert_eq!(puts(&first), 0);
    let again = rig.requests(|| (0..3).for_each(|_| rig.tick()));
    assert!(again.is_empty(), "{again:?}");
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::Active));

    hold(&rig.state, &connection, Reason::Metered, false);
    for _ in 0..6 {
        session_idle_age(&rig.state, rig.id);
        rig.tick();
    }
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::Inactive));
    rig.close();
}

/// The network changes, or somebody pauses, while an object is on its way on a
/// slow line.
#[test]
fn a_running_upload_of_a_conversation_stops_and_goes_on_later_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    for reason in [Reason::Metered, Reason::Paused] {
        let Some(rig) = Rig::new(*b"held-uploads-run") else {
            return;
        };
        let connection = Connection::of(&rig.state);
        rig.said(0, SAID);
        let all = SAID.len() + MORE.len();
        door_admit(&rig.state, rig.id, SAID.len() as u64, MORE).unwrap();
        request_session_flush(&rig.state, rig.id).unwrap();
        const SLOW: std::time::Duration = std::time::Duration::from_secs(12);
        let (network, signals) = (connection.clone(), Arc::clone(&rig.state.signals));
        let (store, account) = (rig.store().clone(), rig.ks().account_id);
        rig.proxy.set_fault(Some(Box::new(move |request| {
            (request.method == "PUT").then(|| {
                match reason {
                    Reason::Metered => network.change(&signals, true),
                    Reason::Paused => store
                        .with_backup_app_write(account, |write| {
                            write.put_pause(engram_store::BackupPause {
                                started_at_ms: now_ms(),
                                until_at_ms: None,
                            })
                        })
                        .unwrap(),
                }
                ProxyFault::DelayResponse(SLOW)
            })
        })));
        let began = std::time::Instant::now();
        let sent = rig.requests(|| rig.tick());
        assert!(began.elapsed() < SLOW, "{reason:?}: the upload was cut off");
        assert_eq!(puts(&sent), 1, "nothing is sent after the change");
        assert!(!sent.iter().any(|r| operation(r) == Some("v3.session_cas")));
        rig.assert_healthy();
        let progress = rig.state.session_progress_health.lock().unwrap();
        assert!(progress.upload_errors.is_empty(), "nothing failed");
        drop(progress);
        let journal = read_fold_journal(rig.store(), rig.id).unwrap();
        assert!(journal.writer_retry.is_none(), "nothing failed");
        rig.proxy.set_fault(None);
        assert!(rig.requests(|| rig.tick()).is_empty(), "{reason:?}");

        hold(&rig.state, &connection, reason, false);
        let sent = rig.requests(|| {
            for _ in 0..3 {
                rig.tick();
                if rig.door("session.offsets", json!({})) == offsets(all, all) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
        });
        assert_eq!(rig.door("session.offsets", json!({})), offsets(all, all));
        assert!(!sent.iter().any(is_remove));
        rig.close();
    }
}
