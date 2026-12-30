use std::io::{self, Read};
use std::sync::mpsc;
use std::time::Duration;

use super::*;

const MIB: usize = 1024 * 1024;
const RECORD_BYTES: usize = 256 * 1024;
const MANIFEST_FILE: &str =
    "01010101010101010101010101010101.02020202020202020202020202020202.manifest-of-this-cut__";
const STREAM_FILE: &str =
    "01010101010101010101010101010101.02020202020202020202020202020202.stream-0-of-this-cut__";

struct Spool<F> {
    at: usize,
    end: usize,
    on_read: F,
}

impl<F: Fn(usize)> Read for Spool<F> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        (self.on_read)(self.at);
        let len = out.len().min(self.end - self.at);
        out[..len].fill(0x91);
        self.at += len;
        Ok(len)
    }
}

#[test]
fn hub_takeover_admits_other_session_while_partial_rows_stay_hidden() {
    let (_dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let payload = vec![0x91; RECORD_BYTES];
    let len = 64 * MIB;
    let parts = (1..=(len / RECORD_BYTES) as u64)
        .map(|seq| (seq, payload.as_slice()))
        .collect::<Vec<_>>();
    let manifest = item(0, A, b"", &parts, parts.len() as u64);
    command(&state, "cut.takeover", &request(ID, [9; 32])).unwrap();
    store
        .install_hub_manifest(ID, &[import_item(&manifest)], MANIFEST_FILE)
        .unwrap();
    let other_session = crate::hex16(&[19; 16]);

    std::thread::scope(|threads| {
        let (paused_tx, paused_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let importer = threads.spawn(|| {
            let db = db(&descriptor);
            let on_read = move |at| {
                if at == 16 * MIB
                    && count(&db, engram_store::test_history_tables().records)
                        == (16 * MIB / RECORD_BYTES) as u64
                {
                    paused_tx.send(()).unwrap();
                    resume_rx.recv().unwrap();
                }
            };
            store.import_hub_takeover_stream(
                ID,
                &import_item(&manifest),
                STREAM_FILE,
                RECORD_BYTES + 64,
                || {
                    Ok(Spool {
                        at: 0,
                        end: len,
                        on_read: &on_read,
                    })
                },
            )
        });
        paused_rx
            .recv_timeout(Duration::from_secs(90))
            .expect("the import must commit before reading chunk two");
        let admit = crate::session_door::execute(
            &state,
            A,
            "session.admit",
            &json!({
                "sessionRef":other_session,"fromOffset":0,"bytes":"78",
            }),
        );
        let params = json!({"sessionRef":crate::hex16(&SESSION),"fromOffset":0,"limit":4});
        for method in ["session.offsets", "session.digest", "session.read"] {
            let err = crate::session_door::execute(&state, A, method, &params).expect_err(method);
            assert_eq!(err["error"], "unavailable", "{method}");
        }
        assert!(matches!(
            store.session_has_local_state(SESSION),
            Err(EngramStoreError::Conflict(conflict)) if conflict.reason == "cut_pending_handoff"
        ));
        assert_eq!(
            read_session(&state, ID, A, 0).unwrap_err()["error"],
            "cut_import_pending"
        );
        assert_eq!(admit.unwrap()["durableOffset"], 1);
        assert!(!store.hub_takeover(ID).unwrap().unwrap().imported[0]);
        resume_tx.send(()).unwrap();
        assert!(importer.join().unwrap().unwrap());
    });
    let read = read_session(&state, ID, A, 0).unwrap();
    assert_eq!(read["streamEnd"], len);
    assert_eq!(read["bytes"], "91".repeat(64));
}
