use crate::{test_support::*, *};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Condvar, Mutex,
    },
    time::Duration,
};

struct CountedPieces {
    objects: DirectoryCloud,
    pieces: BTreeSet<[u8; 16]>,
    active: AtomicUsize,
    peak: AtomicUsize,
    arrivals: Mutex<BTreeMap<[u8; 16], usize>>,
    moved: Condvar,
}

impl CloudObjectReader for CountedPieces {
    fn read_object(&self, id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudReadError> {
        if !self.pieces.contains(id) {
            return self.objects.read_object(id);
        }
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(active, Ordering::SeqCst);
        let mut arrivals = self.arrivals.lock().unwrap();
        *arrivals.entry(*id).or_default() += 1;
        self.moved.notify_all();
        // Let the first window reach its full width. A serial reader cannot
        // deadlock the regression because each wait has a deadline.
        drop(
            self.moved
                .wait_timeout_while(arrivals, Duration::from_secs(1), |reads| reads.len() < 8)
                .unwrap(),
        );
        let result = self.objects.read_object(id);
        self.active.fetch_sub(1, Ordering::SeqCst);
        result
    }
}

#[test]
fn cloud_verify_reads_index_pieces_in_bounded_parallel_windows() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    for letter in 'a'..='i' {
        let module = format!("fixture-{letter}");
        write_fleet_module(&home, &module, &format!("{module}/state"), letter as u8);
    }
    let (_, row) = capture_and_mark_published(&state, &json!({"captureOnly": true}));
    let root = pieced_root_for_row(&state, &row);
    assert_eq!(root.pieces.len(), 9);
    let reader = Arc::new(CountedPieces {
        objects: DirectoryCloud {
            dir: staging_dir_of(&state, &row),
            reads: Default::default(),
        },
        pieces: root.pieces.iter().map(|piece| piece.object_id).collect(),
        active: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
        arrivals: Mutex::default(),
        moved: Condvar::new(),
    });
    *state.verify_cloud_override.lock().unwrap() = Some(reader.clone());
    let report = state
        .backup_verify(&json!({"generation": row.device_seq, "source": "cloud"}))
        .unwrap();
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(reader.peak.load(Ordering::SeqCst), 8);
    let arrivals = reader.arrivals.lock().unwrap();
    assert_eq!(arrivals.len(), 9);
    assert!(arrivals.values().all(|count| *count == 1));
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}
