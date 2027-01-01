//! Damages a copy of an engram store and repairs it, so that the time, the
//! memory and the result can be seen with real data. Never point it at the live
//! store: it destroys pages of the database that it's given.
//!
//! Usage: `rehearse_repair <dir holding a copy of store.db> <pages to destroy> <seed>
//! [<account> <device>]`, both as 32 hex digits, for a computer with cloud backup.

use std::{path::Path, time::Instant};

use cortexkit_store::repair::kit::{Damager, Random};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use engram_store::repair::{repair_store, Circumstances, EnrolledComputer, StoreRepair};

fn id(hex: &str) -> [u8; 16] {
    u128::from_str_radix(hex, 16)
        .expect("32 hex digits")
        .to_be_bytes()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (dir, pages, seed, enrolled) = match args.as_slice() {
        [dir, pages, seed] => (dir, pages, seed, None),
        [dir, pages, seed, account, device] => (
            dir,
            pages,
            seed,
            Some(EnrolledComputer {
                account_id: id(account),
                device: id(device),
            }),
        ),
        _ => {
            eprintln!("usage: rehearse_repair <dir holding a copy of store.db> <pages to destroy> <seed> [<account> <device>]");
            std::process::exit(2);
        }
    };
    let path = Path::new(dir).join("store.db");
    let bytes = path.metadata().expect("no store.db there").len();
    assert!(
        !Path::new(dir).join("keystore.json").exists(),
        "this looks like the live data folder"
    );
    let descriptor = StorageDescriptor {
        module_id: "engram".into(),
        storage_namespace: "default".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    };
    // A copy can be from an earlier version. The repair is only for this one's tables.
    drop(engram_store::EngramStore::open(&descriptor).expect("open the copy"));

    let seed: u64 = seed.parse().expect("a number");
    let mut damager = Damager::new(&path, seed).unwrap();
    let count = bytes / damager.read(1).unwrap().len() as u64;
    let mut random = Random::new(seed);
    for _ in 0..pages.parse::<u32>().expect("a number") {
        let page = 2 + random.below(count as usize - 2) as u32;
        damager.noise(page).unwrap();
    }

    let started = Instant::now();
    let mut phase = None;
    let result = repair_store(
        &descriptor,
        Circumstances {
            enrolled,
            newest_backup: None,
        },
        &mut |step| {
            if phase.replace(step.phase) != Some(step.phase) {
                println!(
                    "{:>7.1} s  {:?}",
                    started.elapsed().as_secs_f64(),
                    step.phase
                );
            }
        },
    );
    println!("{:>7.1} s  {result:?}", started.elapsed().as_secs_f64());
    if matches!(result, Ok(StoreRepair::Repaired { .. })) {
        let opened = Instant::now();
        engram_store::EngramStore::open(&descriptor).expect("the repaired store opens");
        println!("opened again in {} ms", opened.elapsed().as_millis());
    }
}
