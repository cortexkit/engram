//! Opens a copy of an engram store with this build's migrations, so a release
//! can be rehearsed against real data before it is placed. Never point it at
//! the live store: opening applies migrations and any one-time wipe they
//! schedule.
//!
//! Usage: `cargo run -p engram-store --example rehearse_open -- <dir holding store.db>`

use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

fn main() {
    const USAGE: &str = "usage: rehearse_open [--help] <dir holding store.db>\nOpen a copy of an engram store with this build's migrations. Never point it at the live store.";
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        std::process::exit(0);
    }
    for arg in &args {
        if arg.starts_with('-') {
            eprintln!("unknown option `{arg}`");
            std::process::exit(2);
        }
    }
    let dir = match args.first() {
        Some(dir) => dir.clone(),
        None => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    let path = std::path::Path::new(&dir).join("store.db");
    assert!(path.exists(), "no store.db in {dir}");
    let descriptor = StorageDescriptor {
        module_id: "engram".to_string(),
        storage_namespace: "default".to_string(), // Match the daemon's HELLO_ACK owner.
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().to_string(),
        },
    };
    let started = std::time::Instant::now();
    match engram_store::EngramStore::open(&descriptor) {
        Ok(_) => println!("opened in {} ms", started.elapsed().as_millis()),
        Err(e) => {
            eprintln!(
                "open failed after {} ms: {e}",
                started.elapsed().as_millis()
            );
            std::process::exit(1);
        }
    }
}
