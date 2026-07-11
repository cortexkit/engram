//! ck-engram — the wire binary for CortexKit's engram module.
//!
//! Spike scaffold: the --version probe contract is live (it must print
//! before ANY runtime setup — fleet-wide E2E provenance rule); HELLO
//! registration and the ManagementSurface land with the module slice.

fn main() {
    // Fleet contract: `ck-engram <version>`, one line, exit 0, BEFORE any
    // runtime setup. E2E harnesses probe this to verify which binary
    // they spawned; nothing may run ahead of it.
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("--version") {
        println!("ck-engram {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    eprintln!(
        "ck-engram {}: spike scaffold — module wiring lands after the \
         DO state machines prove out (design doc §18 suite 4)",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(1);
}
