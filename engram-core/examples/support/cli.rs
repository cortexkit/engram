//! Shared `--help` and unknown-option handling for offline example tools.
//!
//! Every example prints its own usage and exits 0 before opening anything
//! when `--help` or `-h` appears anywhere, and refuses an unknown option by
//! name with exit 2. The helper lives under the examples directory so the
//! WebAssembly worker build (engram-worker) never compiles it.

/// Whether an argument asks for help.
#[allow(dead_code)]
pub fn is_help(arg: &str) -> bool {
    arg == "--help" || arg == "-h"
}

/// Whether any argument asks for help. Call this before opening anything so
/// `--help` is never mistaken for a positional path.
#[allow(dead_code)]
pub fn wants_help(args: &[String]) -> bool {
    args.iter().any(|arg| is_help(arg))
}

/// Print the example's usage to stdout and exit 0.
#[allow(dead_code)]
pub fn print_help_and_exit(usage: &str) -> ! {
    println!("{usage}");
    std::process::exit(0);
}

/// Print `usage` and exit 0 when any argument is `--help` or `-h`.
#[allow(dead_code)]
pub fn check_help(args: &[String], usage: &str) {
    if wants_help(args) {
        print_help_and_exit(usage);
    }
}

/// Refuse an unknown option by name with exit 2.
#[allow(dead_code)]
pub fn refuse_unknown(arg: &str) -> ! {
    eprintln!("unknown option `{arg}`");
    std::process::exit(2);
}
