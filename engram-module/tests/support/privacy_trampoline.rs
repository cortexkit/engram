//! Test-only macOS privacy trampoline for the integration harness.
//!
//! On macOS the subc supervisor launches every module through a small helper
//! binary, so the system attributes the module's privacy prompts to the module
//! rather than to the daemon. The integration harness embeds the supervisor in
//! its own test process, so it must supply that helper itself; production
//! launches go through `ck-subc`, which is its own trampoline. Never staged or
//! shipped: release staging copies only `ck-engram`.

fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    // Returns only when the arguments are not a trampoline invocation.
    subc_os::privacy_identity::trampoline_main(&args);
    // Anything else is refused rather than run, so a misconfigured harness
    // fails loudly instead of executing an arbitrary command.
    std::process::exit(2);
}
