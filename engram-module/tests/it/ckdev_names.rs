//! Tests must not run the module under the production name `ck-engram`.
//!
//! The production name is reserved for the installed module. This guard checks
//! that test sources stage Cargo-built executables with `ckdev_binary` before
//! spawning them, so a test cannot appear beside a live module as a second one.

#[test]
fn every_test_spawn_runs_the_ckdev_name() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    cortexkit_test_support::assert_test_binary_spawns(&[root.join("tests"), root.join("src")]);
}
