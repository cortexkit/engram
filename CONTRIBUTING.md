# Contributing to Engram

## Open an issue before writing code

Every change starts with an issue. Describe the problem and wait for an
explicit go from a maintainer before starting a pull request. Discussing the
change first lets maintainers and contributors settle what belongs in the
project before anyone invests in an implementation.

A good bug report names the affected version, platform, command or operation,
expected result, and actual result. For a design change, describe what the
current behavior prevents you from doing. Never attach credentials, recovery
codes, connection files, backup data or private repository contents. Report
security issues privately as described in [SECURITY.md](SECURITY.md).

## Build and check your change

Use stable Rust with `rustfmt` and `clippy`. Build the module with
`cargo build --locked -p engram-module --bin ck-engram`. The committed lockfile
pins dependencies; make any needed dependency update explicit in your pull
request. No sibling repository checkout is required.

- Run `scripts/check-file-sizes.sh`, `cargo fmt --all --check` and `cargo lint`.
- Run `cargo wasm` when changing `engram-core` or `engram-worker`. Install the
  target first with `rustup target add wasm32-unknown-unknown`.
- Run focused tests for the behavior you changed. For example,
  `cargo test --locked -p engram-core --test it filetree_packing` tests the
  packing integration module. For a bug fix, include a regression test that
  fails without the fix.
- Tests that start the local Worker need Node.js (CI uses Node 24) and
  `npm ci --prefix engram-worker --ignore-scripts`. See [CI.md](CI.md) for
  the checks and test slices run in CI.

Train, staging and deployment scripts are for maintainers. You do not need
access to a deployed service to build the module or use the local test harness.

## Find your way around

- [ARCHITECTURE.md](ARCHITECTURE.md): how the local module and cloud fit together.
- [STRUCTURE.md](STRUCTURE.md): where code and tests go.
- [SESSION_WRITER_CONTRACT.md](SESSION_WRITER_CONTRACT.md),
  [AGENT_MOVES.md](AGENT_MOVES.md) and [RESTORE_CONTRACT.md](RESTORE_CONTRACT.md):
  interfaces and guarantees other modules rely on.
