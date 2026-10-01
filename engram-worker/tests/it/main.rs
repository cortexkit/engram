// Each suite mounts rows_sql beside its own host SQL adapter. Sharing one module
// would remove the per-suite copies of its embedded tests from the test inventory,
// so retain those copies when combining the suites into one binary.
#![allow(clippy::duplicate_mod)]

mod publish_v2;
mod reclamation_scheduler;
mod reclamation_v2;
mod rows_v2;
mod session_v2;
mod usage_metering;
