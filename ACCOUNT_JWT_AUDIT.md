# Account-JWT dependency audit

Audit base: `808b8dcf7e9450d2f75c28977c8df1e99dfd3836`.

## Enumeration and oracle

`aft_zoom` with `callgraph:true` on `engram-module/src/main.rs::cloud_target` reported 32 call sites. I reconciled that number with an exact lexical search: 39 matches are 32 calls, the `cloud_target` definition, and six test-only `direct_cloud_target` substring matches (one definition and five calls). One of the 32 real calls is itself in an in-file unit test, despite the non-test call-graph request. The production result is therefore **31 call sites in 26 symbols**, plus one unit-test call. The table retains all 32 rows so the reported count is fully reconciled rather than silently dropping the indexed test.

The current v2 forwarding authority is `engram-worker/src/lib.rs::account_route_credential_denial`: account JWTs are admitted on `lifecycle`, `recovery`, `chain`, and `state`, while `publish`, `roster`, `restore`, `session`, `sync`, `reclamation`, `generations`, and `purge` require device-scoped Worker tokens. Worker tokens are refused on `lifecycle` and `recovery`. Purge execution consumes a prior account-JWT-authorized lifecycle request; neither credential can both request and execute purge by itself. Device authentication and wrapper storage use their separate account-JWT entrypoints, and unauthenticated sync has its own admission path. The generic v1 operation and GC-delete routes are retired; the table below records calls at the historical audit base.

Legend: **A** = worker-admitted, **D** = worker-denied. A `MINT` row marked “existing” already obtained a worker token before the relevant call and required no patch. Line numbers are the call sites on the audit base, before this report's edits.

## Complete 32-call-site table

| # | Caller and base line | Edge routes / signed operations reached | Verdict | Disposition |
|---:|---|---|---|---|
| 1 | `retention_set` 2373 | `POST device-auth` A; `GET chain` A; `GET state` A; `POST op` **24 RetentionPolicySet D** | **KEEP-JWT** | Untouched. The policy mutation must retain a human JWT. Existing `signed_op_fresh` also tries a worker token during preparation; that token cannot authorize op 24 and is a separate design defect, not a reason to change this builder. |
| 2 | `rescue` 2405 | `POST device-auth` A; `GET chain` A; `GET state` A; `POST op` 23 ManifestRescue A | **MINT** | Existing `signed_op_fresh` calls `sync_and_mint` before the rescue. |
| 3 | `retire` 2427 | `POST device-auth` A; `GET chain/state/registry-projection` A; ops 7/9 LeaseAcquire/Release A, 1 ControlHeadCas A, 22 ManifestRetire A; phase D may call `POST gc-delete` **D** | **MIXED** | Untouched. Scheduled Q/D work mints, but phase D also reaches the independently denied delete drain. |
| 4 | `enroll_approve` 2857 | `POST device-auth` A; `GET chain` A | **MINT** | Patched. The already-enrolled approving device can mint before its first chain read. |
| 5 | `enroll_approve` 2935 | `POST device-auth` A; `GET chain/state` A; `POST op` 1 ControlHeadCas A; chain readback A | **MINT** | Patched. |
| 6 | `enroll_complete` 3165 | `GET chain` A | **KEEP-JWT** | Untouched bootstrap path: the new device has no installed keystore from which to mint until the transfer is verified. |
| 7 | `revoke` 3271 | `POST device-auth` A (including projected WAL head); `GET chain` A; when not landed, `PUT wrapper` A, `GET state` A, `POST op` 1 ControlHeadCas A; chain readback A | **MINT** | Patched WAL-resume branch, including projected-head mint recovery. |
| 8 | `revoke` 3306 | None; configuration predicate only and the target is discarded | **MINT** | No edge dependency and no patch required. |
| 9 | `revoke` 3319 | `POST device-auth` A; `GET chain/state` A; `POST op` 1 ControlHeadCas A; `PUT wrapper` A | **MINT** | Existing normal path minted, including pending-record projected-head fallback. `put_wrapper` was corrected to use the minted bearer rather than hard-wiring the JWT. |
| 10 | `recovery_confirm` 3868 | `POST device-auth` A; `GET chain/state` A; `POST op` 1 ControlHeadCas A; chain readback A | **MINT** | Patched. Recovery has already installed the witnessed bootstrap device before this rekey step. |
| 11 | `purge` 4167 | `POST device-auth` A; `GET chain/state` A; `POST op` **13 AccountPurgeRequest D**; `DELETE purge` A; `GET purge/status` A | **MIXED** | Untouched. The human JWT authorizes the request; the worker token drives the long sweep. |
| 12 | `quota_set` 4380 | `GET chain/state` A; `POST op` **21 QuotaAdjust D** | **KEEP-JWT** | Untouched human-gated fleet-management mutation. |
| 13 | `session_admit` 4462 | `POST device-auth` A; `GET session/token` A; `GET session/status` A; writer object/tail and authorize/session-op paths A (including op 15 TokenHeadCas) | **MINT** | Existing best-effort `ensure_worker_token` runs before session reads and writer work. |
| 14 | `session_stop_eval` 4848 | `POST device-auth` A; `GET state` A; `GET session/status` A | **MINT** | Existing gated `ensure_worker_token`. |
| 15 | `session_seed_fence` 4904 | `POST device-auth` A; `GET session/token` A; referenced `GET o/:id` A when needed | **MINT** | Existing gated `ensure_worker_token`. |
| 16 | `session_register` 4983 | `POST device-auth` A; `GET state` A; `POST session-register` A | **MINT** | Patched. |
| 17 | `session_handoff` 5052 | `POST device-auth` A; `GET session/status` A; writer/session routes A; `GET state` A; lease release op 9 A | **MINT** | Existing gated `ensure_worker_token`. |
| 18 | `session_force_take` 5137 | `POST device-auth` A; `GET state` A; `POST authorize-session-op` / session op for op 7 LeaseAcquire A; `GET session/status/token` A | **MINT** | Patched. |
| 19 | `session_park_repair` 5280 | `POST device-auth` A; optional `GET state` A; lease acquire/session routes A; verification `GET session/token/state` A | **MINT** | Existing gated `ensure_worker_token`. |
| 20 | `session_fork_publish` 5371 | `POST device-auth` A; `GET state` A; `POST session-register` A | **MINT** | Existing gated `ensure_worker_token`. |
| 21 | `session_retire` 5442 | `POST device-auth` A; `GET session/status` A; `GET state` A; authorize/session op 15 TokenHeadCas A; lease release op 9 A | **MINT** | Existing gated `ensure_worker_token`. |
| 22 | `cloud_worker_target_or_reason` 8174 | `POST device-auth` A | **MINT** | This helper is the minting constructor itself. |
| 23 | `backup_verify` 8651 | `POST device-auth` A; `GET chain` A; `GET o/:id` A | **MINT** | Patched. |
| 24 | `recover` 8811 | `GET chain` A; `GET wrapper` A; `GET state` A; `POST op` 1 ControlHeadCas A | **KEEP-JWT** | Untouched total-loss bootstrap: no device keystore exists before these calls, so there is no credential from which to mint. |
| 25 | `restore_unit_generation` 11556 | `POST device-auth` A; `GET chain` A; `GET o/:id` A | **MINT** | Patched (`restore.unit` surface). |
| 26 | `restore_run` 11694 | `POST device-auth` A; `GET chain/state/o/:id` A; ops 14 RestorePin and 18 RestorePinRelease A | **MINT** | Existing fix at the audit base: worker target first, JWT target fallback. |
| 27 | `gc_run` 12215 | `POST device-auth` A; `GET chain/state/gc-preview` A; ops 5/6/7/8/9 and 1 A; may call `POST gc-delete` **D** | **MIXED** | Untouched. The GC worker work mints, but the drain route remains account-JWT-only. |
| 28 | `capture_scheduler_tick_with_evaluation` 13636 | `POST device-auth` A only; target is a credential probe and is dropped | **MINT** | Existing explicit `ensure_worker_token`. |
| 29 | `capture_scheduler_tick_with_evaluation` 13655 | None; configuration predicate only and target is discarded | **MINT** | No edge dependency and no patch required. |
| 30 | `scheduler_loop_with_params` 13979 | `POST device-auth` A only; target is a publish-eligibility probe and is dropped | **MINT** | Existing explicit `ensure_worker_token` on the blocking pool. |
| 31 | `scheduler_loop_with_params` 14014 | None; configuration predicate only and target is discarded | **MINT** | No edge dependency and no patch required. |
| 32 | unit test `worker_token_cache_is_bound_to_mint_credentials` 19333 | `POST device-auth` A | **MINT (TEST)** | Excluded from the production count; retained solely to reconcile the indexed 32. |

## Changed surfaces and expired-JWT tests

Seven production surfaces were missing a usable worker token on at least one worker-admitted path:

- `enroll_approve` — `enroll_approve_survives_an_expired_account_jwt`
- `revoke` WAL resume — `revoke_resumes_rotation_wal_with_an_expired_account_jwt`
- `revoke` wrapper upload — `revoke_wrapper_upload_uses_a_worker_token_with_an_expired_account_jwt`
- `recovery_confirm` — `recovery_confirm_survives_an_expired_account_jwt`
- `session_register` — `session_register_survives_an_expired_account_jwt`
- `session_force_take` — `session_force_take_survives_an_expired_account_jwt`
- `backup_verify` — `backup_verify_survives_an_expired_account_jwt`
- `restore.unit` — `restore_unit_survives_an_expired_account_jwt`

Every test calls `SimCloud::expire_account_jwt()` before the audited surface. SimCloud was minimally extended for the previously uncovered successful `session-register`, lease-acquire, empty-session-token, and quota-headroom paths. Mutation runs that individually reverted each builder (and the wrapper bearer) produced the named `401 Rejected(... invalid_token ...)` assertion; the exact failing assertions are recorded in the delivery's mutation evidence.

## KEEP-JWT and MIXED surfaces

**KEEP-JWT**

- `retention_set`: signed op 24 is explicitly worker-denied.
- `quota_set`: signed op 21 is explicitly worker-denied.
- `enroll_complete`: bootstrap device has no installed keystore before cloud-chain verification.
- `recover`: total-loss bootstrap has no device key before chain/wrapper recovery.

**MIXED**

- `retire`: admitted retirement work plus denied `/gc-delete` during phase D.
- `purge`: denied op 13 grants authority, then admitted `DELETE /purge` executes it.
- `gc_run`: admitted GC planning/execution plus denied `/gc-delete` drain.

No KEEP-JWT or MIXED builder was changed.

## Session-specific result

Before this audit, `session_admit`, `session_handoff`, `session_seed_fence`, and `session_stop_eval` already called `ensure_worker_token` before their unattended cloud work. `session_register` and `session_force_take` did not; both now use the worker-target-first/JWT-fallback builder. `session_status` is local-store-only and makes no edge call. The scheduler's session driver constructs its target outside `cloud_target`, so it was not one of the 32 indexed calls.

## Gates

- `cargo fmt --all` — passed (no output).
- `cargo gate -p engram-module --bins` — passed: `297 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out`.
- `cargo lint` — passed: workspace clippy finished the `dev` profile with `-D warnings`.

`Cargo.lock` remained unchanged.
