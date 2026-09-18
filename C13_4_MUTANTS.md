# C13-4 cargo-mutants report

All commands ran from the repository root with cargo-mutants 27.1.0. The workspace has sibling path dependencies, so the valid runs use `--in-place`; an initial copied-worktree baseline could not resolve those siblings and was discarded before any mutant ran.

## Core sync, reclamation, and reconstruction

Initial invocation (120-second test timeout, 180-second build timeout):

```text
cargo mutants --in-place -p engram-core \
  -f 'engram-core/src/cloud/sync.rs' \
  -f 'engram-core/src/cloud/reclamation.rs' \
  -f 'engram-core/src/cloud/reconstruction.rs' \
  --timeout 120 --build-timeout 180 --caught \
  --output /tmp/c13-4-mutants-core
```

The initial run found 126 mutants: 60 caught, 45 missed, and 21 unviable. After adding boundary and independent-arm tests, two `--iterate` reruns used the same files, timeouts, and output directory. The first reran 45 mutants and caught 41; the second reran the remaining four and caught all four. Final result: every one of the 105 viable mutants was caught; 21 mutants were unviable at compile time. No `MISSED` outcome had a no-run result.

| Guard | Caught mutant control | Test that went red |
|---|---|---|
| quota equality and delete-confirm-only accounting | replace `assert_quota_invariant` with `Ok(())`; invert quota comparison | `quota_and_reclamation_guards_cover_independent_refusal_arms`; `page_map_chain_retires_and_quota_moves_only_at_delete_confirm` |
| strict pin expiry and support/refcount decrement | replace `>` with `==`, `<`, or `>=`; delete negative deltas | `demotion_uses_strict_pin_expiry_and_decrements_support` |
| delete claim state/refcount/age/hold/pin arms | replace independent `||` arms with `&&`; invert candidate and protection predicates | `quota_and_reclamation_guards_cover_independent_refusal_arms`; `page_map_chain_retires_and_quota_moves_only_at_delete_confirm` |
| delete confirmation and generation deletion preconditions | replace independent `||` arms with `&&`; delete token/state and retired-entry guards | `quota_and_reclamation_guards_cover_independent_refusal_arms`; `page_map_chain_retires_and_quota_moves_only_at_delete_confirm` |
| reconstruction freeze, intent binding, reattestation completion, restored support and pin | delete required-device/freeze fields; weaken binding `&&`; delete insertion and restored-pin guards | `do_loss_replays_intent_freezes_reattests_and_restored_pin_refuses_reclaim`; `reconstructed_payload_admission_is_exactly_idempotent`; `repeated_reattestation_does_not_duplicate_support_or_pin_effects`; `row_backed_reconstruction_restores_pin_before_unfreeze` |
| challenge key binding, expiry, and freshness | replace `verify_request` with `Ok(())`; weaken `||`; mutate strict boundary comparisons | `challenge_is_bound_to_the_intended_device_key`; `challenge_expiry_and_freshness_boundaries_are_inclusive_only_at_the_limit` |
| response sealing, signer pseudonym, transcript, HPKE labels/key/nonce, and forgery rejection | replace pseudonym/tag/transcript/HPKE outputs with constants; invert low-order and nonce guards | `stale_jwt_less_device_learns_current_head_only_from_sealed_sync` |

## Session terminal refusal contract

Production-package invocation (180-second test and build timeouts):

```text
cargo mutants --in-place -p engram-module \
  -f 'engram-module/src/session/writer.rs' \
  -f 'engram-module/src/session/lease_driver.rs' \
  -F 'UploadError::from_status_body|UploadError::consumes_pending_claim|upload_cloud_error' \
  --timeout 180 --build-timeout 180 --caught \
  --output /tmp/c13-4-mutants-session
```

This run found 14 mutants: four caught, eight missed because Cargo's default package test set does not run example tests, and two unviable. The eight missed guards were rerun against the contract's required example target with a 120-second test timeout and 180-second build timeout:

```text
cargo mutants --in-place -p engram-module \
  -f 'engram-module/src/session/writer.rs' \
  -F 'delete_pending_reuse|retired_id|object_id_bound_differently|claim_seq_conflict|cloud_plane_version_mismatch|replace > with >= in UploadError::from_status_body|UploadError::consumes_pending_claim' \
  --cargo-arg=--example --cargo-arg=broca_harness \
  --timeout 120 --build-timeout 180 --caught \
  --output /tmp/c13-4-mutants-session-harness
```

All eight rerun mutants were caught. Final result: every one of the 12 viable terminal-contract mutants was caught; two were unviable at compile time.

| Guard | Caught mutant control | Test that went red |
|---|---|---|
| HTTP status plus body-code mapping for every closed variant | delete each typed match arm; replace decoder with its default result | `session_terminal_variants_have_one_scenario_and_pinned_schedules` |
| positive `retryAfterDoMs` requirement | replace `> 0` with `== 0`, `< 0`, or `>= 0` | `session_terminal_variants_have_one_scenario_and_pinned_schedules` |
| terminal claim consumption versus retry preservation | replace `consumes_pending_claim` with constant true or false | `session_terminal_variants_have_one_scenario_and_pinned_schedules` |
| cloud transport status/body decoder handoff | delete the `CloudError::Rejected` arm | `batch_floor_after_authorization_persists_ack_and_unblocks_the_next_gateway_cas` |
