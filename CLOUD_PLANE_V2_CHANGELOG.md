# Cloud Plane v2 — per-draft changelogs (panel findings and folds)

Part of the draft in `CLOUD_PLANE_V2.md`. Newest first.

## Draft 10 changelog (second read-back: NO blocker; seven MATCH, one naming residue, one narration gap)

| Finding | Draft 9 defect | Draft 10 |
|---|---|---|
| item 8 publish re-plan | the draft never said how publish avoids a refused id; one seat assumed content-addressed ids and called it a wedge | stated: publish ids are RANDOM per seal (today's `mint_object_id`), the dedup map is local, a re-plan mints a fresh id — the publish analogue of the session `claim_seq` advance (§5.2, §5.8) |
| item 4 ledger set | `Quarantined-referenced` named a state that does not exist (quarantine moves entry_state only) | counted set is {Claimed, Live, DeletePending, ProtectedUnknown} (§5.8) |
| item 5 residue | one `claim_seq` left in the episode bullet | `episode_seq` (§7.3) |

Panel nine's verdict: "Explicitly: no finding here blocks implementation." Design frozen for the spec campaign at this commit unless a reader finds otherwise.

## Draft 9 changelog (read-back panel: sections 5 vs 7.3 restatements)

| Finding | Draft 8 defect | Draft 9 |
|---|---|---|
| B-reuse hold | §5.6 promised open reservations protect reused ids, but `open_holds_on` indexed PENDING rows and a Reuse claim creates none — a reused Live object at refcount 0 was claimable between ClaimBatch and Commit | `reservation_holds (pub_id, object_id, kind)` written per admitted member in the claim transaction, Upload and Reuse alike; `open_holds_on` reads it; released at Commit/abort/expiry (§2, §5.6, §7.3) |
| M-Deleting | §4 folded `Deleting` into protection; §7.3 declared it non-protective and cited a §2 enumeration §2 never gave | the protective set is enumerated ONCE in §2; `Deleting` is outside it; §4 and §7.3 reference it by name (§2, §4, §7.3) |
| M-vacuous predicate | §7.3's admission clause `now + M > expiry + M` reduced to `now > expiry`; §5.3 carried no duration rule | §5.3 owns the rule: refuse to begin when `now + M > expiry`, abort a write still open at `expiry + M`; §7.3 references it (§5.3, §7.3) |
| M-names | delete tokens and intent keys spelled the episode field `claim_seq`; a ledger row extended a session recovery rule to publish | `episode_seq` throughout; the refusal row split into session (advance claim_seq) and publish (re-plan by pub_id) (§5.8, §7.3, §7.5) |
| M-owners | §7.4 asserted one owner per machine without mapping normal progress vs deadline | exhaustive ownership table, client-driven machines named with their deadline owners (§7.4) |
| Minor | §10 still headed draft 7; open question 2 stale | rewritten (§10) |

## Draft 8 changelog (seventh panel, section 7 — first round with NO blocker)

| Finding | Draft 7 defect | Draft 8 |
|---|---|---|
| M-bound unnamed | `MAX_EDGE_UPLOAD_MS` had no value or sizing rule, and the review premise (5 MiB largest body) was wrong — the edge admits 16 MiB + 64 | 180 s, sized against `MAX_PUT_BYTES`, invariant `≥ client timeout + edge write window`, admission predicate stated (§7.3) |
| M-episode seq | the delete token / intent-key `claim_seq` had no allocation discipline; reuse would let a stale revoke erase a fresh intent | per-account monotone never-reused `delete_episode_seq` in Registers, disjoint from session and publish sequences (§7.3) |
| M-driverless revoke | `DeleteIntentRevoke` was a durable queued obligation with no task kind — the abandoned-machine class §7.4 forbids | `pending_revokes` drained by an `intent_revoke` task kind ordered after `delete_execute` (§7.3, §7.4) |

The seventh panel (two runs, thin seating) found NO blocker across sections 1-6 (run 1) and section 7 (run 2). Remaining before implementation: a read-back of §5.3/§5.5/§5.6/§5.8 against §7.3's restatements by a reader holding both in one package, and a second seat on section 7.

## Draft 7 changelog (sixth panel)

| Finding | Draft 6 defect | Draft 7 |
|---|---|---|
| B-binding drift | rule (a) assumed the retry presents the same `(claim_seq, id, binding)`; the writer repacks to the current watermark (new `last_seq`, new id) and seals under the current key (same id, new `wire_b3`); rule (b) named two refusals and the shipped `UploadError` cannot carry any | durable immutable `PendingTailClaim` per attempt; rule (a) is a CAS on the FULL binding with a fresh expiry; the terminal set adds `object_id_bound_differently` and `claim_seq_conflict`; typed wire codes and `UploadError` variants are named as build obligations (§5.8) |
| M-expiry refresh | re-adoption did not refresh the claim expiry, so a stale row was immediately expirable again | re-adoption installs a fresh expiry; liveness property carries its fairness qualification (§5.8) |
| M-late PUT vs confirm | an edge PUT admitted at expiry−ε could land after the executor's delete and be hidden by `Deleted` | confirm waits `expiry + MAX_EDGE_UPLOAD_MS` and the executor heads R2 after its delete; edge refuses receipts that would outlive the bound (§7.3, §5.3) |
| M-provenance | HeadCas admitted any pending row with a matching binding, so a session tail could be named into a publish closure | pending rows are admitted only when claimed by the committing `pub_id`; session claims are never closure members (§5.4) |
| M-stale intent | an unclaimed row returning to Live left its `DeleteIntent` in R2 for a later reconstruction to re-apply | leaving `DeletePending` queues an idempotent intent revoke; step 1 treats an absent intent object as never written (§7.3, §7.5) |

## Draft 6 changelog (fifth panel)

| Finding | Draft 5 defect | Draft 6 |
|---|---|---|
| B-session wedge | abort → `DeletePending`; the writer's retry reuses `(claim_seq, id)` and hits `delete_pending_reuse` forever; today `abort_session_claim` removes the row and that is the healing path | matching `(session_ref, claim_seq, binding)` RE-ADOPTS an unclaimed session row to `Claimed`; `delete_pending_reuse`/`retired_id` are typed refusals the writer answers by advancing `claim_seq`; liveness property stated (§5.8) |
| M-unclaimed exit | `DeletePending(unclaimed)` rows had no execution path to confirm and no exit to Live | `delete_claim` walks them totally, driven by §7.4: token past grace, else back to Live/ProtectedUnknown; session rows eligible at claim expiry (§7.3) |
| M-step-4 Lost | reattest recorded pending-delete members as `Lost`, so restored pins had nothing to attach to — defeating the pin-window fix | only CONFIRMED-deleted members are Lost; unclaimed members get support and pins like Live, and the post-unfreeze re-claim decides them (§7.5) |
| M-ProtectedUnknown | refcount-0 `ProtectedUnknown` objects never re-entered candidacy after a pin release | `ProtectedUnknown` with a known binding re-enters §7.3 automatically on protection lapse; `ReclaimUnknown` only for objects no surviving device attests to (§7.3) |
| Minor idempotent re-claim | no table row for the same-binding session retry | added (§5.8) |

## Draft 5 changelog (fourth panel)

| Finding | Draft 4 defect | Draft 5 |
|---|---|---|
| B-reconstruction pin window | step 2 queued a fenced `delete_execute` before step 4 rebuilt pins; the executor checked token equality only | surviving-payload-with-intent → `DeletePending(unclaimed)`, no token, not executable; freeze set before any step-2 task is schedulable; RE-CLAIMED after unfreeze through the full §7.3 predicate against rebuilt rows; the executor re-runs the protective predicate before every delete (§7.3, §7.5) |
| M-session rows | §5.8's table omitted the session family; "one increment site (Reserve)" false for session claims; session abort refunded and removed the row (a second decrement site) | session rows added; session abort/expiry redefined as `Claimed → DeletePending` (no refund); the counting rule restated as first-admission increments once, delete-confirm decrements once (§5.8) |
| M-protective set | §7.3 re-check enumerated `Retained`/`Quarantined` only, omitting the transitional states §2 promised were protective | the protective set is defined once in §2 and referenced by name; only `Retired`, `Lost`, `Deleting` are non-protective (§7.3, §4) |
| M-staged rollback | an aborted multi-page staging held refcounts and protection forever | `expiry_sweep` rolls a `Staged` settlement back page-wise (§5.5) |
| M-trait journal reads | JournalAppend's fences had no declared read | `journal_tail`, `journal_record`; `nonce_seen`/`expired_nonces` named to their fences (§2) |
| Minor §6 q4 | resolved in the draft's favour but unstated | stated: the GET consults no roster, so no enumeration oracle (§6) |
| ProtectedUnknown | reconstruction-admitted objects were outside the §5.8 state set | added to the counted set (§5.8) |

## Draft 4 changelog (third panel)

| Finding | Draft 3 defect | Draft 4 |
|---|---|---|
| B-quota | allotment debited at claim AND at commit; expiry tombstones decremented `used_bytes` for never-counted rows; abandoned Upload claims on a finalised reservation had no transition | ONE invariant (§5.8) with every operation's effect derived from it; Commit partitions claims into adopted/abandoned/released; every `DeletePending` row was counted, so delete-confirm always decrements |
| B-reconstruction | write-before-delete evidence + surviving payload = a cut the kept code refuses; reattest of a generation with pre-crash-deleted objects deadlocked the freeze | `DeleteIntent` vs `DeleteConfirmed`; evidence replayed BEFORE inventory admission; surviving-payload-with-intent → fenced `DeletePending`; reattest records `Lost` entries and completes; human revoke is the named escape (§7.5) |
| B-visibility | "invisible until commit" vs "one transaction" cannot both hold for 2^28 membership rows | atomic visibility by STATE: transitional states `Staged`/`Retiring`/`Rescuing`/`Deleting` written page-wise, protecting from the first page, excluded from scans, one bounded flip at commit; invariants over settled states; scheduler drives abandoned tasks (§2) |
| M-generation deletion | unspecified; could remove the reverse index a pin lookup needs | `gc_generation` task after `delete_execute`; CAS into `Deleting` that `PinSet` refuses; ordered preconditions (§4.2) |
| M-trait | `pins_on`/`generation_entries`/`generations_by_manifest` unpaged; no object→open-hold read; no release/retired reads | cursors everywhere; `open_holds_on`, `retired`, `floor_release` added and named in the fence list (§2) |
| M-device floor | no release for a stranded device's newest generation | the per-device floor blocks whole-generation retirement only; per-entry release empties it entry by entry; no single-op device release by design (§7.3) |
| M-sync burn / pre-crypto work | an unenrolled self-signer could consume a captured challenge; invalid-signature floods were unbounded | challenge bound to the intended signer's key at issuance; consumed only after roster membership; per-`(account, source)` limit charged before any cryptography (§6) |
| M-scheduler kinds | rescue/reattest had no driver | task kinds enumerated for every resumable machine (§7.4) |

## Draft 3 changelog (second panel)

| Finding | Draft 2 defect | Draft 3 |
|---|---|---|
| B2 rescue multiplicity (still open) | retirement DELETED `entry_support`, so rescue could not rebuild multiplicity: retire A, rescue A, retire B → refcount 0 with A retained | membership is IMMUTABLE; lifecycle is `entry_state` on the roster row; retire/rescue are CAS transitions that recompute `active_entries` from membership; two invariants asserted after every op (§4) |
| B1 settlement existence (regressed) | a pending row was treated as proof of a PUT; HeadCas flipped rows Live with no bytes in R2; expiry cannot catch a finalised row | the DO itself issues `R2.head` per uploaded member at settlement and requires size + custom-metadata digest to match the row; reuse is classified at claim and never debited; `Content-Length` mandatory (411); staged hold protects claimed ids (§5) |
| B3 sync first-presenter | a capture-and-block attacker presenting first got the read token | no token: the signed sync request's RESPONSE is sealed to an ephemeral key carried in the envelope; a replay yields ciphertext for the victim's key; challenge is stateless on issuance and consumed only after signature verification (§6) |
| B-floor authority | device-signed `Excluded` could release a last-copy floor; revocation's effect on floors unstated | `Excluded` is metadata only; `ReleaseEntryFloor` on `/lifecycle` (human) is the only release; floors are retention rows, not roster-derived; revocation moves nothing (§7.1) |
| M-trait | no roster / newest-Captured / reverse-pin / session / staged / rate reads | added, and every kept fence re-derived by name against a declared read (§2) |
| M-budget | budget by distinct ids; retirement of a large generation could fail forever | budget by EFFECTS; retirement, rescue, reattest are resumable state machines; admission limits at Reserve bound page counts (§2) |
| M-edge buffering | claimed `objects.rs` bounds the buffer; it admits a missing `Content-Length` | 411 on missing/malformed length; read ≤ wire_len+1, EOF at exactly wire_len (§5.3) |
| M-dedup quota | reuse claims could be debited and never refunded | Reuse never debits; receipts classify Reuse vs Upload (§5.2) |
| M-session settlement | "the session DO flips them Live" named no cross-DO contract | outbox + alarm kept; idempotent account transaction keyed by `(session_ref, claim_seq, binding)` with R2-head verification and late-settlement refusal (§5.7) |
| B5 residue | reconstruction ops had no route | `ReattestGenerations`/`ReattestEntries` on `/publish` under the freeze; `ReclaimUnknown` on `/lifecycle` (§3) |

## Draft 2 changelog (first panel)

| Finding | Draft 1 defect | Draft 2 |
|---|---|---|
| B1 settlement | ClaimBatch carried ids+bytes only; PUT bound to an existence attestation; expiry tombstones could not bind `wire_b3` | claims carry `(id, type, wire_len, wire_b3)`; the edge enforces length+digest at PUT; pending rows store the binding; HeadCas trusts rows, not the edge (§5) |
| B2 refcounts | +1 per generation-closure member, −1 per entry-closure member over an overlapping cover → zero with a live sibling; rescue double-counts | one currency: support rows per `(generation, object)` with an active-entry multiplicity; global refcount moves only when a generation's support crosses zero; rescue is a compare-and-transition (§4) |
| B3 completeness floor | "object-complete" is publisher-defined; the last copy of an omitted entry is unprotected | an authenticated per-generation entry roster with signed dispositions; a per-`(device, entry)` floor computable from rows; entry-scoped destructive retirement is DISABLED until the roster exists (§7) |
| B4 delete authority across awaits | alarm selects then deletes across R2 I/O; a rescue in between is deleted | claim into `DeletePending` with a delete token atomically before any yield; PinSet/reuse refuse past that boundary; token revalidated at delete time (§7) |
| B5 deletions break kept subsystems | session PUTs, the mint route, and reseed reconstruction all depended on deleted machinery | session route family + session claims (§3, §5); auth route row with the purge exemption (§3); server-owned deletion intent written BEFORE delete, and a reconstruction section (§7.5) |
| M-trait | trait lacked count/reverse-index/queue reads the kept fences need; "bounded" was a bind-parameter fact, not a memory fact | explicit keyed reads, a manifest→generations index, `pending_deletes(limit)`, capped request types, a per-op work budget, staged settlement above a closure size (§2) |
| M-sync replay | nonces are consumed only on success, so a captured-and-blocked envelope mints a read token to a non-holder | server-issued challenge bound into the envelope; nonce consumed on refusal too on this route; per-key rate limit (§6) |
| M-privacy | per-entry closures expose the overlap graph; pseudonym key lifecycle unstated | residual stated; pseudonym key pinned independent of `key_epoch` with a lifecycle (§4.3) |
| M-quota timing | when `used_bytes` drops was unspecified (three prior refund defects) | one rule: bytes leave `used_bytes` only at delete-confirm, atomically with the row transition; unused allotment refunded at HeadCas (§5, §7) |
| M-alarm ownership | retention alarm vs reconstruction alarm | one durable task scheduler; reconstruction/freeze has priority (§7.4) |
