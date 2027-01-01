# Agent archive v1 replies

Each JSON file names the operation in `method` and gives the complete JSON
wire body in `reply`: either the `result` envelope or the route error. The
filename identifies the scenario. Replays and different causes that produce
the same wire reply normally share a sample. The hub-source abort samples
include a failed cut's second abort to record its repeat reply explicitly.

`status-upload-interrupted.json` records a hub upload that waits for its next
attempt after it lost the hub, and `status-upload-not-in-backup.json` one that
ended because its computer was removed from the backup.

`seal-with-owner.json` includes the owner and claim epoch on a seal request.
`release-archive-keep-copy.json` ends a cut after its live chat changed. In
`status-archive-kept-copy.json` the archive is released without a handoff.

These are not runnable requests. `<ticket>` never represents a live bearer
secret. `<upload-id>`, `<id-XX>` and `0` stand in for upload IDs, cut or archive
IDs and `createdAt` respectively. Non-empty ciphertext chunks and ciphertext
hashes in `archive.read` use `<ciphertext-bytes>` and `<ciphertext-sha256>`.
Empty bytes at EOF, stream plaintext bytes and stream digests are literal.

`cut-read-restore.json` records a restored stream with `floor: 0`.
`cut-read-restore-trimmed.json` records a stream whose source had trimmed its
prefix before sealing the archive. The receiver reports the retained floor,
and the digest still covers the full stream through `endOffset`.

The archive management success samples use a route stamped `alfonso-desktop`
by the daemon's test harness. The `*-untrusted-app.json` samples record
`operator_carrier_required` on an unstamped direct route to the same module.
`ticket-relay-forbidden.json` records the separate refusal for a relay claim.
The trusted `archive.delete` samples use the daemon's scripted operator check.
`delete-confirm-declined.json` records a decline for a previously restored
(`spent`) archive; `delete-confirm-presence-unavailable.json` records unavailable
presence for an unspent archive. In both cases the prompt appeared once, and
the file bytes and record stayed unchanged.

The `protection-*.json` samples record the session door's `archive.protection`
replies before a freeze: no backup account, usable account keys, a locked
vault, and a daemon-attested module caller other than Agents and Projects.

The discard samples were recorded on the computer that wrote the archive,
with cloud backup off. Discard is refused while the archive's cut still
holds the stream. After `cut.release` hands the sessions off on this
computer, discard deletes the local copy of the stream. The cloud stand-in sees
no requests. The file stays byte-identical across both calls and restores on
another store, returning the original plaintext and digest.

The contract test runs the real module with local stores and compares the
complete set of observed JSON values, rejecting changed, missing or extra
samples. The takeover disk-space case uses a sparse file and runs on Unix.
The import disk-space refusal has the same wire body at begin and append.
To inspect an intentional wire change without rewriting these files,
export `ENGRAM_ARCHIVE_SAMPLE_OUTPUT` with an absolute path for the generated
filename-to-reply map and run:

```sh
cargo test --locked -p engram-module --test archive_contract_samples \
  archive_contract_samples_match_production_replies -- --exact --test-threads=1
```

Review the changed replies before copying entries out to sample files. Unset
`ENGRAM_ARCHIVE_SAMPLE_OUTPUT` for the comparison run.
Use `archive_delete_requires_operator_confirmation` in place of
`archive_contract_samples_match_production_replies` to capture or compare just
the `delete-confirm-*.json` samples.
Regenerate `SHA256SUMS` from this directory after updating the samples or README:

```sh
(export LC_ALL=C; shasum -a 256 README.md *.json > SHA256SUMS)
```
