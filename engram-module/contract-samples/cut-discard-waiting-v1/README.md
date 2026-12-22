# Cut discard waiting v1 samples

Each JSON file contains the request's `method` and `params`, plus the full
body of a Response (`reply`) or Error (`error`) frame from `session-door`.
Retry classes are documented in the [session writer contract](../../../SESSION_WRITER_CONTRACT.md#cut-method-refusals);
they are not sent on the wire.

The caller is `reserved:entorhinal` except in `05-caller-forbidden.json`,
where the caller is `reserved:cerebellum`.

| File | Scenario |
| --- | --- |
| [`01-waiting.json`](01-waiting.json) | A released receiver cut delivered `prefix` and the participant has not written to the stream. Discard succeeds with `floor: 6`. |
| [`02-repeated.json`](02-repeated.json) | The same request succeeds after the stream has been discarded. |
| [`03-written-after-import.json`](03-written-after-import.json) | The participant admitted `tail` after release. Discard refuses `not_waiting`. |
| [`04-local-stream.json`](04-local-stream.json) | The participant only wrote this stream locally; no move delivered it. Discard refuses `not_waiting`. |
| [`05-caller-forbidden.json`](05-caller-forbidden.json) | The participant is not authorized to call this method. |
| [`06-invalid-module.json`](06-invalid-module.json) | Agents and Projects cannot target itself with this method. The error names `detail.field: "module"`. |
| [`07-unknown-stream.json`](07-unknown-stream.json) | The session and stream have never been seen on this computer. Discard refuses `not_waiting`. |
| [`08-unreleased-cut.json`](08-unreleased-cut.json) | A receiver cut delivered `prefix` and was accepted but not released. Its reservation makes discard refuse `trim_cut_reserved`. |

The `cut_discard_waiting_contract_samples` test sends each request through the
service handler and compares its result with the pinned sample byte for byte.
To intentionally update the files, run from the repository root in a writable
checkout:

```sh
ENGRAM_UPDATE_SAMPLES=1 cargo test --locked -p engram-module --bin ck-engram cut_discard_waiting_contract_samples
```
