# Where a conversation lives: `session.status` v1

`samples.json` records the replies of `session.status {"sessionRef"}` on the
`session-door` service. Each sample has the `method` and `params` of the request
and the full body of the Response (`reply`) or Error (`error`) frame. `when` is
not sent: it says when the reply comes.

- `place` is `this_computer`, `moved_away`, `free`, `another_computer` or `none`.
- `inUse` comes only with `free` and `another_computer`. It is true while the
  computer that has the conversation holds it. Then this computer can't write to
  it until the other one lets go of it or its lease has ended.
- `computerName` comes only with `another_computer`, and only if the account
  knows the name. Show a text without a name if it is missing.
- `unavailable` means that the question has no answer now. Ask again later, and
  don't treat it as `none` or `free`.

The caller is a module, and `free` can depend on it: a conversation is free for
the modules whose data was restored from the computer that has it. The caller in
the samples is the module that had its data restored.

What each value means and what a module should do is in the
[session writer contract](../../../SESSION_WRITER_CONTRACT.md#where-a-conversation-lives).

The test plays the scenes with several computers of one account against the real
local Worker. To update the file on purpose, run from the repository root:

```sh
npm ci --prefix engram-worker --ignore-scripts
ENGRAM_UPDATE_SAMPLES=1 cargo test --locked -p engram-module --bin ck-engram session_status_contract_samples
```
