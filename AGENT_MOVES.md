# Agent moves

A move transfers an agent from one computer to another so it can continue
there. Agents and Projects (module ID `entorhinal`) drives the move and decides
which computer holds the agent. Engram carries opaque bytes, seals their cut,
and hands off the containers; it does not decide which computer holds the
agent. A participant is a module that owns some of the data being moved. It
exports that data and stages, verifies and activates its own import.

## The transport Engram provides

Participants use Engram's `session-door` internal service on the CortexKit
daemon. The [participant-door wire contract](SESSION_WRITER_CONTRACT.md#participant-door)
defines the `route.open` target, the daemon-attested caller and stream rules,
byte and reply limits, and the operations for writing, reading, and checking
coverage. It also distinguishes the door from the
[operator surface](SESSION_WRITER_CONTRACT.md#operator-surface). See the
[stream method refusals](SESSION_WRITER_CONTRACT.md#stream-method-refusals) for
the fields to inspect and when to retry. The
[common reply limit](SCHEMAS.stage2.md#common-reply-limit) applies here: an
oversized result does not mean a mutation failed. Check state before retrying;
use page cursors or smaller read limits for large replies.

A container is keyed by a 16-byte `sessionRef` supplied by the participant.
For a host session, the host defines it and keeps it stable across computers.
Its streams are plain byte streams, one per principal. Two adapters
that share a principal must not share a container. There are no fixed-purpose
streams, and a cut is an encrypted manifest, not a stream record. Engram
verifies offsets and digests, not the meaning or completeness of the bytes.

Local admission is not cloud coverage: a record becomes cloud-covered only
when a token covering it is confirmed. The writer uploads in the background;
see the [writer's pacing rules](SESSION_WRITER_CONTRACT.md#checkpoints-folds-and-bounded-roots).
For a caller that needs bytes covered by cloud backup, wait for `cloudOffset`,
not `durableOffset`. Hub moves do not require that cloud coverage.

### Checkpoints and opt-in trim

Do not opt in until both your importer and the path for moving a session back
can rebuild from a self-contained checkpoint instead of reading from offset
zero. Engram checks the range, not whether the checkpoint is self-contained.
Streams that never opt in keep floor zero. Declarations are local to the
computer; declare them again after moving or taking over.

See the [participant door](SESSION_WRITER_CONTRACT.md#participant-door) for
`session.checkpoint`, `session.trim`, cloud-backup-off behavior, and how to
verify a retained stream using `floor` and `midstate`. The closed
[retention method refusals](SESSION_WRITER_CONTRACT.md#retention-method-refusals)
include `plane_version_unsupported` and `cloud_backup_off`: skip retention
until the relevant prerequisite is met. Turning on trim requires the Worker's
`ENGRAM_CLOUD_PLANE_VERSION` to be 3 and the
[activation preconditions](SESSION_WRITER_CONTRACT.md#plane-3-activation) to be
met; upgrading the module alone is not enough. At plane 2 Engram writes no
ESC2 fold commits or ESI2 indexes. `cut.release` remains available for hub and
archive cuts without backup.

Acceptance is not reclamation. Trim only raises `requestedFloor`; a request
at or below it must still pass the checkpoint, reservation, lease and coverage
checks. The checks are repeated in the fenced store transaction using local
state, not a network read. On a handed-off source, `container_handed_off`
(Stop) takes precedence over `trim_cut_reserved` (Retry). If only uploaded
tail objects cover the checkpoint end, an ordinary fold must first sign that
end before compaction can sign the floor. `committedFloor` comes from the
locally mirrored confirmed commit.

## The move: a durable transaction

Agents and Projects mints a fresh `cutId` (16 random bytes, encoded in hex).
Each step is idempotent on that ID and its result is recorded before the next
step starts. After sleep or a crash, resume from the recorded state: read
`cut.status` on each computer and go on with the step it shows. Don't seal again
under a new ID while the source's cut is `pending`. A timeout alone neither clears
the move nor activates the destination.

What Engram had begun goes on by itself after sleep, a lost connection or a
restart:

- An upload starts again from the beginning. Meanwhile `cut.status` says `pending`
  with `upload.state: "queued"`, its counters are back at zero, and there is no
  `failure`. While the hub can't be reached, `upload.code` is `hub_unavailable`: tell
  the person that the move waits for the hub. It waits without an end, until the
  hub answers or `cut.abort` ends it, which works at once. See the [upload states](SESSION_WRITER_CONTRACT.md#hub-cut-path).
- A receiver goes on importing after a restart and skips streams that it has. If the
  hub doesn't answer, it stops after four tries with a retryable
  `hub_unavailable`: repeat the identical `cut.takeover`.
- An archive under the account's keys is written again after a restart. One with a
  password can't go on, because its key was only in memory: it fails as
  `interrupted`. Abort it and ask for the password again.

On `session-door`, hub cut operations admit only `reserved:entorhinal`;
other callers get `caller_forbidden`. The
[shared pre-dispatch refusals](SESSION_WRITER_CONTRACT.md#shared-pre-dispatch-refusals)
and [cut method refusals](SESSION_WRITER_CONTRACT.md#cut-method-refusals) define
the error codes and details. Consult
[cut job outcomes](SESSION_WRITER_CONTRACT.md#cut-job-outcomes) when a call
succeeds but status reports a job failure.

### Moving through the hub

The hub transports encrypted cut objects even if either computer has cloud
backup off. Follow the [hub cut wire contract](SESSION_WRITER_CONTRACT.md#hub-cut-path)
for request and reply fields, limits and polling states. The driver orders the
steps as follows:

1. Prepare and freeze participant data before `cut.seal` on the source. A
   participant is prepared once `session.admit` answers a `durableOffset` at or
   past the end of its stream. Do not wait for `cloudOffset` and do not call
   `session.cover`: without cloud backup that offset stays zero, and the move
   would never go on. The files reach the hub only after the seal. Poll
   `cut.status` until the cut is sealed before forwarding the cut credentials.
   Stop polling on `failed`, not on counters that go back to zero.
2. Start `cut.takeover` on the receiver before staging any imports. If the job
   failure is retryable, repeat the identical takeover request. Wait for
   `taken`, then stage the participant imports and activate the move. The
   receiver's cut-bound `session.read` uses imported local bytes. A cut unknown
   to `session.read` is `cut_not_published`, not `not_found` as on ID-only
   `cut.*` calls. Retry `cut_not_published` within your own limit; stop on
   `cut_takeover_closed`. Keep the inbox entry for a known but unreadable hub
   cut.
3. After activation, complete receiver `cut.accept` before starting source
   `cut.handoff`. An unenrolled receiver writes with local authority. An
   enrolled receiver records local authority as well but admits only after it
   acquires and verifies its cloud lease without forcing out a live holder.
4. Release the cut on both computers. On the source, start handoff before
   release even if the source returns late. For an abandoned move, abort the
   sealed source cut before releasing it instead. Release can succeed while the
   handoff job is still running.

### Seal versus trim

Seal, trim and compaction-plan insertion serialize in fenced store
transactions. Seal resets requested floors not yet in a persisted compaction
plan to their committed floors and reports them in `cancelledFloors`. A
persisted plan makes seal refuse `cut_trim_in_flight`; retry later. The
[reservation limit](SESSION_WRITER_CONTRACT.md#esc2-commits-and-esi2-indexes)
applies even when an accepted cut or completed handoff no longer fences
admission: neither implicitly releases a trim reservation.

Release is explicit on each computer. An unreleased cut keeps its local
reservation across restarts. Agents and Projects resumes from the recorded
move state and local `cut.status`; a waiting upload or an unknown cut
does not prove a move is complete.
