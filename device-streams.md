# Device streams

The `device-streams` internal service exposes opaque memory streams to the
daemon-attested, unscoped `magic-context` module. It is separate from the
`session-door` and `agent-sync` services. Stream entries are sealed and signed;
there is no local outbox or offline write acknowledgment.

## Methods

Call these on the `device-streams` internal service. The caller must be the
daemon-attested, unscoped `magic-context` module; anyone else is refused
`caller_forbidden`. There is no namespace or stream-name field: the stream is
the calling device's Magic Context stream, chosen by the attested caller and the
keystore's device.

- `stream.append {seq, entries, fence?}` appends a batch and returns
  `{seq_end}`, the sequence number of the batch's last entry.
  - `seq` is the sequence number of the batch's first entry. A device's stream
    starts at 1, so the first append uses `seq: 1`, and the next append uses
    the previous `seq_end + 1` (the device's `head + 1`).
  - `entries` is a non-empty array of lowercase hexadecimal strings. Each string
    is one entry's opaque plaintext bytes; engram never parses them, so one
    entry can carry whatever unit the caller defines. Limits: at most 256
    entries per call, each 1 to 65,536 bytes, and at most 1,048,576 bytes in
    total. A larger call is refused `too_large` with `field` (`count`, `entry`
    or `batch`) and `cap`.
  - `fence` is optional, `{subject, version}`, where `subject` is a
    `role:` record subject and `version` the record version the caller last
    read. The cloud appends only if that record is still at `version`,
    otherwise it refuses `fence_stale` with the current `version`, in the same
    transaction as the append.
  - Resending exactly the same batch at the same `seq` is safe: it returns the
    original `seq_end` and writes nothing, even after a key rotation. The same
    `seq` with different bytes is refused `seq_reused`. A `seq` that isn't
    `head + 1` (and isn't an exact resend) is refused `seq_moved` with the
    stream's current `head`; read heads or resend from `head + 1`.
- `stream.read {device, after, limit}` returns
  `{entries, head, invalid?: {seq, reason}}`. `device` is a 32-hex pseudonym
  from `stream.heads`; one the roster never held is refused `unknown_device`.
  `after` is the last sequence already read (0 for the start), and `limit`
  is 1 or more. Each entry is `{seq, bytes}` with hexadecimal plaintext bytes,
  in ascending `seq`. The response contains the valid prefix before
  the first invalid entry; when present, `invalid` names that entry and why it
  failed validation. A missing epoch key can end the prefix without `invalid`;
  if no entry can be opened, the call refuses `key_unavailable`.
- `stream.heads {}` returns `{account, device, devices}`. `account` is the
  keystore's account ID and `device` is this device's keystore pseudonym, both
  lowercase 32-character hexadecimal strings. `devices` retains its existing
  rows `{device, head, self}`, sorted by device; `head` is that device's last
  appended sequence (0 if none). It includes every pseudonym in
  verified roster history, including removed devices and devices that never
  appended (head zero). Top-level `device` equals the device in the `self: true`
  row, whose `head` is this device's own head.

Append refusals that mean "read heads, then decide": `seq_moved` (with `head`),
`seq_reused` (stop: this `seq` already holds different bytes) and `fence_stale`
(with the record's current `version`; re-read the role record first).
`storage_ceiling_exceeded` means the account is full; retry later and keep the
unsent batch.

## Cloud and key refusals

These mappings apply to all three methods; other validation and service
refusals retain their method-specific codes. Refusal codes are returned in the
RPC error's `code`.

| Condition | Refusal |
| --- | --- |
| No keystore, or the keystore cannot be read | `key_unavailable` |
| The cloud refuses this device as no longer a current roster member | `not_member` |
| Cloud target is not configured, network/transport failure, or HTTP 5xx | `unavailable` |

Membership refusal includes worker-token minting: only HTTP 403 with the JSON
refusal `{"code":"device_not_enrolled"}` maps to `not_member`. If the keystore's
control head is stale, the `/sync-challenge` and `/sync` routes used to recover
token minting return the same HTTP 403 `device_not_enrolled` code for a removed
or revoked device; that refusal also maps to `not_member`. Other mint or
sealed-sync refusals, including HTTP 403 with a different or missing JSON
`code`, remain `unavailable` so an unrelated edge refusal cannot stop retries.
