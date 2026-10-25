# Device streams

The `device-streams` internal service exposes opaque memory streams to the
daemon-attested, unscoped `magic-context` module. It is separate from the
`session-door` and `agent-sync` services. Stream entries are sealed and signed;
there is no local outbox or offline write acknowledgment.

## Methods

- `stream.append {seq, entries, fence?}` appends hexadecimal entry bytes to this
  device's stream and returns `{seq_end}`. The writer is the device in the
  keystore, not a caller-supplied identity.
- `stream.read {device, after, limit}` returns
  `{entries, head, invalid?: {seq, reason}}`. Each entry is `{seq, bytes}` with
  hexadecimal plaintext bytes. The response contains the valid prefix before
  the first invalid entry; when present, `invalid` names that entry and why it
  failed validation. A missing epoch key can end the prefix without `invalid`;
  if no entry can be opened, the call refuses `key_unavailable`.
- `stream.heads {}` returns `{account, device, devices}`. `account` is the
  keystore's account ID and `device` is this device's keystore pseudonym, both
  lowercase 32-character hexadecimal strings. `devices` retains its existing
  rows `{device, head, self}`, sorted by device. It includes every pseudonym in
  verified roster history, including removed devices and devices that never
  appended (head zero). Top-level `device` equals the device in the `self: true`
  row.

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
