# Restore preview v1

This contract is available only with `ENGRAM_RESTORE_PREVIEW=1`, which the
committed configuration sets. With `0`, preview requests, and restore-token
requests to the legacy recovery routes, receive the same plain `404 not found`
as an unknown route. Ordinary
account-JWT behavior is unchanged. Nothing here enrolls a computer before it
reads a preview. The program, not the Worker, asks for the person's confirmation.

## Credentials

Send the account service's compact JWS as `Authorization: Bearer <token>`.
It uses the account JWKS, `alg: EdDSA`, `typ: ck-worker+jwt`, and a `kid`.
Its six claims are `account`, `device`, `iat`, `exp`, `aud`, `jti`. `account`,
`device` and `jti` use canonical uppercase ULIDs. `iat` and `exp` are integer
Unix seconds, with `iat <= now < exp` and `0 < exp - iat <= 900`.
`aud` must be the single string `cortexkit-engram:restore`, not an array.
The account in a path is the same ID decoded to 16 bytes and rendered as 32
lowercase hex digits; the token's `device` is not an Engram roster pseudonym.

Both preview routes also require two headers:

- `X-Engram-Restore-Head`: current control head, 32 bytes as lowercase hex.
- `X-Engram-Restore-Signature`: Ed25519 signature, 64 bytes as lowercase hex.

Sign the 32-byte result of BLAKE3 `derive_key` with context
`engram/restore-preview/v1` and input `account[16] || head[32] || jti[16]`.
Sign with the current recovery signing key, not the computer key. The account
Durable Object checks the current head and key for every read. A new token
has a new `jti` and needs a new signature. The [core token vector](../../../engram-core/tests/vectors/restore-preview-account-test-key-v1.json)
copies only the clock, JWKS and restore token from the account service's test
exchange tagged `backup-enable-vectors-v3`; its public key is for tests only.
The [core proof vector](../../../engram-core/tests/vectors/restore-preview-proof-v1.json)
uses a synthetic public key and pins the signed bytes independently of Rust.

## List backups

```http
GET /a/000102030405060708090a0b0c0d0e0f/restore-preview/backups
Authorization: Bearer <restore-token>
X-Engram-Restore-Head: 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
X-Engram-Restore-Signature: 16da5431234360e0f8950e8271711272cf83a2ee77b141453c3d4aec7badab920b2e3d7f1f83d52feb74e007b6488c7ad94f8b71a6284297672927b0553bf00f
```

Example `200`, `Cache-Control: no-store`:

```json
{
  "backups": [{
    "device": "11111111111111111111111111111111",
    "rank": 8,
    "manifest_id": "22222222222222222222222222222222",
    "commit_hash": "3333333333333333333333333333333333333333333333333333333333333333",
    "captured_at": 1797930000000,
    "state": "quarantined",
    "restorable_until": 1798102800000,
    "object_count": 14,
    "new_bytes": 8765,
    "size_bytes": 9999
  }],
  "device_names": [{"device":"11111111111111111111111111111111","epoch":1,"sealed":"0123abcd"}],
  "has_two_control_slots": true,
  "next_cursor": null
}
```

Rows contain published `retained` and not-yet-expired `quarantined` backups.
`restorable_until` is present only for quarantined backups. Times are Unix
milliseconds. `captured_at` is the time at which the backup was complete in the
cloud, as in `/generations`; the signed root has the time of each copy. Size fields are omitted when not known. `device_names` contains
the available encrypted names of computers on this page, with sealed bytes in
lowercase hex. `commit_hash` authenticates the signed root manifest, not the
publish request. Only the metadata shown here is listed, not conversations.

With no selectors, the page has at most 12 computers, ordered by device ID,
with the highest currently restorable rank for each. With `?device=<device>`
it has at most 100 backups from that computer, ordered by descending rank. With
`?device=<device>&manifest_id=<manifest_id>&commit_hash=<commit_hash>` it returns
at most one matching backup. A non-null `next_cursor` is opaque: repeat the
same selectors with `cursor=<next_cursor>`, even if this page was empty. An
empty exact-selection page is final only when the cursor is null. Unknown or
repeated members and partial selections are refused. Pages reflect live state
and are not snapshots. A published backup may carry forward entries from its
predecessor; those entries keep their own capture times. The program
authenticates each root before displaying its signed facts. If one root is
damaged, lacks a usable epoch key or can no longer be fetched, the program
keeps its listing row and marks it unreadable, without a signed capture time or
computer identity. The Worker does not set that flag: its list can still contain
a row whose object is gone by the time the program requests it.
`has_two_control_slots` says whether the observed head has room for a recovery
reset and its key confirmation; it does not reserve those slots.

## Read an object

```http
GET /a/000102030405060708090a0b0c0d0e0f/restore-preview/object/22222222222222222222222222222222
Authorization: Bearer <restore-token>
X-Engram-Restore-Head: <same 64 hex digits>
X-Engram-Restore-Signature: <same 128 hex digits>
```

An object in this account is returned whole as ciphertext (`200`) only if its
stored header identifies a Manifest or IndexPiece. Missing IDs and every other
object type get the same `404` body `{"code":"not_found"}`. Range and
`X-Engram-Restore-Pin` headers have no effect. Preview reads do not count as a
product restore; ordinary read costs still apply.

A Manifest can also carry the existing `X-Engram-Backup-Source` header. The
Worker forwards these opaque sealed bytes unchanged, and the reader verifies
them against the signed root before using any computer identity. IndexPiece
responses do not carry the header.

## Read the history, read the recovery copy or enroll

```http
GET /a/000102030405060708090a0b0c0d0e0f/chain
Authorization: Bearer <restore-token>
```

This returns the same length-prefixed signed records and pagination header as
the existing account sign-in route, without a recovery signature. The restore
credential's account must match the path. Restore history reads share the
preview rate limits and are refused during purges, wipes and account erasure.

```http
GET /wrapper/<64 lowercase hex digits>
Authorization: Bearer <restore-token>
```

```http
POST /a/000102030405060708090a0b0c0d0e0f/recovery
Authorization: Bearer <restore-token>
Content-Type: application/json

{"record":[<existing signed RECOVERY_RESET wire bytes as JSON integers>]}
```

None of these routes takes preview proof headers. The wrapper is returned as sealed
bytes or `404`. Recovery uses the signed control record and succeeds with
`{"applied":true}`. Before a restore-token reset can write, the Worker asks
`USAGE_INGEST.computerCounts(account, device)` using the two token ULIDs. It
admits only `{"ok":true,"counts":true,"deletion_asked":false}`, then checks
the parent again inside the write. No usable answer is a refusal of its own
(`account_service_unavailable`), not an invitation to retry with the account JWT. Account JWTs are still supported during
rollout; the runtime-only `ENGRAM_TEST_RESTORE_TOKEN_REQUIRED=1` switch tests
their future removal from those two routes. `/chain` continues to accept account
sign-in and worker credentials as before.

## Refusals

| Status | Code | Meaning |
| --- | --- | --- |
| 400 | `invalid_cursor` | Invalid, duplicate or unrecognized list query parameter. |
| 401 | `invalid_restore_token` | Missing, wrong, malformed or expired credential. |
| 403 | `restore_account_mismatch` | Token belongs to a different account. |
| 403 | `restore_proof_invalid` | Missing or invalid proof for this token and recovery key. |
| 403 | `restore_unavailable` | Account not enrolled, purging or wiping. |
| 403 | `account_deleted` | Account erase order already received. |
| 403 | `restore_token_forbidden` | A restore bearer grants nothing on this route or method. |
| 403 | `recovery_key_not_current` | The account service says that this computer was removed. |
| 403 | `account_deletion_pending` | Somebody asked for the deletion of this account. |
| 404 | `no_backup` | The restore history request found no backup account. |
| 409 | `control_head_mismatch` | Read the signed chain again and use the new head. |
| 429 | `restore_rate_limited` | Retry after the response's `retry_after_ms` has elapsed. |
| 503 | `account_service_unavailable` | The account service gave no usable answer about this computer. Nothing was changed; try again later. |
| 503 | `identity_backend_unavailable` | Account signing keys unavailable. |

The preview limits are 1,200 per account, 300 per token device and 300 per
source address per minute. Proof failures consume only the token device's
attempt budget; they do not consume the shared account or address budget.
Responses on the preview and companion recovery paths say `Cache-Control: no-store`.
