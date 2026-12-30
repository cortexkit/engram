# Restore-key vault routes, v1

`cases.json` records responses from the vault's restore-key handler with a
synthetic account, synthetic key and a scripted Backup and Restore and run
service. It does not record a real backup, recovery phrase or account. The
`fetch` cases carry the exact UTF-8 request and response frame bodies; the `try`
cases record the vault's request to Backup and Restore, its scripted response
(`null` if it never responded) and the vault's corresponding entry response.

There are four fetch forms. The try id is fresh random lowercase hex in a real
run; it is deterministic in these recordings. The
attested `reserved:engram` principal must fetch that id while the try is open;
the other three forms cannot fetch a candidate. The `other_module` recording
uses an attested but unadmitted caller. All other fetch calls use Engram's
attestation. The material in successful fetch replies is synthetic test data,
not an example of a key to put in logs, an issue, or a fixture for a real account.

Regenerate on Linux with:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p claustrum-daemon \
  --features credentials-core/test-support --lib restore_key_v1_wire_recordings
```
