# Backup join upstream fixtures

- `callosum-computers-read-v1.3.json` is the recorded production-handler
  inventory through the Connected Devices 1.3 preview (`cases.json`, SHA-256
  starting `3e0198a5fd93` and ending `809ac`). The tests use the three
  `reserved:engram` cases. `callosum-provider-route-binds.json` and
  `callosum-fleet-share-relay.json` record daemon route stamps and share relay
  scenarios by Connected Devices.
- `consent-requester-engram-v1/` is the subset of the Approvals corpus of the same
  tag (0.68.0, commit `3c32f8c`) used by the join tests (upstream
  `SHA256SUMS` SHA-256 `88bfdaa7df0707eaa4b0442cdddfec2c56727e906b1857fe332e9ff987c266bb`).
  The tests compare the filing exactly and use the served requester envelopes
  for approval, decline, expiry, withdrawal and lost filing replies.
- `desktop-answers-requester-v1/` has this module's two files from the Approvals
  corpus of that name (upstream `SHA256SUMS` SHA-256 `7e418136e42e503b7362e2f1f73899cea7136c0314c1facc43c7918e794c1d90`):
  the card answered with yes and with no in Alfonso on the same computer.
