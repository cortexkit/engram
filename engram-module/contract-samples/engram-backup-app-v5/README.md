# Backup app replies, version 5

`replies.json` records replies from the Backup app operations against a local
Worker. `SHA256SUMS` records the checksum of that file.

The computer list includes examples of a computer paired with the account
(`leavesWithAccount: true`) and one taken out of the backup after an account
removal (`removedBecause: "account"`). A missing `removedBecause` means this
computer doesn't know the reason. The local computer's name in these examples
comes from the Connected Devices reply.

To record a fresh file, run from the repository root with a local Worker
runtime installed:

```sh
mkdir -p sample-output
ENGRAM_BACKUP_APP_SAMPLE_OUTPUT="$PWD/sample-output/replies.json" \
  cargo test --locked -p engram-module --bin ck-engram \
  backup_app_contract_samples_match_production_replies
```

Use a new output file. Replace `replies.json` with the recording and run
`sha256sum replies.json > SHA256SUMS` in this directory. Without the output
variable, the test compares the recorded replies and checksum.
