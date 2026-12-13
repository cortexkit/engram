# `engram-project-files-v1`

[`replies.json`](replies.json) records the management frame bodies for backing
up a project's files now and bringing backed-up files into a local project.
See [SCHEMAS.stage2.md](../../../SCHEMAS.stage2.md#backing-up-a-projects-folders-now)
for the request parameters and reply fields.

The samples are keyed by scenario. Each entry labels the `method`, frame type
(`response`, `error`, or `stream_data`), and `reply` body. The Computer peer and
the peer carrying a remote claim are refused at `route.bind`, before they can
send `backup.project_run`. Watch opens and rows are separate stream frames.

The test captures replies from the production frame handler with an isolated
store and a local Worker. The IDs, computer and project names, local paths,
and timestamps are fixture values, not inputs to replay against a live account.

After installing the local Worker runtime with
`npm ci --prefix engram-worker --ignore-scripts`, run:

```sh
cargo test --locked -p engram-module --bin ck-engram -- project_files_contract_samples_match_production_replies
```

The test compares fresh replies byte-for-byte with `replies.json` and checks
`SHA256SUMS`. To regenerate, set `ENGRAM_PROJECT_FILES_SAMPLE_OUTPUT` to an
absolute path to a new file and run the same test. Review the output before
replacing `replies.json` and updating its checksum with
`shasum -a 256 replies.json > SHA256SUMS` in this directory.
