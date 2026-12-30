# Previous-release rollback proof

From a checkout with the `v0.1.3` tag, make a release archive with
`git archive --format=tar.gz v0.1.3 > previous-release.tar.gz`. Transfer the
archive with the current checkout into the Linux verification job, then run:

```sh
sh engram-store/tests/fixtures/release_rollback/run.sh previous-release.tar.gz
```

The runner adds only test probes to a disposable copy of the old source. The
old store code creates schema 92 and uses both the pre-update copy and the
store with the history rename applied. The probes check the old reads and
writes, the rollback of lifecycle clears, and startup and the doctor warning.
The current store's unit tests separately exercise the real migration chain.
