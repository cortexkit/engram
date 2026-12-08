# Account service credit reply vectors

`samples.json` is the unmodified recording from `cortexkit-cloud` tag
`usage-credit-vectors-v1` (commit `84a6c4a1`). SHA-256:
`6307de7ddeef63101e7cca1d61d93d675564f803212b8f99b95333795bdc1e36`.

Each case pairs the JSON returned by `EngramUsageIngest.fetch` with the
result of the `EngramUsageIngest.creditState(accountId)` RPC. The real-Worker
tests send both replies through the stub as recorded. Separate alarm and
top-up scenarios take credit objects from the vectors and advance their dates
and per-account versions on the test clock.
