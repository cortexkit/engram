#!/usr/bin/env bash
# Reproduces the `wrangler dev` failure that killed the local Worker in the
# middle of real-Worker tests.
#
# `wrangler dev` runs two workerd processes: a proxy that listens on the dev
# port, and the Worker runtime it forwards each request to. The proxy keeps
# keep-alive connections to the runtime, and both sides drop an idle connection
# after 5 seconds. A request forwarded on a connection that has been idle for
# about 5 seconds can meet the runtime's close and fail with "Network
# connection lost". Up to Wrangler 4.129 that failure made `wrangler dev` exit
# (workers-sdk issues 4562 and 14641); since 4.130 the proxy retries a GET or
# HEAD that hit it and keeps running (workers-sdk pull requests 15207, 15252).
#
# The script serves a trivial Worker and sends GET requests one at a time,
# sleeping a gap just under and over 5 seconds between them, so the proxy's
# next forward lands on a connection the runtime is closing.
#
# Usage: engram-worker/tests/proxy-idle-race.sh [path/to/wrangler]
# The default is the pinned engram-worker/node_modules/.bin/wrangler.
# Exit status:
#   0  the race was hit at least once and Wrangler kept serving
#   1  Wrangler exited (the bug)
#   2  inconclusive: the sweep never hit the race; run it again
# It takes up to about fifteen minutes.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
wrangler="${1:-$here/../node_modules/.bin/wrangler}"
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }

work="$(mktemp -d)"
pid=""
cleanup() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

cat >"$work/worker.js" <<'EOF'
export default { fetch() { return new Response("ok\n"); } };
EOF
cat >"$work/wrangler.toml" <<'EOF'
name = "proxy-idle-race"
main = "worker.js"
compatibility_date = "2026-07-01"
EOF

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
port="$(free_port)"
inspector="$(free_port)"

echo "$("$wrangler" --version 2>/dev/null | tail -1) on port $port; log: $work/wrangler.log"
(cd "$work" && CI=1 NO_COLOR=1 exec "$wrangler" dev --local --ip 127.0.0.1 --port "$port" \
  --inspector-port "$inspector" --show-interactive-dev-session=false >"$work/wrangler.log" 2>&1) &
pid=$!

for _ in $(seq 1 120); do
  curl -sf -m 1 "http://127.0.0.1:$port/" >/dev/null && break
  kill -0 "$pid" 2>/dev/null || { echo "Wrangler exited during startup" >&2; cat "$work/wrangler.log" >&2; exit 2; }
  sleep 0.5
done
curl -sf -m 5 "http://127.0.0.1:$port/" >/dev/null || { echo "Wrangler did not become ready" >&2; cat "$work/wrangler.log" >&2; exit 2; }

set +e
python3 - "$port" "$work/wrangler.log" <<'EOF'
import sys, time, urllib.request
port = int(sys.argv[1])
log = sys.argv[2]
url = f"http://127.0.0.1:{port}/"
def get():
    return urllib.request.urlopen(url, timeout=10).read()
def race_hit():
    with open(log, errors="replace") as text:
        return "after a dropped connection to the UserWorker" in text.read()
get()
# Gaps from 4.980 s to 5.010 s in 1 ms steps, two requests per gap, swept up
# to three times; stop once a fixed Wrangler has logged a retried hit.
for step in range(93):
    if race_hit():
        break
    gap = 4.980 + (step % 31) * 0.001
    for _ in range(2):
        time.sleep(gap)
        try:
            get()
        except Exception as error:
            print(f"request after an idle gap of {gap:.3f}s failed: {error}", flush=True)
            time.sleep(2)
            try:
                get()
                print("  Wrangler still answers", flush=True)
            except Exception as again:
                print(f"  Wrangler stopped answering: {again}", flush=True)
                sys.exit(1)
EOF
client=$?
set -e

hits=$(grep -c "after a dropped connection to the UserWorker" "$work/wrangler.log" || true)
if [ "$client" -ne 0 ] || ! kill -0 "$pid" 2>/dev/null; then
  echo "FAIL: Wrangler exited after a forwarded request lost its connection to the runtime:"
  grep -n -A3 "ERROR" "$work/wrangler.log" | head -20
  exit 1
fi
if [ "$hits" -eq 0 ]; then
  echo "INCONCLUSIVE: Wrangler kept serving, but no request hit the idle-connection race"
  exit 2
fi
echo "PASS: $hits requests hit the idle-connection race; Wrangler retried them and kept serving"
