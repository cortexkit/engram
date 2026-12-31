#!/usr/bin/env bash
# Run the ignored bench in a private, shaped Linux line. The caller needs sudo.
set -euo pipefail

binary=$(realpath "${1:?usage: $0 path-to-ck-engram-unit-test-binary}")
seconds=${ENGRAM_LINE_SECONDS:-40}
if ! [[ $seconds =~ ^[1-9][0-9]*$ ]] || ((seconds < 3)); then
    echo 'ENGRAM_LINE_SECONDS must be an integer of at least 3 seconds' >&2
    exit 2
fi
test_name=cloud::http::line_measurement::measure_uploads_on_a_shaped_line
client="engram-line-client-$$"
router="engram-line-router-$$"
server="engram-line-server-$$"
temp=$(mktemp -d)

cleanup() {
    local ns
    for ns in "$client" "$router" "$server"; do
        sudo -n ip netns pids "$ns" 2>/dev/null | xargs -r sudo -n kill 2>/dev/null || true
        sudo -n ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf "$temp"
}
trap cleanup EXIT

uname -rs
tc -V

for ns in "$client" "$router" "$server"; do
    sudo -n ip netns add "$ns"
    sudo -n ip -n "$ns" link set lo up
done
sudo -n ip link add dev "eu$$" netns "$client" type veth peer name "er1$$" netns "$router"
sudo -n ip link add dev "ed$$" netns "$server" type veth peer name "er2$$" netns "$router"

setup_interface() {
    local ns=$1 dev=$2 addr=$3
    sudo -n ip -n "$ns" addr add "$addr" dev "$dev"
    sudo -n ip -n "$ns" link set "$dev" up
    sudo -n ip netns exec "$ns" ethtool -K "$dev" tso off gso off gro off
}
setup_interface "$client" "eu$$" 192.0.2.1/30
setup_interface "$router" "er1$$" 192.0.2.2/30
setup_interface "$server" "ed$$" 198.51.100.1/30
setup_interface "$router" "er2$$" 198.51.100.2/30
sudo -n ip -n "$client" route add 198.51.100.0/30 via 192.0.2.2
sudo -n ip -n "$server" route add 192.0.2.0/30 via 198.51.100.2
sudo -n ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1

# Add one round trip's propagation delay on the router's return path, separate
# from the uplink queue. Put that queue on the router's egress so the sender's
# TCP stack cannot see and limit the backlog as it can at its own interface.
sudo -n ip netns exec "$router" tc qdisc add dev "er1$$" root netem delay 20ms limit 4000
sudo -n ip netns exec "$server" tc qdisc add dev "ed$$" root tbf rate 300mbit burst 128kb latency 40ms

sudo -n ip netns exec "$server" python3 -u - > "$temp/server.log" 2>&1 <<'PY' &
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CHUNK = bytes(64 * 1024)


class Traffic(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path == '/small':
            self.send_response(200)
            self.send_header('Content-Length', str(50 * 1024))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.close_connection = True
            try:
                self.wfile.write(CHUNK[:50 * 1024])
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        self.send_response(200)
        self.send_header('Content-Length', str(16 * 1024**3))
        self.end_headers()
        try:
            for _ in range(16 * 1024**3 // len(CHUNK)):
                self.wfile.write(CHUNK)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def do_PUT(self):
        remaining = int(self.headers['Content-Length'])
        try:
            while remaining:
                received = self.rfile.read(min(len(CHUNK), remaining))
                if not received:
                    self.close_connection = True
                    return
                remaining -= len(received)
            self.send_response(200)
            self.send_header('Content-Length', '0')
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True


with ThreadingHTTPServer(('198.51.100.1', 8080), Traffic) as server:
    print('ready')
    server.serve_forever()
PY

for _ in {1..50}; do
    [[ -s "$temp/server.log" ]] && break
    sleep 0.1
done
if [[ $(<"$temp/server.log") != ready ]]; then
    printf 'traffic server did not start: %s\n' "$(<"$temp/server.log")" >&2
    exit 1
fi

uplink_bytes() {
    sudo -n ip -n "$router" -j -s link show dev "er2$$" | python3 -c '
import json, sys
[link] = json.load(sys.stdin)
print(link["stats64"]["tx"]["bytes"])
'
}

measure() {
    local queue=$1 transport=$2 traffic=$3 duration=${4:-$seconds} ramp=${5:-0} result trace=0
    local before after
    if [[ $queue != fq_codel && $transport == new && $traffic == both ]]; then trace=1; fi
    printf 'Measuring %s queue, %s client, %s traffic (%ss)\n' "$queue" "$transport" "$traffic" "$duration" >&2
    # Give the previous case's closed sockets and bottleneck queue time to clear.
    sleep 2
    before=$(uplink_bytes)
    if ! result=$(timeout --kill-after=3s "$((duration + 10))s" sudo -n ip netns exec "$client" env -i PATH="$PATH" \
        ENGRAM_LINE_SECONDS="$duration" ENGRAM_LINE_CLIENT="$transport" ENGRAM_LINE_TRAFFIC="$traffic" \
        ENGRAM_LINE_RAMP_MBPS="$ramp" ENGRAM_LINE_TRACE="$trace" \
        ENGRAM_LINE_URL=http://198.51.100.1:8080/ \
        "$binary" --ignored --exact "$test_name" --nocapture); then
        printf '%s\n' "$result" >&2
        return 1
    fi
    after=$(uplink_bytes)
    if ((after <= before)); then
        printf 'The shaped interface sent no bytes in the %s case\n' "$traffic" >&2
        return 1
    fi
    awk -v queue="$queue" -v transport="$transport" -v traffic="$traffic" -v trace_path="$temp/$queue.trace" \
        -v bytes="$((after - before))" -v duration="$duration" '
        /^UPLOAD_LINE / { printf "%s %s %s %.3f %s %s %s\n", queue, transport, traffic, bytes * 8 / duration / 1000000, $2, $3, $4; n++ }
        /^UPLOAD_RAMP / { sub(/^UPLOAD_RAMP /, ""); print "Startup: " $0 > "/dev/stderr" }
        /^UPLOAD_PAGE |^UPLOAD_PACING / { print > trace_path }
        END { if (n != 1) exit 1 }
    ' <<< "$result" | tee -a "$temp/results"
}

uplink_tc() {
    sudo -n ip netns exec "$router" tc "$@"
}

for queue in bfifo pfifo fq_codel; do
    if [[ $queue == pfifo ]]; then
        uplink_tc qdisc del dev "er2$$" root
        uplink_tc qdisc add dev "er2$$" root handle 1: htb default 10
        uplink_tc class add dev "er2$$" parent 1: classid 1:10 htb rate 20mbit ceil 20mbit burst 16kb
        uplink_tc qdisc add dev "er2$$" parent 1:10 handle 2: pfifo limit 1000
    else
        if [[ $queue == fq_codel ]]; then uplink_tc qdisc del dev "er2$$" root; fi
        uplink_tc qdisc add dev "er2$$" root handle 1: tbf rate 20mbit burst 16kb latency 500ms
        if [[ $queue == fq_codel ]]; then uplink_tc qdisc replace dev "er2$$" parent 1:1 handle 2: fq_codel; fi
    fi
    measure "$queue" previous download
    for transport in previous new; do
        measure "$queue" "$transport" upload
        measure "$queue" "$transport" both
    done
done

sudo -n ip netns exec "$router" tc qdisc replace dev "er1$$" root netem delay 40ms limit 4000
uplink_tc qdisc del dev "er2$$" root
uplink_tc qdisc add dev "er2$$" root tbf rate 200mbit burst 64kb latency 200ms
measure fifo-200mbit new upload 30 200

python3 - "$temp" <<'PY'
import sys
from pathlib import Path

work = Path(sys.argv[1])
results = {}
with (work / 'results').open() as f:
    for line in f:
        queue, client, traffic, *numbers = line.split()
        results[queue, client, traffic] = tuple(map(float, numbers))

print('Upload rates count bytes sent from the shaped router interface, including TCP/IP overhead and any download acknowledgments. The upload-alone goal is 90% of the previous client on the same queue.')
print('| Queue | Client | Download alone (Mbit/s) | Upload alone (Mbit/s) | Upload alone vs previous | Upload beside download (Mbit/s) | Download beside upload (Mbit/s) | Download retained | Page median alone → beside (ms) | Page p95 alone → beside (ms) |')
print('|---|---|---:|---:|---:|---:|---:|---:|---:|---:|')
passed = True
plain_failures = []
for queue in ('bfifo', 'pfifo', 'fq_codel'):
    _, alone_down, alone_median, alone_p95 = results[queue, 'previous', 'download']
    previous_up, *_ = results[queue, 'previous', 'upload']
    for client in ('previous', 'new'):
        alone_up, *_ = results[queue, client, 'upload']
        beside_up, beside_down, beside_median, beside_p95 = results[queue, client, 'both']
        retained = beside_down / alone_down if alone_down else 0
        relative_up = alone_up / previous_up if previous_up else 0
        print(f'| {queue} | {client} | {alone_down:.2f} | {alone_up:.2f} | {relative_up:.1%} | {beside_up:.2f} | {beside_down:.2f} | {retained:.1%} | {alone_median:.1f} → {beside_median:.1f} | {alone_p95:.1f} → {beside_p95:.1f} |')
        gives_way = retained >= 0.8 and beside_median - alone_median <= 60 and beside_p95 - alone_p95 <= 150
        if client == 'new':
            passed &= relative_up >= 0.9 and gives_way
        elif queue != 'fq_codel' and not gives_way:
            plain_failures.append(queue)
print(f'Plain queues where the previous client missed a foreground goal: {", ".join(plain_failures) or "none"}.')

for queue in ('bfifo', 'pfifo'):
    _, _, _, alone_p95 = results[queue, 'previous', 'download']
    limit = alone_p95 + 150
    pages, samples = [], []
    with (work / f'{queue}.trace').open() as f:
        for line in f:
            kind, at, rest = line.rstrip().split(' ', 2)
            if kind == 'UPLOAD_PAGE':
                pages.append((float(at), float(rest)))
            else:
                samples.append((float(at), rest))
    slow = [(at, latency) for at, latency in pages if latency > limit]
    print(f'{queue}: {len(slow)}/{len(pages)} pages exceeded idle p95 + 150 ms ({limit:.1f} ms).')
    print('  Times are relative to the start of the case; pacing samples include 250 ms on either side.')
    for at, latency in slow:
        print(f'  page at {at / 1000:.3f} s took {latency:.1f} ms (+{latency - alone_p95:.1f} ms over idle p95)')
        for sample_at, detail in samples:
            if at - 250 <= sample_at <= at + latency + 250:
                print(f'    {sample_at / 1000:.3f} s  {detail}')

if not passed:
    print('The new client must reach 90% of the previous upload-alone interface rate, retain 80% of download throughput, and add at most 60 ms median and 150 ms p95 page latency.', file=sys.stderr)
    sys.exit(1)
PY
