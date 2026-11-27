#!/usr/bin/env bash
# Packet capture of one mutually authenticated TLS 1.3 handshake per condition, without root.
#
# Same namespace and netem setup as latency_userns.sh. For each profile and chain it captures
# the loopback traffic of a single connection with pcap_capture.py and then prints, with
# pcap_flights.py, the bursts of TCP payload in each direction: when each burst left, how
# many bytes it carried, and how long the sender had been silent before it. A flight larger
# than the initial congestion window shows up as two bursts one round trip apart.
#
# Usage:  RTT=100 PROFILES="ecdsa pure87_65" ./capture_userns.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export PY="${PY:-python3}" OUT="${OUT:-$HERE/results/pcap}" RTT="${RTT:-100}"
export PROFILES="${PROFILES:-ecdsa pure87_65}" MUTUAL="${MUTUAL:-1}"
read -r -a PYCMD <<< "$PY"
if [ -z "${PQ_IN_NS:-}" ]; then
  for tool in unshare ip tc; do command -v "$tool" >/dev/null || { echo "missing: $tool"; exit 1; }; done
  exec unshare -Urn env PQ_IN_NS=1 bash "$0"
fi
MFLAG=""; [ "$MUTUAL" = 1 ] && MFLAG="--mutual"
PORT=4433; WORK="$(mktemp -d)"; SERVER_PID=""; DUMP_PID=""
cleanup() { for p in "$SERVER_PID" "$DUMP_PID"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT
ip link set lo up; ip link set lo mtu 1500
sysctl -qw net.ipv4.tcp_no_metrics_save=1 2>/dev/null || true
half="$(awk -v r="$RTT" 'BEGIN { printf "%.3f", r / 2 }')"
tc qdisc replace dev lo root netem delay "${half}ms" limit 10000
mkdir -p "$OUT"
for profile in $PROFILES; do
  for chain in with without; do
    dir="$WORK/$profile"; pcap="$OUT/${profile}_${chain}_rtt${RTT}.pcap"
    "${PYCMD[@]}" "$HERE/pqpki_bench.py" serve --profile "$profile" --chain "$chain" \
      --dir "$dir" --bind 127.0.0.1 --port "$PORT" $MFLAG >/dev/null &
    SERVER_PID=$!
    for _ in $(seq 1 100); do
      if "${PYCMD[@]}" -c "import socket; socket.create_connection(('127.0.0.1', $PORT), 3).close()" 2>/dev/null; then break; fi
      sleep 0.3
    done
    sleep 1
    "${PYCMD[@]}" "$HERE/pcap_capture.py" --iface lo --port "$PORT" --out "$pcap" &
    DUMP_PID=$!; sleep 1
    "${PYCMD[@]}" "$HERE/pqpki_bench.py" connect --profile "$profile" --chain "$chain" \
      --dir "$dir" --host 127.0.0.1 --port "$PORT" --repeat 1 --rtt "$RTT" $MFLAG >/dev/null
    sleep 1; kill "$DUMP_PID" 2>/dev/null || true; wait "$DUMP_PID" 2>/dev/null || true; DUMP_PID=""
    kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=""
    echo "== $profile, intermediate $chain, RTT $RTT ms"
    "${PYCMD[@]}" "$HERE/pcap_flights.py" "$pcap" --port "$PORT" --rtt "$RTT" | tee "$OUT/${profile}_${chain}_rtt${RTT}.txt"
  done
done
echo "saved: $OUT"
