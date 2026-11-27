#!/usr/bin/env bash
# Handshake latency under an emulated round-trip time (Linux only, needs root).
#
# Builds two network namespaces joined by a veth pair with a 1500-byte MTU, adds half of the
# target round-trip time as delay on each side with netem, and times TLS 1.3 handshakes for
# each profile with and without the intermediate certificate.
#
# Expected pattern: a handshake costs about 2 x RTT (TCP + TLS) when the server's first
# flight fits the initial congestion window, and about 3 x RTT when it does not.
#
# Usage:  sudo ./latency_linux.sh            (RTTs 20 50 100 200 ms, 30 handshakes each)
#         sudo RTTS="50 150" REPEAT=50 ./latency_linux.sh
set -euo pipefail

PY="${PY:-python3}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$HERE/results}"
RTTS="${RTTS:-20 50 100 200}"
REPEAT="${REPEAT:-30}"
PROFILES="${PROFILES:-rsa pure65 pure87_65}"
SRV_NS=pqsrv; CLI_NS=pqcli; SRV_IP=10.77.0.1; CLI_IP=10.77.0.2; PORT=4433
WORK="$(mktemp -d)"; SERVER_PID=""

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }
for tool in ip tc "$PY"; do command -v "$tool" >/dev/null || { echo "missing: $tool"; exit 1; }; done
"$PY" "$HERE/pqpki_bench.py" check

cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  ip netns del "$SRV_NS" 2>/dev/null || true
  ip netns del "$CLI_NS" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT
ip netns del "$SRV_NS" 2>/dev/null || true
ip netns del "$CLI_NS" 2>/dev/null || true

ip netns add "$SRV_NS"; ip netns add "$CLI_NS"
ip link add veth-s netns "$SRV_NS" type veth peer name veth-c netns "$CLI_NS"
ip -n "$SRV_NS" addr add "$SRV_IP/24" dev veth-s
ip -n "$CLI_NS" addr add "$CLI_IP/24" dev veth-c
ip -n "$SRV_NS" link set veth-s mtu 1500 up; ip -n "$SRV_NS" link set lo up
ip -n "$CLI_NS" link set veth-c mtu 1500 up; ip -n "$CLI_NS" link set lo up
# do not carry congestion state from one connection to the next
ip netns exec "$SRV_NS" sysctl -qw net.ipv4.tcp_no_metrics_save=1 || true

mkdir -p "$OUT"
LOG="$OUT/latency.jsonl"; : > "$LOG"
{
  echo "date: $(date -Is)"; uname -srm
  echo "congestion control: $(ip netns exec "$SRV_NS" sysctl -n net.ipv4.tcp_congestion_control)"
  echo "server route: $(ip -n "$SRV_NS" route show)"
  echo "initial congestion window: 10 segments unless the route above sets initcwnd"
} > "$OUT/latency_env.txt"

for rtt in $RTTS; do
  half="$(awk -v r="$rtt" 'BEGIN { printf "%.3f", r / 2 }')"
  tc -n "$SRV_NS" qdisc replace dev veth-s root netem delay "${half}ms"
  tc -n "$CLI_NS" qdisc replace dev veth-c root netem delay "${half}ms"
  for profile in $PROFILES; do
    for chain in with without; do
      dir="$WORK/$profile"
      ip netns exec "$SRV_NS" "$PY" "$HERE/pqpki_bench.py" serve \
        --profile "$profile" --chain "$chain" --dir "$dir" --bind "$SRV_IP" --port "$PORT" >/dev/null &
      SERVER_PID=$!
      # wait until the server accepts connections (key generation can take a moment)
      for _ in $(seq 1 100); do
        if ip netns exec "$CLI_NS" "$PY" -c "import socket; socket.create_connection(('$SRV_IP', $PORT), 3).close()" 2>/dev/null; then break; fi
        sleep 0.3
      done
      ip netns exec "$CLI_NS" "$PY" "$HERE/pqpki_bench.py" connect \
        --profile "$profile" --chain "$chain" --dir "$dir" --host "$SRV_IP" --port "$PORT" \
        --repeat "$REPEAT" --rtt "$rtt" | tee -a "$LOG"
      kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=""
    done
  done
done

"$PY" - "$LOG" "$OUT/latency.csv" <<'EOF'
import csv, json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
for r in rows:
    r["round_trips"] = round(r["median_ms"] / r["rtt_ms"], 2) if r["rtt_ms"] else ""
with open(sys.argv[2], "w", newline="", encoding="utf-8-sig") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
print(f"\n{'profile':<12}{'chain':<9}{'RTT ms':>7}{'median ms':>11}{'x RTT':>7}")
for r in rows:
    print(f"{r['profile']:<12}{r['chain']:<9}{r['rtt_ms']:>7.0f}{r['median_ms']:>11.1f}{r['round_trips']:>7}")
EOF
echo "saved: $OUT/latency.csv, $OUT/latency.jsonl, $OUT/latency_env.txt"
