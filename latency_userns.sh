#!/usr/bin/env bash
# Handshake latency under an emulated round-trip time, without root.
#
# Re-runs itself inside an unprivileged user + network namespace, sets the loopback MTU to
# 1500 bytes and adds half of the target round-trip time as netem delay on loopback (every
# packet crosses loopback once, so the round trip is twice the delay). Then it times TLS 1.3
# handshakes for each profile with and without the intermediate certificate.
#
# Expected pattern: about 2 x RTT (TCP + TLS) when the server's first flight fits the
# initial congestion window, about 3 x RTT when it does not.
#
# Usage:  ./latency_userns.sh
#         PY="uv run --offline --python 3.13 --with cryptography python" ./latency_userns.sh
#         RTTS="50 150" REPEAT=50 PROFILES="rsa pure65" ./latency_userns.sh
#         LOSS=1 REPEAT=200 ./latency_userns.sh        (1 % packet loss in each direction)
#         INITCWND=20 CHAINS=with ./latency_userns.sh  (larger initial congestion window)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
export PY="${PY:-python3}" OUT="${OUT:-$HERE/results}" RTTS="${RTTS:-20 50 100 200}"
export REPEAT="${REPEAT:-30}" PROFILES="${PROFILES:-rsa pure65 pure87_65}" SKIP_CHECK="${SKIP_CHECK:-0}" MUTUAL="${MUTUAL:-0}"
export LOSS="${LOSS:-0}" INITCWND="${INITCWND:-}" CHAINS="${CHAINS:-with without}"
read -r -a PYCMD <<< "$PY"

if [ -z "${PQ_IN_NS:-}" ]; then
  for tool in unshare ip tc; do command -v "$tool" >/dev/null || { echo "missing: $tool"; exit 1; }; done
  [ "$SKIP_CHECK" = 1 ] || "${PYCMD[@]}" "$HERE/pqpki_bench.py" check
  exec unshare -Urn env PQ_IN_NS=1 bash "$0"
fi

MFLAG=""; NAME=latency; if [ "$MUTUAL" = 1 ]; then MFLAG="--mutual"; NAME=latency_mutual; fi
PORT=4433; WORK="$(mktemp -d)"; SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT

ip link set lo up
ip link set lo mtu 1500
if [ -n "$INITCWND" ]; then   # raise the initial congestion window on the loopback routes
  ip route change local 127.0.0.1 dev lo table local proto kernel scope host src 127.0.0.1 initcwnd "$INITCWND"
  ip route change local 127.0.0.0/8 dev lo table local proto kernel scope host src 127.0.0.1 initcwnd "$INITCWND"
fi
LOSSARG=""; [ "$LOSS" != 0 ] && LOSSARG="loss ${LOSS}%"
export PQ_LOSS="$LOSS" PQ_INITCWND="$INITCWND"
sysctl -qw net.ipv4.tcp_no_metrics_save=1 2>/dev/null || true   # no congestion state carried between connections

mkdir -p "$OUT"
LOG="$OUT/$NAME.jsonl"; : > "$LOG"
{
  echo "date: $(date -Is)"; uname -srm
  echo "python: $("${PYCMD[@]}" -c 'import sys, ssl; print(sys.version.split()[0], "|", ssl.OPENSSL_VERSION)')"
  echo "congestion control: $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown)"
  echo "tcp timestamps: $(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || echo unknown)"
  echo "loopback: $(ip -o link show lo | sed 's/.*mtu \([0-9]*\).*/mtu \1/')"
  echo "local routes: $(ip route show table local | tr '\n' ';')"
  echo "initial congestion window: 10 segments unless a route above sets initcwnd"
  echo "netem loss per direction: ${LOSS}%"
} > "$OUT/${NAME}_env.txt"

for rtt in $RTTS; do
  half="$(awk -v r="$rtt" 'BEGIN { printf "%.3f", r / 2 }')"
  tc qdisc replace dev lo root netem delay "${half}ms" $LOSSARG limit 100000
  for profile in $PROFILES; do
    for chain in $CHAINS; do
      dir="$WORK/$profile"
      "${PYCMD[@]}" "$HERE/pqpki_bench.py" serve --profile "$profile" --chain "$chain" \
        --dir "$dir" --bind 127.0.0.1 --port "$PORT" $MFLAG >/dev/null &
      SERVER_PID=$!
      for _ in $(seq 1 100); do   # wait until the server accepts connections
        if "${PYCMD[@]}" -c "import socket; socket.create_connection(('127.0.0.1', $PORT), 3).close()" 2>/dev/null; then break; fi
        sleep 0.3
      done
      "${PYCMD[@]}" "$HERE/pqpki_bench.py" connect --profile "$profile" --chain "$chain" \
        --dir "$dir" --host 127.0.0.1 --port "$PORT" --repeat "$REPEAT" --rtt "$rtt" $MFLAG | tee -a "$LOG"
      kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=""
    done
  done
done

"${PYCMD[@]}" - "$LOG" "$OUT/$NAME.csv" <<'EOF'
import csv, json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
for r in rows:
    r["round_trips"] = round(r["median_ms"] / r["rtt_ms"], 2) if r["rtt_ms"] else ""
    r["response_round_trips"] = round(r["response_median_ms"] / r["rtt_ms"], 2) if r["rtt_ms"] else ""
with open(sys.argv[2], "w", newline="", encoding="utf-8-sig") as f:
    keys = [k for k in rows[0] if not k.endswith("samples_ms")]   # every repetition stays in the .jsonl
    w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore"); w.writeheader(); w.writerows(rows)
print(f"\n{'profile':<12}{'chain':<9}{'RTT ms':>7}{'handshake':>11}{'x RTT':>7}{'response':>11}{'x RTT':>7}")
for r in rows:
    print(f"{r['profile']:<12}{r['chain']:<9}{r['rtt_ms']:>7.0f}{r['median_ms']:>11.1f}{r['round_trips']:>7}"
          f"{r['response_median_ms']:>11.1f}{r['response_round_trips']:>7}")
EOF
echo "saved: $OUT/$NAME.csv, $OUT/$NAME.jsonl, $OUT/${NAME}_env.txt"
