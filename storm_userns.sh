#!/usr/bin/env bash
# Reconnection storm: many mutual-TLS connections opened at the same instant.
#
# Same namespace and netem setup as latency_userns.sh. For each profile and chain it starts a
# threaded server, opens CONNS connections at once and records the time until every one of
# them has received its first response. This models a network function or edge proxy that
# restarts and has to re-establish all of its connections.
#
# Client and server share the CPU cores of one machine, so the result mixes the effect of the
# extra round trips with the cost of signing and verification.
#
# Usage:  PY="uv run --offline --python 3.13 --with cryptography python" CONNS="200 1000" RTTS="2 5" ./storm_userns.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export PY="${PY:-python3}" OUT="${OUT:-$HERE/results/storm}" RTTS="${RTTS:-2 5}" CONNS="${CONNS:-200 1000}"
export REPEAT="${REPEAT:-5}" PROFILES="${PROFILES:-ecdsa pure87_65}" CHAINS="${CHAINS:-with without}"
read -r -a PYCMD <<< "$PY"
if [ -z "${PQ_IN_NS:-}" ]; then
  for tool in unshare ip tc; do command -v "$tool" >/dev/null || { echo "missing: $tool"; exit 1; }; done
  exec unshare -Urn env PQ_IN_NS=1 bash "$0"
fi
PORT=4433; WORK="$(mktemp -d)"; SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
ulimit -n 65535 2>/dev/null || ulimit -n "$(ulimit -Hn)"
ip link set lo up; ip link set lo mtu 1500
sysctl -qw net.ipv4.tcp_no_metrics_save=1 2>/dev/null || true
sysctl -qw net.core.somaxconn=8192 net.ipv4.tcp_max_syn_backlog=8192 2>/dev/null || true
mkdir -p "$OUT"; LOG="$OUT/storm.jsonl"; touch "$LOG"
{ echo "date: $(date -Is)"; uname -srm; echo "cpus: $(nproc)"; echo "open files: $(ulimit -n)"
  echo "python: $("${PYCMD[@]}" -c 'import sys, ssl; print(sys.version.split()[0], "|", ssl.OPENSSL_VERSION)')"
  echo "somaxconn: $(sysctl -n net.core.somaxconn 2>/dev/null)"; } > "$OUT/storm_env.txt"
for rtt in $RTTS; do
  half="$(awk -v r="$rtt" 'BEGIN { printf "%.3f", r / 2 }')"
  tc qdisc replace dev lo root netem delay "${half}ms" limit 1000000
  for profile in $PROFILES; do
    for chain in $CHAINS; do
      dir="$WORK/$profile"
      "${PYCMD[@]}" "$HERE/pqpki_bench.py" serve --threads --profile "$profile" --chain "$chain" \
        --dir "$dir" --bind 127.0.0.1 --port "$PORT" --mutual >/dev/null &
      SERVER_PID=$!
      for _ in $(seq 1 100); do
        if "${PYCMD[@]}" -c "import socket; socket.create_connection(('127.0.0.1', $PORT), 3).close()" 2>/dev/null; then break; fi
        sleep 0.3
      done
      for conns in $CONNS; do
        "${PYCMD[@]}" "$HERE/pqpki_bench.py" storm --profile "$profile" --chain "$chain" --dir "$dir" \
          --host 127.0.0.1 --port "$PORT" --mutual --conns "$conns" --repeat "$REPEAT" --rtt "$rtt" | tee -a "$LOG"
      done
      kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=""
    done
  done
done
echo "saved: $LOG"
