#!/usr/bin/env bash
# Same measurement as latency_userns.sh (mutual TLS, time to first response) with a second TLS
# implementation: rustls 0.23 + aws-lc-rs (rustls_impl/). Certificates are the ones that
# pqpki_bench.py generates. Build the binary first:
#   cd rustls_impl && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release
# Usage:  PY="..." BIN=rustls_impl/target/release/mtls2 RTTS="20 100" ./impl2_userns.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export PY="${PY:-python3}" OUT="${OUT:-$HERE/results/rustls}" RTTS="${RTTS:-20 100}" REPEAT="${REPEAT:-20}"
export PROFILES="${PROFILES:-ecdsa pure87_65}" CHAINS="${CHAINS:-with without}" BIN="${BIN:-$HERE/rustls_impl/target/release/mtls2}"
export LOSS="${LOSS:-0}"
read -r -a PYCMD <<< "$PY"
if [ -z "${PQ_IN_NS:-}" ]; then exec unshare -Urn env PQ_IN_NS=1 bash "$0"; fi
PORT=4433; WORK="$(mktemp -d)"; SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
cp "$BIN" "$WORK/mtls2"; chmod +x "$WORK/mtls2"
ip link set lo up; ip link set lo mtu 1500
sysctl -qw net.ipv4.tcp_no_metrics_save=1 2>/dev/null || true
LOSSARG=""; [ "$LOSS" != 0 ] && LOSSARG="loss ${LOSS}%"
mkdir -p "$OUT"; LOG="$OUT/latency_mutual_rustls.jsonl"; : > "$LOG"
"${PYCMD[@]}" - "$HERE" "$WORK" $PROFILES <<'EOF'
import sys
sys.path.insert(0, sys.argv[1])
import pqpki_bench as b
for name in sys.argv[3:]:
    slug, label, r, c, e, ok = next(p for p in b.PROFILES if p[0] == name)
    b.write_material(f"{sys.argv[2]}/{name}", r[0], c[0], e[0])
EOF
for rtt in $RTTS; do
  half="$(awk -v r="$rtt" 'BEGIN { printf "%.3f", r / 2 }')"
  tc qdisc replace dev lo root netem delay "${half}ms" $LOSSARG limit 100000
  for profile in $PROFILES; do
    for chain in $CHAINS; do
      "$WORK/mtls2" serve "$WORK/$profile" "$chain" "$PORT" >/dev/null &
      SERVER_PID=$!; sleep 1
      "$WORK/mtls2" connect "$WORK/$profile" "$chain" "$PORT" "$REPEAT" "$rtt" "$profile" | tee -a "$LOG" | cut -c1-260
      kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=""
    done
  done
done
echo "saved: $LOG"
