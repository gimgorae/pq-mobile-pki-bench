# pq-mobile-pki-bench

Scripts and raw results for measuring what post-quantum certificates cost in
mutually authenticated TLS 1.3, the way a mobile network uses it between core
network functions and between operators.

Everything here runs on one Linux machine. Delay is emulated on the loopback
interface, so the numbers describe a controlled setup and not a live network.

## What is measured

- **Bytes on the wire** (`wire`): the handshake data the server sends before the
  client's last flight, and the client's last flight (Certificate,
  CertificateVerify, Finished).
- **Time to first response** (`latency_userns.sh`): from opening the TCP connection
  until the client receives the reply to a one-byte request sent right behind its
  last handshake flight. The server replies only after it has verified the client's
  certificate. Dividing by the emulated round-trip time gives the number of round
  trips; it includes one for the TCP handshake and one for request and reply, so
  the baseline is three.
- **Computed sizes** (`calc`): flight sizes from the public-key and signature sizes
  in the standards plus the non-cryptographic certificate fields measured on a test
  certificate. Used for the composite (ECDSA + ML-DSA) profiles, which the libraries
  below cannot generate.

- **Packet flow** (`capture_userns.sh`): one connection per condition is captured on
  loopback and summarised by `pcap_flights.py` as bursts of TCP payload per direction.
  A flight larger than the initial congestion window appears as two bursts one round
  trip apart.

## Profiles

| Profile | Root / CA / end entity | Source of numbers |
| --- | --- | --- |
| `ecdsa` | ECDSA P-256 on all layers | measured |
| `rsa` | RSA-2048 on all layers | measured |
| `pure65` | ML-DSA-65 on all layers | measured |
| `pure87_65` | ML-DSA-87 for root and CA, ML-DSA-65 for end entity | measured |
| proposed | composite: P-384 + ML-DSA-87 for CA, P-256 + ML-DSA-65 for end entity | computed |
| composite, category 5 | composite at category 5 on all layers | computed |

All runs negotiate the hybrid key share X25519MLKEM768. The chain has three levels
(root, intermediate CA, end entity). "with" means the intermediate certificate is
sent in the handshake; "without" means the peer already holds it. In mutual TLS the
server and the client use two separate PKIs of the same profile, as two operators
would. Host names in the test certificates are placeholders.

## Requirements

- Linux with unprivileged user namespaces, `ip` and `tc` (iproute2)
- Python 3.13 linked against OpenSSL 3.5 or later (ML-DSA and X25519MLKEM768)
- `cryptography` 45 or later

The results in this repository were produced with Linux 6.8, Python 3.13.18,
OpenSSL 3.5.9 and cryptography 50.0.2. Initial congestion window 10 segments
(kernel default), loopback MTU 1500, CUBIC, no session resumption, TCP_NODELAY set
on both ends.

## Running

```bash
python pqpki_bench.py check                    # library support
python pqpki_bench.py calc                     # computed sizes
python pqpki_bench.py wire --repeat 10         # server-only authentication
python pqpki_bench.py wire --repeat 10 --mutual

# time to first response, mutual TLS, operator-to-operator delays
REPEAT=20 MUTUAL=1 PROFILES="ecdsa pure65 pure87_65" RTTS="20 50 100 200" bash latency_userns.sh
# delays typical inside a core network
REPEAT=30 MUTUAL=1 PROFILES="ecdsa pure65 pure87_65" RTTS="1 2 5" OUT="$PWD/results/core_rtt" bash latency_userns.sh
```

`latency_userns.sh` re-runs itself in an unprivileged user and network namespace,
sets the loopback MTU to 1500 and adds half of the target round-trip time as netem
delay. Set `PY` to choose the interpreter, for example
`PY="uv run --python 3.13 --with cryptography python"`. `latency_linux.sh` is a
variant that uses two network namespaces and needs root; it has not been tested.

```bash
# packet capture of one handshake per condition (no tcpdump or root needed)
RTT=100 PROFILES="ecdsa pure87_65" bash capture_userns.sh
```

Two switches reproduce the implementation effects discussed in the paper:

- `PQ_NAGLE=1` leaves Nagle's algorithm on at both ends. The tail of a multi-write
  flight, or the request that follows it, then waits for an ACK. In mutual TLS the
  post-quantum profile without the intermediate went back to five round trips and
  the ECDSA baseline rose to four or more.
- `PQ_SAME_PKI=1` puts server and client under one PKI. OpenSSL completes the chain
  it sends from its trust store, so an endpoint configured with only its own
  certificate still sends the pre-distributed intermediate and the root.

## Results

Mutual TLS, bytes (`results/wire_mutual.csv`):

| Profile | Intermediate | Server flight | Client flight |
| --- | --- | --- | --- |
| ECDSA P-256 | with | 3,157 | 1,839 |
| ECDSA P-256 | without | 2,384 | 1,065 |
| ML-DSA-65 | with | 16,646 | 15,328 |
| ML-DSA-65 | without | 10,747 | 9,429 |
| CA ML-DSA-87, EE ML-DSA-65 | with | 19,922 | 18,604 |
| CA ML-DSA-87, EE ML-DSA-65 | without | 12,065 | 10,747 |

Mutual TLS, median time to first response in ms (`results/latency_mutual_samples.csv`;
every repetition is in the matching `.jsonl`). The interquartile range is at most
1.9 ms in all 42 conditions.

| Profile | Intermediate | 1 | 2 | 5 | 20 | 50 | 100 | 200 ms RTT |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ECDSA P-256 | with | 5.2 | 8.4 | 17.6 | 63.6 | 153.8 | 303.2 | 603.4 |
| CA ML-DSA-87, EE ML-DSA-65 | with | 8.0 | 13.0 | 28.6 | 104.7 | 255.6 | 504.7 | 1,004.7 |
| CA ML-DSA-87, EE ML-DSA-65 | without | 7.0 | 9.7 | 18.5 | 65.6 | 156.4 | 304.5 | 604.6 |

`results/latency_mutual.csv` and `results/core_rtt/` hold an earlier run of the same
conditions that kept only the median, minimum and maximum.

Mutual TLS, captured bursts at 100 ms RTT (`results/pcap/`), CA ML-DSA-87 and EE
ML-DSA-65:

| Intermediate | Server bursts (bytes) | Client bursts after ClientHello (bytes) |
| --- | --- | --- |
| with | 14,232 then 5,690 one round trip later | 14,232 then 4,395 one round trip later |
| without | 12,065 | 10,770 |

The client figures include the 23-byte request record. The `.pcap` files hold only
the test connections.

Other files: `results/wire.csv` and `results/latency.csv` (server-only
authentication), `results/latency_nagle_on.csv` (Nagle left on, server-only
authentication), `results/nagle_mutual/` (Nagle left on at both ends, mutual TLS),
`results/same_pki_autochain/` (one shared PKI),
`results/raw_mutual_runs/` (the per-delay runs merged into `latency_mutual.csv`),
`results/calc.json` (computed sizes).

## Limits

- One machine, emulated delay, no loss or jitter.
- One TLS implementation.
- Composite certificates and IKEv2 are not measured.

## Additional measurements (December 2026)

Added in response to review comments. Results are under `results/rev2/`.

| What | How to run | Result |
| --- | --- | --- |
| Packet loss | `LOSS=1 REPEAT=200 MUTUAL=1 PROFILES="ecdsa pure87_65" RTTS="20" ./latency_userns.sh` (also `LOSS=2`, `RTTS="100"`) | Medians unchanged (3 vs 5 round trips). At 2 % loss the share of connections delayed by more than half a round trip was 15-24 % (ECDSA), 23-26 % (ML-DSA, intermediate omitted) and 28 % (intermediate sent). |
| Larger initial congestion window | `INITCWND=16 CHAINS=with MUTUAL=1 PROFILES="pure87_65 pure65" RTTS="20 100" ./latency_userns.sh` (also `INITCWND=20`) | With 16 or 20 segments the chain with the intermediate certificate also takes 3 round trips. |
| Reconnection storm | `CONNS="200 500 1000" RTTS="5" ./storm_userns.sh` | 1,000 simultaneous mutual-TLS connections: about 1.0 s with ECDSA and about 2.0 s with ML-DSA, with or without the intermediate certificate. Recovery time follows signing and verification cost, not round trips (client and server share two cores). |
| Second TLS implementation | build `rustls_impl/` (`RUSTFLAGS="-C target-feature=+crt-static" cargo build --release`), then `BIN=rustls_impl/target/release/mtls2 RTTS="5 20 100" ./impl2_userns.sh` | rustls 0.23.48 + aws-lc-rs: same pattern as OpenSSL (5 round trips with the intermediate certificate, 3 without). rustls builds paths only from trust anchors and the certificates the peer sends, so a pre-distributed intermediate is loaded as a trust anchor. |

All of these use the same namespace, MTU 1500 and netem setup as `latency_userns.sh`. `cryptography` was pinned to 50.0.2 for these runs.
