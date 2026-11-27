#!/usr/bin/env python3
"""Summarise one TCP connection in a pcap as bursts of payload per direction.

Reads a classic pcap file (Ethernet or Linux cooked capture, IPv4), keeps the packets of
the first connection to the given server port, and groups consecutive payload-carrying
segments from the same sender into a burst while they are less than a quarter of the
round-trip time apart. For each burst it prints the time since the SYN, the direction,
the payload bytes and the number of captured segments.
"""
import argparse, struct, sys


def packets(path):
    with open(path, "rb") as f:
        head = f.read(24)
        magic = struct.unpack("<I", head[:4])[0]
        if magic == 0xA1B2C3D4: end, nano = "<", False
        elif magic == 0xD4C3B2A1: end, nano = ">", False
        elif magic == 0xA1B23C4D: end, nano = "<", True
        elif magic == 0x4D3CB2A1: end, nano = ">", True
        else: sys.exit("not a classic pcap file")
        link = struct.unpack(end + "I", head[20:24])[0]
        while True:
            h = f.read(16)
            if len(h) < 16: return
            sec, frac, caplen, _ = struct.unpack(end + "IIII", h)
            data = f.read(caplen)
            ts = sec + frac / (1e9 if nano else 1e6)
            if link == 1: ip = data[14:]            # Ethernet
            elif link == 113: ip = data[16:]        # Linux cooked v1
            elif link == 276: ip = data[20:]        # Linux cooked v2
            else: sys.exit(f"unsupported link type {link}")
            if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6: continue
            ihl = (ip[0] & 15) * 4; total = struct.unpack("!H", ip[2:4])[0]
            tcp = ip[ihl:]
            sport, dport = struct.unpack("!HH", tcp[:4])
            off = (tcp[12] >> 4) * 4; flags = tcp[13]
            yield ts, sport, dport, flags, total - ihl - off


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pcap"); ap.add_argument("--port", type=int, default=4433)
    ap.add_argument("--rtt", type=float, default=100.0, help="emulated round-trip time in ms")
    a = ap.parse_args()
    t0 = client = None; bursts = []; gap = a.rtt / 4 / 1000
    for ts, sport, dport, flags, payload in packets(a.pcap):
        if t0 is None:
            if flags & 0x02 and not flags & 0x10 and dport == a.port: t0, client = ts, sport
            else: continue
        if client not in (sport, dport): continue
        if payload <= 0: continue
        who = "client" if sport == client else "server"
        if bursts and bursts[-1]["who"] == who and ts - bursts[-1]["last"] < gap:
            b = bursts[-1]; b["bytes"] += payload; b["segs"] += 1; b["last"] = ts
        else:
            bursts.append({"who": who, "start": ts, "last": ts, "bytes": payload, "segs": 1})
    print(f"{'t (ms)':>8} {'t / RTT':>8}  {'sender':<7}{'bytes':>8}{'segments':>10}")
    for b in bursts:
        t = (b["start"] - t0) * 1000
        print(f"{t:>8.1f} {t / a.rtt:>8.2f}  {b['who']:<7}{b['bytes']:>8}{b['segs']:>10}")


if __name__ == "__main__":
    main()
