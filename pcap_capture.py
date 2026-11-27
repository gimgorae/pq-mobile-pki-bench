#!/usr/bin/env python3
"""Capture TCP packets of one port on an interface into a classic pcap file.

A small stand-in for tcpdump that works inside an unprivileged user namespace, where
tcpdump cannot drop its privileges. Needs CAP_NET_RAW in the network namespace. Like
libpcap, it skips the outgoing copy of each loopback packet so every packet appears once.
Stops on SIGTERM or SIGINT.
"""
import argparse, signal, socket, struct, time

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--iface", default="lo"); ap.add_argument("--port", type=int, default=4433)
ap.add_argument("--out", required=True)
a = ap.parse_args()

run = True
def stop(*_):
    global run
    run = False
signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))  # ETH_P_ALL
s.bind((a.iface, 0)); s.settimeout(0.2)
with open(a.out, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))       # Ethernet link type
    f.flush()
    while run:
        try:
            data, addr = s.recvfrom(262144)
        except socket.timeout:
            continue
        except InterruptedError:
            continue
        ts = time.time()
        if addr[2] == 4:                                   # PACKET_OUTGOING
            continue
        ip = data[14:]
        if len(ip) < 40 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 15) * 4
        sport, dport = struct.unpack("!HH", ip[ihl:ihl + 4])
        if a.port not in (sport, dport):
            continue
        f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(data), len(data)) + data)
        f.flush()
