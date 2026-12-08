"""
Tiny tcpdump replacement for Linux: captures TCP packets on an interface with a
raw AF_PACKET socket and writes a standard .pcap file.

capture.sh prefers the real tcpdump; this is the fallback for machines (or CI
containers) where tcpdump is not installed. It needs root (raw sockets) and
only works on Linux.

Usage: sudo python3 pycapture.py --iface lo --ports 8000 8443 --out ../samples/sample_http.pcap
Stops on Ctrl+C or SIGTERM.
"""

from __future__ import annotations

import argparse
import signal
import socket
import struct
import time

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
LINKTYPE_ETHERNET = 1


def tcp_ports(frame: bytes) -> tuple[int, int] | None:
    """Return (src_port, dst_port) if the Ethernet frame carries IPv4/IPv6 TCP."""
    if len(frame) < 14:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype == 0x0800:  # IPv4
        ihl = (frame[14] & 0x0F) * 4
        if frame[23] != 6:
            return None
        start = 14 + ihl
    elif ethertype == 0x86DD:  # IPv6 (no extension headers on loopback test traffic)
        if frame[20] != 6:
            return None
        start = 14 + 40
    else:
        return None
    if len(frame) < start + 4:
        return None
    return struct.unpack("!HH", frame[start:start + 4])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iface", default="lo")
    parser.add_argument("--ports", type=int, nargs="+", default=[8000, 8443])
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((args.iface, 0))
    sock.settimeout(0.5)
    wanted = set(args.ports)

    stop = False

    def handle_stop(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)

    written = 0
    with open(args.out, "wb") as out:
        # pcap global header: magic, version 2.4, tz offset, sigfigs, snaplen, link type
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, LINKTYPE_ETHERNET))
        while not stop:
            try:
                frame, addr = sock.recvfrom(262144)
            except socket.timeout:
                continue
            except InterruptedError:
                continue
            # On loopback every packet is seen twice (outgoing + incoming); keep one copy,
            # the same thing libpcap does for tcpdump.
            if addr[2] == PACKET_OUTGOING:
                continue
            ports = tcp_ports(frame)
            if not ports or not (wanted & set(ports)):
                continue
            ts = time.time()
            sec, usec = int(ts), int((ts % 1) * 1_000_000)
            out.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            out.write(frame)
            out.flush()
            written += 1
    print(f"pycapture: wrote {written} packets to {args.out}")


if __name__ == "__main__":
    main()
