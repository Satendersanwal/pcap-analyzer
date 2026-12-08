"""Builds tiny synthetic captures so unit tests control every byte."""

from __future__ import annotations

import ipaddress
import struct

from analyzer.packets import ACK, FIN, SYN

PSH = 0x08


def tcp_header(sport: int, dport: int, seq: int, flags: int) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0)


def ipv4(src: str, dst: str, payload: bytes, proto: int = 6) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0x4000, 64, proto, 0,
                         ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return header + payload


def ipv6(src: str, dst: str, payload: bytes) -> bytes:
    header = struct.pack("!IHBB16s16s", 6 << 28, len(payload), 6, 64,
                         ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed)
    return header + payload


def ethernet(ip_packet: bytes, ethertype: int = 0x0800) -> bytes:
    return b"\x00" * 12 + struct.pack("!H", ethertype) + ip_packet


def pcap_file(frames: list[tuple[float, bytes]], linktype: int = 1) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for ts, frame in frames:
        out += struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(frame), len(frame)) + frame
    return out


def pcapng_file(frames: list[tuple[float, bytes]], linktype: int = 1) -> bytes:
    def block(block_type: int, body: bytes) -> bytes:
        body += b"\x00" * (-len(body) % 4)
        length = 12 + len(body)
        return struct.pack("<II", block_type, length) + body + struct.pack("<I", length)

    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", linktype, 0, 65535))
    for ts, frame in frames:
        micros = int(round(ts * 1e6))
        out += block(6, struct.pack("<IIIII", 0, micros >> 32, micros & 0xFFFFFFFF, len(frame), len(frame)) + frame)
    return out


class Conversation:
    """Generates the packets of one TCP connection between a client and a server."""

    def __init__(self, client=("10.0.0.1", 50000), server=("10.0.0.2", 80), start=1000.0, v6=False):
        self.client, self.server, self.t, self.v6 = client, server, start, v6
        self.seq = {client: 1000, server: 5000}
        self.frames: list[tuple[float, bytes]] = []

    def _frame(self, src, dst, seq, flags, payload=b"") -> bytes:
        tcp = tcp_header(src[1], dst[1], seq, flags) + payload
        ip = ipv6(src[0], dst[0], tcp) if self.v6 else ipv4(src[0], dst[0], tcp)
        return ethernet(ip, 0x86DD if self.v6 else 0x0800)

    def handshake(self) -> "Conversation":
        c, s = self.client, self.server
        self._emit(c, s, self.seq[c], SYN)
        self._emit(s, c, self.seq[s], SYN | ACK)
        self.seq[c] += 1
        self.seq[s] += 1
        self._emit(c, s, self.seq[c], ACK)
        return self

    def _emit(self, src, dst, seq, flags, payload=b""):
        self.t += 0.001
        self.frames.append((self.t, self._frame(src, dst, seq, flags, payload)))

    def send(self, from_client: bool, data: bytes, segment_size: int = 1400) -> "Conversation":
        src, dst = (self.client, self.server) if from_client else (self.server, self.client)
        for i in range(0, len(data), segment_size):
            chunk = data[i:i + segment_size]
            self._emit(src, dst, self.seq[src], ACK | PSH, chunk)
            self.seq[src] += len(chunk)
        return self

    def close(self) -> "Conversation":
        self._emit(self.client, self.server, self.seq[self.client], FIN | ACK)
        return self


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)
