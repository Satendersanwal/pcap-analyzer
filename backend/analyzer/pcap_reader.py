"""
Reads packets out of .pcap and .pcapng files using only the standard library.

Why hand-written: both formats are simple binary containers (a file header,
then length-prefixed records), and reading them ourselves keeps the default
engine dependency-free. The packet *contents* are decoded in packets.py.

Formats handled
- pcap:   magic a1b2c3d4 (microsecond timestamps) or a1b23c4d (nanosecond),
          in either byte order.
- pcapng: Section Header, Interface Description, Enhanced/Simple/obsolete Packet
          blocks. Each interface can have its own link type and timestamp unit.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterator


class PcapFormatError(ValueError):
    """The file is not a pcap/pcapng file, or its header is unreadable."""


@dataclass(slots=True)
class RawPacket:
    timestamp: float  # seconds since the Unix epoch
    linktype: int  # what the first header is (1 = Ethernet, 0 = BSD loopback, ...)
    data: bytes  # captured bytes (may be shorter than the original packet)
    original_length: int  # length on the wire; > len(data) means snaplen cut it


@dataclass
class ReadStats:
    truncated_file: bool = False  # file ended in the middle of a record


PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


def sniff_format(header: bytes) -> str | None:
    """Return 'pcap', 'pcapng' or None from the first 4 bytes. Used for upload validation."""
    if header[:4] in PCAP_MAGICS:
        return "pcap"
    if header[:4] == PCAPNG_SHB:
        return "pcapng"
    return None


def read_packets(path: str, stats: ReadStats | None = None) -> Iterator[RawPacket]:
    """Yield every packet in the file, whichever of the two formats it uses."""
    stats = stats if stats is not None else ReadStats()
    with open(path, "rb") as f:
        magic = f.read(4)
        if not magic:
            return  # empty file: nothing to yield, the caller reports "no packets"
        fmt = sniff_format(magic)
        f.seek(0)
        if fmt == "pcap":
            yield from _read_pcap(f, stats)
        elif fmt == "pcapng":
            yield from _read_pcapng(f, stats)
        else:
            raise PcapFormatError("not a pcap or pcapng file (unknown magic number)")


def _read_pcap(f: BinaryIO, stats: ReadStats) -> Iterator[RawPacket]:
    header = f.read(24)
    if len(header) < 24:
        raise PcapFormatError("pcap global header is truncated")
    endian, ts_unit = PCAP_MAGICS[header[:4]]
    linktype = struct.unpack(endian + "I", header[20:24])[0] & 0xFFFF  # upper bits hold FCS flags
    record = struct.Struct(endian + "IIII")
    while True:
        rec_header = f.read(16)
        if not rec_header:
            return
        if len(rec_header) < 16:
            stats.truncated_file = True
            return
        ts_sec, ts_frac, incl_len, orig_len = record.unpack(rec_header)
        data = f.read(incl_len)
        if len(data) < incl_len:
            stats.truncated_file = True  # capture was cut off mid-packet (e.g. tcpdump killed)
            return
        yield RawPacket(ts_sec + ts_frac * ts_unit, linktype, data, orig_len)


def _read_pcapng(f: BinaryIO, stats: ReadStats) -> Iterator[RawPacket]:
    endian = "<"
    interfaces: list[tuple[int, float]] = []  # per interface: (linktype, timestamp unit)
    while True:
        head = f.read(8)
        if not head:
            return
        if len(head) < 8:
            stats.truncated_file = True
            return
        block_type = struct.unpack(endian + "I", head[:4])[0]
        if head[:4] == PCAPNG_SHB:
            # Byte-order magic decides the endianness of this whole section.
            bom = f.read(4)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            block_len = struct.unpack(endian + "I", head[4:8])[0]
            f.read(block_len - 12)  # rest of the SHB (version, options) is not needed
            interfaces = []  # interface IDs restart in every section
            continue
        block_len = struct.unpack(endian + "I", head[4:8])[0]
        if block_len < 12:
            raise PcapFormatError("corrupt pcapng block length")
        body = f.read(block_len - 8)
        if len(body) < block_len - 8:
            stats.truncated_file = True
            return
        body = body[:-4]  # drop the trailing copy of the block length

        if block_type == 1:  # Interface Description Block
            linktype = struct.unpack(endian + "H", body[:2])[0]
            interfaces.append((linktype, _if_tsresol(body[8:], endian)))
        elif block_type == 6:  # Enhanced Packet Block
            iface, ts_hi, ts_lo, cap_len, orig_len = struct.unpack(endian + "IIIII", body[:20])
            linktype, unit = interfaces[iface] if iface < len(interfaces) else (1, 1e-6)
            yield RawPacket(((ts_hi << 32) | ts_lo) * unit, linktype, body[20:20 + cap_len], orig_len)
        elif block_type == 3:  # Simple Packet Block: no timestamp, interface 0
            orig_len = struct.unpack(endian + "I", body[:4])[0]
            linktype = interfaces[0][0] if interfaces else 1
            yield RawPacket(0.0, linktype, body[4:4 + orig_len], orig_len)
        elif block_type == 2:  # obsolete Packet Block
            iface, _drops, ts_hi, ts_lo, cap_len, orig_len = struct.unpack(endian + "HHIIII", body[:20])
            linktype, unit = interfaces[iface] if iface < len(interfaces) else (1, 1e-6)
            yield RawPacket(((ts_hi << 32) | ts_lo) * unit, linktype, body[20:20 + cap_len], orig_len)
        # Other blocks (name resolution, statistics, TLS secrets, ...) are skipped.


def _if_tsresol(options: bytes, endian: str) -> float:
    """Find the if_tsresol option (code 9). Default resolution is microseconds."""
    pos = 0
    while pos + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[pos:pos + 4])
        if code == 0:
            break
        if code == 9 and length >= 1:
            value = options[pos + 4]
            # High bit clear: 10^-value seconds. High bit set: 2^-value seconds.
            return 2.0 ** -(value & 0x7F) if value & 0x80 else 10.0 ** -value
        pos += 4 + ((length + 3) & ~3)  # option values are padded to 4 bytes
    return 1e-6
