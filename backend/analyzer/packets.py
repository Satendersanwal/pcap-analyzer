"""
Decodes one captured packet down to its TCP segment.

Layers: link layer (Ethernet, loopback, Linux "any" device, raw IP) -> IPv4/IPv6 -> TCP.
Anything else (UDP, ARP, IP fragments, broken headers) is classified and counted
so the report can explain what was ignored, instead of silently dropping it.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from enum import Enum

# TCP flag bits
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10


class Kind(str, Enum):
    TCP = "tcp"
    UDP = "udp"
    OTHER = "other"  # ARP, ICMP, unknown link types, ...
    FRAGMENT = "fragment"  # IP fragments: not reassembled (rare for TCP)
    MALFORMED = "malformed"  # headers shorter or inconsistent than they claim


@dataclass(slots=True)
class TcpSegment:
    timestamp: float
    src: str
    dst: str
    sport: int
    dport: int
    seq: int
    flags: int
    payload: bytes
    truncated: bool  # IP length says more bytes than were captured (snaplen too small)


ETHERTYPE_IPV4, ETHERTYPE_IPV6 = 0x0800, 0x86DD
VLAN_TAGS = {0x8100, 0x88A8, 0x9100}
IPV6_EXTENSION_HEADERS = {0, 43, 60}  # hop-by-hop, routing, destination options
IPV6_FRAGMENT = 44


def decode(linktype: int, data: bytes, timestamp: float) -> tuple[Kind, TcpSegment | None]:
    """Return what kind of packet this is and, for TCP, the decoded segment."""
    try:
        ip = _strip_link_layer(linktype, data)
        if ip is None:
            return Kind.OTHER, None
        return _decode_ip(ip, timestamp)
    except (struct.error, IndexError, ValueError):
        return Kind.MALFORMED, None


def _strip_link_layer(linktype: int, data: bytes) -> bytes | None:
    """Return the IP packet inside the link-layer frame, or None if it isn't IP."""
    if linktype == 1:  # Ethernet (also what Linux uses for the loopback device)
        ethertype, offset = struct.unpack("!H", data[12:14])[0], 14
        while ethertype in VLAN_TAGS:  # 802.1Q / QinQ tags add 4 bytes each
            ethertype, offset = struct.unpack("!H", data[offset + 2:offset + 4])[0], offset + 4
        return data[offset:] if ethertype in (ETHERTYPE_IPV4, ETHERTYPE_IPV6) else None
    if linktype in (0, 108):  # BSD/macOS loopback: 4-byte address family
        family = struct.unpack("<I" if linktype == 0 else "!I", data[:4])[0]
        if family > 0xFFFF:  # written in the other byte order
            family = struct.unpack(">I" if linktype == 0 else "<I", data[:4])[0]
        return data[4:] if family in (2, 24, 28, 30) else None  # AF_INET, AF_INET6 variants
    if linktype in (101, 12, 14, 228, 229):  # raw IP
        return data
    if linktype == 113:  # Linux cooked capture v1 (tcpdump -i any)
        return data[16:] if struct.unpack("!H", data[14:16])[0] in (ETHERTYPE_IPV4, ETHERTYPE_IPV6) else None
    if linktype == 276:  # Linux cooked capture v2
        return data[20:] if struct.unpack("!H", data[0:2])[0] in (ETHERTYPE_IPV4, ETHERTYPE_IPV6) else None
    return None


def _decode_ip(ip: bytes, timestamp: float) -> tuple[Kind, TcpSegment | None]:
    version = ip[0] >> 4
    if version == 4:
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or len(ip) < ihl:
            return Kind.MALFORMED, None
        total_length = struct.unpack("!H", ip[2:4])[0]
        flags_frag = struct.unpack("!H", ip[6:8])[0]
        if flags_frag & 0x2000 or flags_frag & 0x1FFF:  # "more fragments" bit or a fragment offset
            return Kind.FRAGMENT, None
        proto = ip[9]
        src, dst = str(ipaddress.IPv4Address(ip[12:16])), str(ipaddress.IPv4Address(ip[16:20]))
        expected_end = total_length if total_length else len(ip)  # 0 = TSO offload, trust capture
        transport = ip[ihl:expected_end]
        short = len(ip) < expected_end
    elif version == 6:
        if len(ip) < 40:
            return Kind.MALFORMED, None
        payload_length = struct.unpack("!H", ip[4:6])[0]
        proto, offset = ip[6], 40
        src, dst = str(ipaddress.IPv6Address(ip[8:24])), str(ipaddress.IPv6Address(ip[24:40]))
        while proto in IPV6_EXTENSION_HEADERS:
            proto, offset = ip[offset], offset + (ip[offset + 1] + 1) * 8
        if proto == IPV6_FRAGMENT:
            return Kind.FRAGMENT, None
        expected_end = 40 + payload_length
        transport = ip[offset:expected_end]
        short = len(ip) < expected_end
    else:
        return Kind.OTHER, None

    if proto == 17:
        return Kind.UDP, None
    if proto != 6:
        return Kind.OTHER, None
    if len(transport) < 20:
        return Kind.MALFORMED, None
    sport, dport, seq = struct.unpack("!HHI", transport[:8])
    data_offset = (transport[12] >> 4) * 4
    if data_offset < 20 or data_offset > len(transport):
        return Kind.MALFORMED, None
    return Kind.TCP, TcpSegment(
        timestamp=timestamp, src=src, dst=dst, sport=sport, dport=dport, seq=seq,
        flags=transport[13], payload=bytes(transport[data_offset:]), truncated=short,
    )
