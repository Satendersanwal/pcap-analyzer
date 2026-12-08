"""
Turns a capture file into a flat list of HTTP messages (RawHttpMessage).

Two engines produce the same output:

- "python" (default): our own pcap reader + TCP reassembly + HTTP/1.x parser.
  No external programs needed, fully unit-tested.
- "tshark": Wireshark's command-line dissector. Chosen automatically when a TLS
  key log file is given, because decrypting TLS needs Wireshark's TLS stack.

The python pass always runs first, even in tshark mode: it gives capture statistics,
counts TLS streams (with their SNI host names), and finds which ports carry HTTP or
TLS so tshark can be told to decode those ports (tshark only recognises HTTP on a
few well-known ports by default, and 8000/8443 are not among them).

Pairing requests with responses is NOT done here; that is transactions.py's job.
"""

from __future__ import annotations

import json
import re
import shutil
import struct
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from . import packets
from .http_parser import looks_like_request, looks_like_response, parse_messages
from .models import CaptureStats, TlsInfo
from .pcap_reader import ReadStats, read_packets
from .tcp_reassembly import StreamTable, TcpStream


class DecodeError(RuntimeError):
    """The capture could not be decoded (bad file, tshark failure, ...)."""


@dataclass
class RawHttpMessage:
    kind: str  # "request" or "response"
    stream_id: int
    start_ts: float  # capture time of the first byte
    end_ts: float  # capture time of the last byte
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    version: str = "HTTP/1.1"
    method: str = ""  # requests
    target: str = ""  # requests: the path + query as sent
    status: int = 0  # responses
    reason: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    wire_body_size: int = 0
    encodings: list[str] = field(default_factory=list)
    incomplete: bool = False
    decode_error: str | None = None
    tls: bool = False  # carried inside (decrypted) TLS
    frame: int | None = None  # tshark frame number
    link_frame: int | None = None  # tshark: frame of the matching request/response


@dataclass
class DecodeResult:
    engine: str
    messages: list[RawHttpMessage]
    capture: CaptureStats
    tls: TlsInfo
    warnings: list[str] = field(default_factory=list)
    http_ports: set[int] = field(default_factory=set)
    tls_ports: set[int] = field(default_factory=set)


def decode(path: str, keylog: str | None = None, engine: str = "auto") -> DecodeResult:
    """Pick an engine. 'auto' = tshark only if a key log was given (TLS decryption)."""
    if engine == "auto":
        engine = "tshark" if keylog else "python"
    result = decode_python(path)
    if engine == "tshark":
        result = decode_tshark(path, keylog, result)
    return result


# ============================================================== python engine
def decode_python(path: str) -> DecodeResult:
    stats, read_stats, table = CaptureStats(), ReadStats(), StreamTable()
    for pkt in read_packets(path, read_stats):
        stats.packets += 1
        if pkt.timestamp:
            stats.first_ts = pkt.timestamp if stats.first_ts is None else min(stats.first_ts, pkt.timestamp)
            stats.last_ts = pkt.timestamp if stats.last_ts is None else max(stats.last_ts, pkt.timestamp)
        kind, segment = packets.decode(pkt.linktype, pkt.data, pkt.timestamp)
        if kind is packets.Kind.TCP:
            stats.tcp_packets += 1
            table.add(segment)
        elif kind is packets.Kind.UDP:
            stats.udp_packets += 1
        elif kind is packets.Kind.FRAGMENT:
            stats.ip_fragments += 1
        elif kind is packets.Kind.MALFORMED:
            stats.malformed_packets += 1
        else:
            stats.other_packets += 1
    stats.truncated_file = read_stats.truncated_file
    stats.tcp_streams = len(table.streams)
    if stats.first_ts is not None and stats.last_ts is not None:
        stats.duration_s = round(stats.last_ts - stats.first_ts, 3)

    result = DecodeResult(engine="python", messages=[], capture=stats, tls=TlsInfo())
    server_names: set[str] = set()
    for stream in table.streams:
        _decode_stream(stream, result, server_names)
    result.tls.server_names = sorted(server_names)
    result.warnings = _warnings(result)
    return result


def _decode_stream(stream: TcpStream, result: DecodeResult, server_names: set[str]) -> None:
    """Classify one TCP connection (HTTP / TLS / HTTP2 / other) and extract HTTP messages."""
    client, server = _orient(stream)
    c2s, s2c = stream.direction(client).runs(), stream.direction(server).runs()
    if not c2s and not s2c:
        return  # handshake only, no data
    first_c = c2s[0].data if c2s else b""
    first_s = s2c[0].data if s2c else b""

    if _is_tls_record(first_c) or _is_tls_record(first_s):
        result.tls.tls_streams += 1
        result.tls_ports.add(server[1])
        if name := parse_sni(first_c):
            server_names.add(name)
        return
    if first_c.startswith(b"PRI * HTTP/2.0"):
        result.tls.http2_streams += 1  # cleartext HTTP/2 (h2c): not supported, counted
        return
    if not (looks_like_request(first_c) or looks_like_response(first_s)):
        result.capture.non_http_streams += 1
        return

    result.capture.http_streams += 1
    result.http_ports.add(server[1])
    if any(run.after_gap for run in c2s + s2c):
        result.capture.streams_with_gaps += 1
    truncated = stream.direction(client).truncated or stream.direction(server).truncated

    requests = []
    for run in c2s:
        for m in parse_messages(run.data, is_request=True):
            requests.append(m)
            result.messages.append(_to_raw(m, run, stream.id, client, server, truncated))
    methods = iter([m.method for m in requests])
    for run in s2c:
        for m in parse_messages(run.data, is_request=False, request_methods=methods):
            result.messages.append(_to_raw(m, run, stream.id, server, client, truncated))


def _orient(stream: TcpStream) -> tuple[tuple[str, int], tuple[str, int]]:
    """Work out (client, server). Best evidence: who sent the SYN; then who speaks first."""
    a, b = stream.a, stream.b
    if stream.client:
        return (a, b) if stream.client == a else (b, a)
    for side, other in ((a, b), (b, a)):
        runs = stream.direction(side).runs()
        if runs and looks_like_request(runs[0].data):
            return side, other
        if runs and looks_like_response(runs[0].data):
            return other, side
    return (a, b) if a[1] > b[1] else (b, a)  # clients usually use the higher, ephemeral port


def _to_raw(m, run, stream_id, src, dst, truncated) -> RawHttpMessage:
    return RawHttpMessage(
        kind="request" if m.is_request else "response",
        stream_id=stream_id,
        start_ts=run.time_at(m.start),
        end_ts=run.time_at(max(m.end - 1, m.start)),
        src_ip=src[0], src_port=src[1], dst_ip=dst[0], dst_port=dst[1],
        version=m.version, method=m.method, target=m.target, status=m.status, reason=m.reason,
        headers=m.headers, body=m.body, wire_body_size=m.wire_body_size, encodings=m.encodings,
        incomplete=m.incomplete or truncated, decode_error=m.decode_error,
    )


def _is_tls_record(data: bytes) -> bool:
    """TLS records start with content type 0x16 (handshake) and version 0x03 0x00..0x04."""
    return len(data) >= 3 and data[0] == 0x16 and data[1] == 0x03 and data[2] <= 0x04


def parse_sni(data: bytes) -> str | None:
    """
    Read the server name (SNI) from a TLS ClientHello. The SNI is sent in clear text
    even in TLS 1.3, so we can say which hosts were contacted without decrypting.
    """
    try:
        if not _is_tls_record(data) or data[5] != 1:  # handshake type 1 = ClientHello
            return None
        pos = 5 + 4 + 2 + 32  # record header, handshake header, client version, random
        pos += 1 + data[pos]  # session id
        pos += 2 + struct.unpack("!H", data[pos:pos + 2])[0]  # cipher suites
        pos += 1 + data[pos]  # compression methods
        end = pos + 2 + struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", data[pos:pos + 4])
            if ext_type == 0:  # server_name extension
                name_len = struct.unpack("!H", data[pos + 7:pos + 9])[0]
                return data[pos + 9:pos + 9 + name_len].decode("ascii", "replace")
            pos += 4 + ext_len
    except (IndexError, struct.error):
        return None
    return None


def _warnings(result: DecodeResult) -> list[str]:
    """Plain-language notes about anything that limits the analysis."""
    c, t, out = result.capture, result.tls, []
    if c.packets == 0:
        out.append("The capture file contains no packets.")
    elif c.tcp_packets == 0:
        out.append("No TCP packets found, so there is no HTTP traffic to analyse.")
    if c.truncated_file:
        out.append("The capture file ends in the middle of a packet (was the capture stopped abruptly?). "
                   "Everything before that point was analysed.")
    if t.tls_streams and t.decrypted_streams < t.tls_streams:
        hosts = f" (hosts: {', '.join(t.server_names[:5])})" if t.server_names else ""
        out.append(f"TLS traffic detected in {t.tls_streams - t.decrypted_streams} TCP stream(s){hosts} "
                   "but it could not be decrypted. Provide the SSLKEYLOGFILE key log to decrypt it.")
    if t.http2_streams:
        out.append(f"{t.http2_streams} HTTP/2 stream(s) detected; HTTP/2 is not supported yet.")
    if c.streams_with_gaps:
        out.append(f"{c.streams_with_gaps} HTTP stream(s) have missing TCP segments; some messages may be partial.")
    if c.malformed_packets:
        out.append(f"{c.malformed_packets} malformed packet(s) were skipped.")
    if c.ip_fragments:
        out.append(f"{c.ip_fragments} IP fragment(s) were skipped (IP reassembly is not implemented).")
    return out


# ============================================================== tshark engine
TSHARK_PREFS = [
    "tcp.desegment_tcp_streams:TRUE",  # TCP reassembly
    "http.desegment_headers:TRUE",  # wait for complete headers...
    "http.desegment_body:TRUE",  # ...and complete bodies
    "http.dechunk_body:TRUE",  # undo chunked transfer encoding
    "http.decompress_body:TRUE",  # undo gzip/deflate/br
]
HEX_BYTES = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2})*$")


def decode_tshark(path: str, keylog: str | None, base: DecodeResult) -> DecodeResult:
    """Run tshark and convert its JSON output to RawHttpMessage objects."""
    exe = shutil.which("tshark")
    if not exe:
        raise DecodeError(
            "tshark is not installed. Install it (apt install tshark / brew install wireshark), "
            "use the Docker image, or run without a key log to use the built-in python engine."
        )
    cmd = [exe, "-r", path, "-2", "-Y", "http", "-T", "json"]
    for pref in TSHARK_PREFS:
        cmd += ["-o", pref]
    if keylog:
        cmd += ["-o", f"tls.keylog_file:{keylog}"]
    for port in sorted(base.http_ports):  # "decode as": these ports carry HTTP
        cmd += ["-d", f"tcp.port=={port},http"]
    for port in sorted(base.tls_ports):  # TLS on these ports; decrypted payload is HTTP
        cmd += ["-d", f"tcp.port=={port},tls", "-d", f"tls.port=={port},http"]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=600)
    except subprocess.TimeoutExpired as exc:
        raise DecodeError("tshark took longer than 10 minutes") from exc
    if proc.returncode != 0:
        raise DecodeError(f"tshark failed: {proc.stderr.decode(errors='replace').strip()[:500]}")

    # tshark repeats JSON keys for repeated fields; merge them into lists.
    frames = json.loads(proc.stdout or b"[]", object_pairs_hook=_merge_duplicate_keys)
    messages: list[RawHttpMessage] = []
    for frame in frames:
        messages.extend(_tshark_frame_messages(frame["_source"]["layers"]))

    tls_ports = base.tls_ports
    decrypted = {m.stream_id for m in messages if m.src_port in tls_ports or m.dst_port in tls_ports}
    for m in messages:
        m.tls = m.src_port in tls_ports or m.dst_port in tls_ports
    base.tls.decrypted_streams = min(len(decrypted), base.tls.tls_streams)
    base.messages, base.engine = messages, "tshark"
    base.warnings = _warnings(base)
    if keylog and base.tls.tls_streams and not decrypted:
        base.warnings.append("A key log was provided but no TLS stream could be decrypted with it. "
                             "Check that the key log was recorded during this capture.")
    return base


def _merge_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            existing = out[key]
            out[key] = (existing if isinstance(existing, list) else [existing]) + [value]
        else:
            out[key] = value
    return out


def _find(node: Any, name: str) -> Any:
    """Depth-first search for a field: tshark nests some fields under the start-line key."""
    if isinstance(node, dict):
        if name in node:
            return node[name]
        for value in node.values():
            found = _find(value, name)
            if found is not None:
                return found
    elif isinstance(node, list):
        for value in node:
            found = _find(value, name)
            if found is not None:
                return found
    return None


def _first(value: Any) -> Any:
    return value[0] if isinstance(value, list) else value


def _tshark_frame_messages(layers: dict[str, Any]) -> list[RawHttpMessage]:
    frame_no = int(_first(layers["frame"]["frame.number"]))
    ts = _parse_epoch(_first(layers["frame"]["frame.time_epoch"]))
    ip = layers.get("ip") or layers.get("ipv6") or {}
    src = _first(ip.get("ip.src") or ip.get("ipv6.src") or "")
    dst = _first(ip.get("ip.dst") or ip.get("ipv6.dst") or "")
    tcp = layers.get("tcp", {})
    http_layers = layers.get("http", [])
    http_layers = http_layers if isinstance(http_layers, list) else [http_layers]

    out = []
    for h in http_layers:
        if not isinstance(h, dict):
            continue
        is_request = _find(h, "http.request.method") is not None
        if not is_request and _find(h, "http.response.code") is None:
            continue
        line_key = "http.request.line" if is_request else "http.response.line"
        lines = h.get(line_key, [])
        lines = lines if isinstance(lines, list) else [lines]
        headers = [(n.strip(), v.strip()) for n, _, v in (ln.rstrip("\r\n").partition(":") for ln in lines)]
        body = _tshark_bytes(_find(h, "http.file_data"))
        enc_headers = [v.lower() for n, v in headers if n.lower() in ("transfer-encoding", "content-encoding")]
        link = _find(h, "http.response_in" if is_request else "http.request_in")
        out.append(RawHttpMessage(
            kind="request" if is_request else "response",
            stream_id=int(_first(tcp.get("tcp.stream", 0))),
            start_ts=ts, end_ts=ts,
            src_ip=src, src_port=int(_first(tcp.get("tcp.srcport", 0))),
            dst_ip=dst, dst_port=int(_first(tcp.get("tcp.dstport", 0))),
            version=str(_first(_find(h, "http.request.version") or _find(h, "http.response.version") or "HTTP/1.1")),
            method=str(_first(_find(h, "http.request.method") or "")),
            target=str(_first(_find(h, "http.request.uri") or "")),
            status=int(_first(_find(h, "http.response.code") or 0)),
            reason=str(_first(_find(h, "http.response.phrase") or "")),
            headers=headers, body=body, wire_body_size=len(body), encodings=enc_headers,
            frame=frame_no, link_frame=int(_first(link)) if link else None,
        ))
    return out


def _tshark_bytes(value: Any) -> bytes:
    """http.file_data is text in some tshark versions and colon-separated hex in others."""
    if value is None:
        return b""
    value = _first(value)
    if isinstance(value, str) and HEX_BYTES.match(value):
        return bytes.fromhex(value.replace(":", ""))
    return str(value).encode("utf-8", "surrogateescape")


def _parse_epoch(value: str) -> float:
    try:
        return float(value)
    except ValueError:  # newer tshark versions may print an ISO 8601 time
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
