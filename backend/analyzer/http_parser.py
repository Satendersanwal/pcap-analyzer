"""
HTTP/1.x message parser for a reassembled TCP byte stream.

A byte stream can hold several messages back to back (keep-alive), so the parser
works out where each message ends using the HTTP/1.1 framing rules (RFC 9112, section 6.3):
  1. Responses to HEAD, and 1xx / 204 / 304 responses, never have a body.
  2. Transfer-Encoding: chunked -> body is a series of <hex size>\\r\\n<data>\\r\\n chunks.
  3. Content-Length: N -> body is exactly N bytes.
  4. A request with neither has no body.
  5. A response with neither runs until the connection closes.
After framing, the body is decompressed according to Content-Encoding.
"""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass, field
from typing import Iterator

try:  # optional: brotli is only used if installed
    import brotli  # type: ignore
except ImportError:  # pragma: no cover
    brotli = None

METHODS = rb"GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE"
REQUEST_LINE = re.compile(rb"(" + METHODS + rb") (\S+) (HTTP/1\.[01])")
STATUS_LINE = re.compile(rb"(HTTP/1\.[01]) (\d{3})(?: ([^\r\n]*))?")
# Used to find the next message after garbage or a gap in the stream.
RESYNC_REQUEST = re.compile(rb"(?:" + METHODS + rb") \S+ HTTP/1\.[01]\r?\n")
RESYNC_RESPONSE = re.compile(rb"HTTP/1\.[01] \d{3}")

MAX_DECOMPRESSED = 20 * 1024 * 1024  # protects against "zip bomb" bodies


@dataclass
class ParsedMessage:
    start: int  # offset of the first byte in the run
    end: int  # offset just past the last byte
    is_request: bool
    method: str = ""
    target: str = ""
    version: str = ""
    status: int = 0
    reason: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""  # after de-chunking and decompression
    wire_body_size: int = 0  # body bytes as they appeared on the wire
    encodings: list[str] = field(default_factory=list)  # e.g. ["chunked", "gzip"]
    incomplete: bool = False  # the capture ended before the whole message arrived
    decode_error: str | None = None

    def header(self, name: str) -> str | None:
        name = name.lower()
        return next((v for k, v in self.headers if k.lower() == name), None)


def looks_like_request(data: bytes) -> bool:
    return REQUEST_LINE.match(data) is not None


def looks_like_response(data: bytes) -> bool:
    return STATUS_LINE.match(data) is not None


def parse_messages(data: bytes, is_request: bool, request_methods: Iterator[str] | None = None) -> list[ParsedMessage]:
    """
    Parse all messages in one contiguous run of a stream direction.

    request_methods: methods of the requests on the same connection, in order. Responses
    need them because a response to HEAD has no body even if it has a Content-Length.
    """
    messages: list[ParsedMessage] = []
    pos = 0
    resync = RESYNC_REQUEST if is_request else RESYNC_RESPONSE
    start_line = REQUEST_LINE if is_request else STATUS_LINE
    while pos < len(data):
        if not start_line.match(data, pos):
            # Not at a message boundary (data after a gap, or non-HTTP bytes). Skip ahead
            # to the next thing that looks like a start line, or give up on this run.
            found = resync.search(data, pos)
            if not found:
                break
            pos = found.start()
        msg = _parse_one(data, pos, is_request, request_methods)
        messages.append(msg)
        if msg.end <= pos or msg.incomplete:
            break
        pos = msg.end
        if not is_request and msg.status == 101:
            break  # protocol switched (e.g. WebSocket): the rest is not HTTP
    return messages


def _parse_one(data: bytes, pos: int, is_request: bool, request_methods: Iterator[str] | None) -> ParsedMessage:
    msg = ParsedMessage(start=pos, end=len(data), is_request=is_request)
    header_end = data.find(b"\r\n\r\n", pos)
    sep_len = 4
    if header_end == -1:
        header_end, sep_len = data.find(b"\n\n", pos), 2  # tolerate bare-LF senders
    if header_end == -1:
        header_end, sep_len = len(data), 0
        msg.incomplete = True  # headers were cut off

    lines = data[pos:header_end].decode("iso-8859-1").replace("\r\n", "\n").split("\n")
    first = lines[0].encode("iso-8859-1")
    method = ""  # method of the matching request (responses only)
    if is_request:
        m = REQUEST_LINE.match(first)
        msg.method, msg.target, msg.version = (g.decode() for g in m.groups())
    else:
        m = STATUS_LINE.match(first)
        msg.version, msg.status = m.group(1).decode(), int(m.group(2))
        msg.reason = (m.group(3) or b"").decode("iso-8859-1")
        # 1xx responses are interim (e.g. 100 Continue) and do not use up a request.
        method = next(request_methods, "") if request_methods is not None and msg.status >= 200 else ""
    msg.headers = _parse_headers(lines[1:])
    if msg.incomplete:
        return msg

    body_start = header_end + sep_len
    no_body = (not is_request) and (method == "HEAD" or msg.status < 200 or msg.status in (204, 304))
    te = (msg.header("transfer-encoding") or "").lower()
    cl = msg.header("content-length")

    if no_body:
        raw, msg.end = b"", body_start
    elif "chunked" in te:
        msg.encodings.append("chunked")
        raw, msg.end, complete = _dechunk(data, body_start)
        msg.wire_body_size = msg.end - body_start
        msg.incomplete = not complete
    elif cl is not None and cl.strip().isdigit():
        length = int(cl.strip())
        raw = data[body_start:body_start + length]
        msg.end = body_start + len(raw)
        msg.incomplete = len(raw) < length
    elif is_request:
        raw, msg.end = b"", body_start
    else:
        raw, msg.end = data[body_start:], len(data)  # read until the connection closed

    if "chunked" not in te:
        msg.wire_body_size = len(raw)
    msg.body, msg.decode_error = _decompress(raw, msg.header("content-encoding"), msg.encodings)
    return msg


def _parse_headers(lines: list[str]) -> list[tuple[str, str]]:
    """Header lines -> (name, value) pairs, keeping order and duplicates."""
    headers: list[tuple[str, str]] = []
    for line in lines:
        if not line:
            continue
        if line[0] in " \t" and headers:  # obsolete line folding: continues the previous header
            name, value = headers[-1]
            headers[-1] = (name, value + " " + line.strip())
            continue
        name, _, value = line.partition(":")
        headers.append((name.strip(), value.strip()))
    return headers


def _dechunk(data: bytes, pos: int) -> tuple[bytes, int, bool]:
    """Decode chunked transfer encoding. Returns (body, end offset, complete?)."""
    out = bytearray()
    while True:
        line_end = data.find(b"\r\n", pos)
        if line_end == -1:
            return bytes(out), len(data), False
        size_text = data[pos:line_end].split(b";")[0].strip()  # drop chunk extensions
        try:
            size = int(size_text, 16)
        except ValueError:
            return bytes(out), len(data), False
        pos = line_end + 2
        if size == 0:
            # Last chunk; optional trailer headers end with an empty line.
            trailer_end = data.find(b"\r\n", pos)
            while trailer_end not in (-1, pos):
                pos = trailer_end + 2
                trailer_end = data.find(b"\r\n", pos)
            return bytes(out), (trailer_end + 2 if trailer_end != -1 else len(data)), trailer_end != -1
        out += data[pos:pos + size]
        if pos + size > len(data):
            return bytes(out), len(data), False
        pos += size + 2  # chunk data is followed by \r\n


def _decompress(raw: bytes, content_encoding: str | None, encodings: list[str]) -> tuple[bytes, str | None]:
    """Undo Content-Encoding. Encodings are applied in order, so we undo them in reverse."""
    if not raw or not content_encoding:
        return raw, None
    body = raw
    for enc in reversed([e.strip().lower() for e in content_encoding.split(",") if e.strip()]):
        if enc == "identity":
            continue
        encodings.append(enc)
        try:
            if enc in ("gzip", "x-gzip"):
                body, complete = _inflate(body, 16 + zlib.MAX_WBITS)  # 16+: expect a gzip header
            elif enc == "deflate":
                try:
                    body, complete = _inflate(body, zlib.MAX_WBITS)  # zlib-wrapped (what the RFC says)
                except zlib.error:
                    body, complete = _inflate(body, -zlib.MAX_WBITS)  # raw deflate (what some servers send)
            elif enc == "br" and brotli is not None:
                body, complete = brotli.decompress(body), True
            else:
                return raw, f"unsupported content-encoding: {enc}"
        except Exception as exc:  # corrupt compressed data
            return raw, f"could not decode {enc}: {exc}"
        if not complete:
            # The compressed stream stops early (capture cut it). Show what we could
            # decompress; if that is nothing, keep the raw bytes.
            if not body:
                return raw, f"{enc} body is truncated, could not decompress"
            return body, f"{enc} body is truncated, showing the part that could be decompressed"
    return body, None


def _inflate(data: bytes, wbits: int) -> tuple[bytes, bool]:
    """Decompress with a size cap. Returns (data, reached the end of the compressed stream?)."""
    decompressor = zlib.decompressobj(wbits)
    out = decompressor.decompress(data, MAX_DECOMPRESSED)
    if decompressor.unconsumed_tail:
        raise zlib.error(f"decompressed body larger than {MAX_DECOMPRESSED} bytes")
    return out + decompressor.flush(), decompressor.eof
