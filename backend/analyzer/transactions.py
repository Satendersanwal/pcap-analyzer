"""
Pairs requests with responses and turns them into HttpTransaction models.

Pairing strategy
1. Explicit links: tshark tells us, for each response, the frame of its request
   (http.request_in). If present, those links are used.
2. Fallback, TCP stream order: HTTP/1.1 answers requests on one connection in the
   order they were sent (even with pipelining), so the n-th response in a stream
   belongs to the n-th request. 1xx interim responses are skipped.
Requests left without a response are kept with matched=False ("no response captured").
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

from .decoder import RawHttpMessage
from .models import Body, CountItem, Frequency, Header, HttpTransaction, TimelinePoint

DISPLAY_LIMIT = 64 * 1024  # bodies longer than this are cut for display (flagged)
TEXT_TYPES = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded", "html", "csv", "yaml", "graphql")


# ------------------------------------------------------------------ pairing
def pair_messages(messages: list[RawHttpMessage]) -> tuple[list[tuple[RawHttpMessage, RawHttpMessage | None]], int]:
    """Return (request, response-or-None) pairs in request time order, plus the orphan-response count."""
    requests = [m for m in messages if m.kind == "request"]
    responses = [m for m in messages if m.kind == "response" and m.status >= 200]

    pairs: dict[int, RawHttpMessage | None] = {}  # id(request) -> response
    used: set[int] = set()

    # 1) explicit frame links from tshark
    by_frame = {r.frame: r for r in responses if r.frame is not None}
    for req in requests:
        if req.link_frame is not None and req.link_frame in by_frame:
            pairs[id(req)] = by_frame[req.link_frame]
            used.add(id(by_frame[req.link_frame]))

    # 2) order within each TCP stream for everything still unpaired
    stream_reqs: dict[int, list[RawHttpMessage]] = defaultdict(list)
    stream_resps: dict[int, list[RawHttpMessage]] = defaultdict(list)
    for req in requests:
        if id(req) not in pairs:
            stream_reqs[req.stream_id].append(req)
    for resp in responses:
        if id(resp) not in used:
            stream_resps[resp.stream_id].append(resp)
    orphans = 0
    for stream_id, reqs in stream_reqs.items():
        reqs.sort(key=lambda m: m.start_ts)
        resps = sorted(stream_resps.pop(stream_id, []), key=lambda m: m.start_ts)
        for i, req in enumerate(reqs):
            pairs[id(req)] = resps[i] if i < len(resps) else None
        orphans += max(0, len(resps) - len(reqs))
    orphans += sum(len(r) for r in stream_resps.values())  # streams with responses but no requests

    ordered = sorted(requests, key=lambda m: m.start_ts)
    return [(req, pairs.get(id(req))) for req in ordered], orphans


# ------------------------------------------------------------------ building transactions
def build_transactions(pairs: list[tuple[RawHttpMessage, RawHttpMessage | None]]) -> list[HttpTransaction]:
    return [build_transaction(i, req, resp) for i, (req, resp) in enumerate(pairs)]


def build_transaction(tx_id: int, req: RawHttpMessage, resp: RawHttpMessage | None) -> HttpTransaction:
    req_headers = [Header(name=n, value=v) for n, v in req.headers]
    host = _header(req.headers, "host") or f"{req.dst_ip}:{req.dst_port}"
    scheme = "https" if req.tls else "http"
    if req.target.startswith(("http://", "https://")):  # absolute-form (requests sent to a proxy)
        url = req.target
        parts = urlsplit(url)
        host = parts.netloc or host
    else:
        url = f"{scheme}://{host}{req.target}"
        parts = urlsplit(url)

    tx = HttpTransaction(
        id=tx_id,
        timestamp=req.start_ts,
        time_iso=datetime.fromtimestamp(req.start_ts, tz=timezone.utc).isoformat(timespec="milliseconds"),
        stream_id=req.stream_id,
        src_ip=req.src_ip, src_port=req.src_port, dst_ip=req.dst_ip, dst_port=req.dst_port,
        scheme=scheme,
        method=req.method,
        host=host.lower(),
        url=url,
        path=parts.path or "/",
        query=parse_qs(parts.query, keep_blank_values=True),
        http_version=req.version,
        request_headers=req_headers,
        request_body=render_body(req),
        request_size=req.wire_body_size,
        auth=detect_auth(req.headers, parts.query),
        matched=resp is not None,
    )
    if resp is not None:
        tx.status, tx.reason = resp.status, resp.reason
        tx.response_headers = [Header(name=n, value=v) for n, v in resp.headers]
        tx.response_body = render_body(resp)
        tx.content_type = _header(resp.headers, "content-type")
        tx.response_size = resp.wire_body_size
        # Time from the last byte of the request to the first byte of the response,
        # i.e. how long the server took to start answering.
        tx.latency_ms = round(max(resp.start_ts - req.end_ts, 0.0) * 1000, 3)
    return tx


def render_body(msg: RawHttpMessage) -> Body:
    """Bytes -> displayable Body: pretty JSON, text, or a one-line binary summary."""
    content_type = _header(msg.headers, "content-type")
    body = Body(
        size=len(msg.body), wire_size=msg.wire_body_size, content_type=content_type,
        encodings=msg.encodings, incomplete=msg.incomplete, decode_error=msg.decode_error,
    )
    if not msg.body:
        return body
    ctype = (content_type or "").lower()
    data = msg.body

    if "json" in ctype or data.lstrip()[:1] in (b"{", b"["):
        try:
            body.kind, body.content = "json", json.dumps(json.loads(data), indent=2, ensure_ascii=False)
        except ValueError:
            pass  # not valid JSON (or NDJSON): fall through to text handling
    if body.kind == "empty" and (any(t in ctype for t in TEXT_TYPES) or _looks_textual(data)):
        body.kind, body.content = "text", data.decode("utf-8", "replace")
    if body.kind == "empty":
        body.kind = "binary"
        body.content = f"<binary, {len(data)} bytes, {content_type or 'unknown type'}>"
        return body
    if len(body.content) > DISPLAY_LIMIT:
        body.content, body.truncated = body.content[:DISPLAY_LIMIT], True
    return body


def _looks_textual(data: bytes) -> bool:
    """No content type? Call it text if it is valid UTF-8 and mostly printable."""
    sample = data[:2048]
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return printable / max(len(text), 1) > 0.95


API_KEY_HEADERS = {"x-api-key", "api-key", "apikey", "x-api-token", "x-auth-token"}
API_KEY_PARAMS = {"api_key", "apikey", "key", "access_key", "api-key", "token", "access_token"}


def detect_auth(headers: list[tuple[str, str]], query: str) -> list[str]:
    """Which authentication mechanisms a request uses."""
    found = []
    auth = (_header(headers, "authorization") or "").strip().lower()
    if auth.startswith("bearer "):
        found.append("bearer")
    elif auth.startswith("basic "):
        found.append("basic")
    elif auth:
        found.append("other")
    names = {n.lower() for n, _ in headers}
    query_names = {k.lower() for k in parse_qs(query, keep_blank_values=True)}
    if names & API_KEY_HEADERS or query_names & API_KEY_PARAMS:
        found.append("api_key")
    if "cookie" in names:
        found.append("cookie")
    return found or ["none"]


def _header(headers: list[tuple[str, str]], name: str) -> str | None:
    name = name.lower()
    return next((v for k, v in headers if k.lower() == name), None)


# ------------------------------------------------------------------ frequency and timeline
def compute_frequency(transactions: list[HttpTransaction]) -> Frequency:
    """Counts by exact URL, by method + URL, and by host, most frequent first."""

    def ranked(counter: Counter) -> list[CountItem]:
        return [CountItem(key=k, count=c) for k, c in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))]

    return Frequency(
        by_url=ranked(Counter(t.url for t in transactions)),
        by_method_url=ranked(Counter(f"{t.method} {t.url}" for t in transactions)),
        by_host=ranked(Counter(t.host for t in transactions)),
    )


NICE_BUCKETS = [0.1, 0.25, 0.5, 1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 1800, 3600, 7200, 21600, 86400]


def compute_timeline(transactions: list[HttpTransaction], target_points: int = 60) -> tuple[list[TimelinePoint], float]:
    """Requests per time bucket. The bucket size adapts so a chart gets roughly 60 points."""
    if not transactions:
        return [], 1
    start = min(t.timestamp for t in transactions)
    span = max(t.timestamp for t in transactions) - start
    bucket = next((b for b in NICE_BUCKETS if span / b <= target_points), NICE_BUCKETS[-1])
    n = int(span // bucket) + 1
    counts, errors = [0] * n, [0] * n
    for t in transactions:
        i = min(int((t.timestamp - start) // bucket), n - 1)
        counts[i] += 1
        if t.status is None or t.status >= 400:
            errors[i] += 1
    return [TimelinePoint(t=round(start + i * bucket, 3), count=counts[i], errors=errors[i]) for i in range(n)], bucket
