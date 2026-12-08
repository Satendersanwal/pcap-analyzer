"""
Pydantic models: the shape of everything the analyzer produces.

The same models are used by the CLI (JSON output), the API (response bodies),
the SQLite store (serialised JSON) and the exporters, so there is one source of
truth for field names.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["high", "medium", "low", "info"]
SEVERITY_ORDER: dict[str, int] = {"high": 0, "medium": 1, "low": 2, "info": 3}


class Header(BaseModel):
    name: str
    value: str


class Body(BaseModel):
    """A request or response body prepared for display."""

    kind: Literal["empty", "json", "text", "binary"] = "empty"
    content: str = ""  # pretty JSON, plain text, or "<binary, N bytes, type>"
    size: int = 0  # bytes after de-chunking/decompression
    wire_size: int = 0  # bytes as sent on the wire
    content_type: str | None = None
    encodings: list[str] = Field(default_factory=list)  # e.g. ["chunked", "gzip"]
    truncated: bool = False  # content was cut to the display limit
    incomplete: bool = False  # the capture ended before the body finished
    decode_error: str | None = None


class HttpTransaction(BaseModel):
    """One request and (if captured) its response."""

    id: int
    timestamp: float  # request start, seconds since epoch
    time_iso: str
    stream_id: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    scheme: Literal["http", "https"] = "http"
    method: str
    host: str
    url: str
    path: str
    query: dict[str, list[str]] = Field(default_factory=dict)
    http_version: str = "HTTP/1.1"
    request_headers: list[Header] = Field(default_factory=list)
    request_body: Body = Field(default_factory=Body)
    status: int | None = None
    reason: str | None = None
    response_headers: list[Header] = Field(default_factory=list)
    response_body: Body = Field(default_factory=Body)
    content_type: str | None = None  # response Content-Type
    latency_ms: float | None = None
    request_size: int = 0  # body bytes on the wire
    response_size: int = 0
    matched: bool = True  # False = no response was captured
    auth: list[str] = Field(default_factory=list)  # "bearer", "basic", "api_key", "cookie"
    endpoint_id: str | None = None  # filled in by grouping


class CountItem(BaseModel):
    key: str
    count: int


class Frequency(BaseModel):
    by_url: list[CountItem] = Field(default_factory=list)
    by_method_url: list[CountItem] = Field(default_factory=list)
    by_host: list[CountItem] = Field(default_factory=list)


class ParamInfo(BaseModel):
    name: str
    location: Literal["path", "query"]
    type: str = "string"  # integer, uuid, hex, date, email, string
    count: int = 0  # how many requests carried it
    examples: list[str] = Field(default_factory=list)  # masked if sensitive


class Endpoint(BaseModel):
    """An API endpoint template, e.g. GET api.shop.local /users/{userId}."""

    id: str
    method: str
    host: str
    path_template: str
    count: int
    distinct_urls: int
    sample_urls: list[str] = Field(default_factory=list)
    status_codes: dict[str, int] = Field(default_factory=dict)
    path_params: list[ParamInfo] = Field(default_factory=list)
    query_params: list[ParamInfo] = Field(default_factory=list)
    request_schema: dict[str, Any] | None = None
    response_schemas: dict[str, dict[str, Any]] = Field(default_factory=dict)  # by status code
    request_example: Any = None  # first JSON request body, secrets masked
    response_examples: dict[str, Any] = Field(default_factory=dict)  # by status code, secrets masked
    request_content_types: list[str] = Field(default_factory=list)
    response_content_types: list[str] = Field(default_factory=list)
    auth_types: list[str] = Field(default_factory=list)
    latency_avg_ms: float | None = None
    latency_p95_ms: float | None = None
    first_seen: float = 0
    last_seen: float = 0
    transaction_ids: list[int] = Field(default_factory=list)
    findings: dict[str, int] = Field(default_factory=dict)  # severity -> count


class Finding(BaseModel):
    id: str
    detector: str
    title: str
    severity: Severity
    category: str  # "sensitive-data", "auth", "headers", "cors", "info-leak", "jwt"
    description: str
    remediation: str
    location: str  # e.g. "response.body $.payment.card_number" or "request.query api_key"
    endpoint_id: str | None = None
    endpoint: str = ""  # human label, e.g. "GET api.shop.local/users/{userId}"
    evidence: str = ""  # always masked
    transaction_ids: list[int] = Field(default_factory=list)
    count: int = 1


class CaptureStats(BaseModel):
    packets: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    other_packets: int = 0
    ip_fragments: int = 0
    malformed_packets: int = 0
    tcp_streams: int = 0
    http_streams: int = 0
    non_http_streams: int = 0  # TCP streams that carried something other than HTTP/1.x or TLS
    streams_with_gaps: int = 0  # missing segments: some messages may be partial
    truncated_file: bool = False
    first_ts: float | None = None
    last_ts: float | None = None
    duration_s: float = 0


class TlsInfo(BaseModel):
    tls_streams: int = 0
    decrypted_streams: int = 0
    server_names: list[str] = Field(default_factory=list)  # from the ClientHello SNI
    http2_streams: int = 0


class TimelinePoint(BaseModel):
    t: float  # bucket start (epoch seconds)
    count: int
    errors: int  # 4xx + 5xx + no response


class Summary(BaseModel):
    total_requests: int = 0
    matched: int = 0
    unmatched_requests: int = 0
    orphan_responses: int = 0  # responses whose request was not captured
    unique_urls: int = 0
    endpoints: int = 0
    hosts: int = 0
    status_codes: dict[str, int] = Field(default_factory=dict)
    methods: dict[str, int] = Field(default_factory=dict)
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    avg_latency_ms: float | None = None


class AnalysisResult(BaseModel):
    id: str
    filename: str
    created_at: str
    engine: Literal["python", "tshark"]
    summary: Summary
    capture: CaptureStats
    tls: TlsInfo
    warnings: list[str] = Field(default_factory=list)
    frequency: Frequency
    timeline: list[TimelinePoint] = Field(default_factory=list)
    timeline_bucket_s: float = 1
    endpoints: list[Endpoint] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    transactions: list[HttpTransaction] = Field(default_factory=list)
