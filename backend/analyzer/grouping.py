"""
API inventory: collapses concrete URLs into endpoint templates.

    GET /users/1, GET /users/42      ->  GET /users/{userId}
    GET /blog/our-story, ...         ->  GET /blog/{blogId}   (only if many distinct slugs)

How a path segment becomes a parameter
1. Pattern rules: it looks like an ID or value (integer, UUID, long hex hash,
   date, email, or a prefixed ID like pay_12345).
2. Cardinality rule: think of all paths of one host as a tree (a trie). If one
   node has more than `threshold` distinct *static* children, those children are
   values, not names, so they are merged into a single {param} child.
   The tree is processed level by level, so after /users/1 and /users/2 are merged
   into /users/{userId}, everything below them is counted together too.

The root level is never collapsed by cardinality (top-level names are resources).

Limits: a real static route with many siblings (e.g. 50 product categories as
separate routes) would be merged; a parameter with few observed values (and no
recognisable pattern) stays separate. The threshold is configurable.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from . import schema
from .models import Endpoint, HttpTransaction, ParamInfo
from .security import redact, redact_string

DEFAULT_THRESHOLD = 10

PATTERNS: list[tuple[str, re.Pattern]] = [
    ("integer", re.compile(r"^\d+$")),
    ("uuid", re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")),
    ("hex", re.compile(r"^(?=.*\d)[0-9a-fA-F]{16,}$")),  # hashes, Mongo ObjectIds
    ("date", re.compile(r"^\d{4}-\d{2}-\d{2}$")),
    ("email", re.compile(r"^[^@/\s]+@[^@/\s]+\.[A-Za-z]{2,}$")),
    ("id", re.compile(r"^[A-Za-z]{1,5}_(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{4,}$")),  # pay_12345, ch_3Mq9...
]


def classify_segment(segment: str) -> str | None:
    """Return the parameter type if the segment matches a value pattern, else None."""
    return next((name for name, rx in PATTERNS if rx.match(segment)), None)


@dataclass
class _Path:
    """Working copy of one transaction's path while templating."""

    tx: HttpTransaction
    segments: list[str]
    types: list[str | None] = field(default_factory=list)  # None = static segment


def template_paths(transactions: list[HttpTransaction], threshold: int = DEFAULT_THRESHOLD) -> list[_Path]:
    paths = []
    for tx in transactions:
        segments = [s for s in tx.path.split("/") if s]
        paths.append(_Path(tx, segments, [classify_segment(s) for s in segments]))

    depth = max((len(p.segments) for p in paths), default=0)
    # Level 0 is skipped: the first segment is almost always a resource or API prefix
    # (/users, /orders, /api), and an API easily has more than `threshold` of them.
    for level in range(1, depth):
        children: dict[tuple, set[str]] = defaultdict(set)
        for p in paths:
            if level < len(p.segments) and p.types[level] is None:
                children[(p.tx.host, _prefix_key(p, level))].add(p.segments[level])
        crowded = {key for key, values in children.items() if len(values) > threshold}
        for p in paths:
            if level < len(p.segments) and p.types[level] is None and (p.tx.host, _prefix_key(p, level)) in crowded:
                p.types[level] = "string"
    return paths


def _prefix_key(p: _Path, level: int) -> tuple:
    """The (already templated) path above `level`; parameters all count as one node."""
    return tuple("{}" if t else s for s, t in zip(p.segments[:level], p.types[:level]))


def render_template(p: _Path) -> tuple[str, list[tuple[str, str, str]]]:
    """Build '/users/{userId}' and the list of (param name, type, concrete value)."""
    parts, params, used = [], [], Counter()
    for i, (seg, typ) in enumerate(zip(p.segments, p.types)):
        if typ is None:
            parts.append(seg)
            continue
        name = _param_name(p.segments[i - 1] if i and p.types[i - 1] is None else None, typ)
        used[name] += 1
        if used[name] > 1:
            name = f"{name}{used[name]}"
        parts.append("{" + name + "}")
        params.append((name, typ, seg))
    return "/" + "/".join(parts), params


def _param_name(parent: str | None, typ: str) -> str:
    """users -> userId, blog-posts -> blogPostId, reports + date -> reportDate."""
    suffix = {"date": "Date", "email": "Email"}.get(typ, "Id")
    if not parent:
        return suffix[0].lower() + suffix[1:]
    words = re.split(r"[-_.]", parent.lower())
    words[-1] = _singular(words[-1])
    base = words[0] + "".join(w.title() for w in words[1:])
    return base + suffix


def _singular(word: str) -> str:
    if word.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    if word.endswith("ses") or word.endswith("xes"):
        return word[:-2]
    if word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return word


def endpoint_id(method: str, host: str, template: str) -> str:
    return hashlib.sha1(f"{method} {host}{template}".encode()).hexdigest()[:10]


def group_endpoints(transactions: list[HttpTransaction], threshold: int = DEFAULT_THRESHOLD) -> list[Endpoint]:
    """Build the endpoint inventory and set tx.endpoint_id on every transaction."""
    buckets: dict[str, list[tuple[HttpTransaction, list[tuple[str, str, str]]]]] = defaultdict(list)
    templates: dict[str, tuple[str, str, str]] = {}
    for p in template_paths(transactions, threshold):
        template, params = render_template(p)
        eid = endpoint_id(p.tx.method, p.tx.host, template)
        p.tx.endpoint_id = eid
        templates[eid] = (p.tx.method, p.tx.host, template)
        buckets[eid].append((p.tx, params))

    endpoints = [_build_endpoint(eid, *templates[eid], members) for eid, members in buckets.items()]
    return sorted(endpoints, key=lambda e: (-e.count, e.host, e.path_template, e.method))


def _build_endpoint(eid: str, method: str, host: str, template: str, members) -> Endpoint:
    txs = [tx for tx, _ in members]
    latencies = sorted(tx.latency_ms for tx in txs if tx.latency_ms is not None)
    urls = list(dict.fromkeys(tx.url for tx in txs))  # distinct, in first-seen order

    path_params: dict[str, ParamInfo] = {}
    for _, params in members:
        for name, typ, value in params:
            info = path_params.setdefault(name, ParamInfo(name=name, location="path", type=typ))
            info.count += 1
            _add_example(info, value)

    query_params: dict[str, ParamInfo] = {}
    for tx in txs:
        for name, values in tx.query.items():
            info = query_params.setdefault(name, ParamInfo(name=name, location="query"))
            info.count += 1
            for v in values:
                _add_example(info, v)
    for info in query_params.values():
        info.type = _value_type(info.examples)

    request_schema, response_schemas = None, {}
    request_example, response_examples = None, {}
    for tx in txs:
        if tx.request_body.kind == "json" and not tx.request_body.truncated:
            value = _json(tx.request_body.content)
            request_schema = schema.merge(request_schema, schema.infer(value))
            request_example = request_example if request_example is not None else redact(value)
        if tx.response_body.kind == "json" and not tx.response_body.truncated and tx.status is not None:
            value, key = _json(tx.response_body.content), str(tx.status)
            response_schemas[key] = schema.merge(response_schemas.get(key), schema.infer(value))
            response_examples.setdefault(key, redact(value))

    return Endpoint(
        id=eid, method=method, host=host, path_template=template,
        count=len(txs), distinct_urls=len(urls), sample_urls=[redact_string(u) for u in urls[:10]],
        status_codes=dict(Counter(str(tx.status) if tx.status else "no response" for tx in txs)),
        path_params=list(path_params.values()), query_params=list(query_params.values()),
        request_schema=request_schema, response_schemas=response_schemas,
        request_example=request_example, response_examples=response_examples,
        request_content_types=sorted({_ctype(tx.request_headers) for tx in txs} - {""}),
        response_content_types=sorted({(tx.content_type or "").split(";")[0] for tx in txs} - {""}),
        auth_types=sorted({a for tx in txs for a in tx.auth}),
        latency_avg_ms=round(sum(latencies) / len(latencies), 3) if latencies else None,
        latency_p95_ms=_percentile(latencies, 95),
        first_seen=min(tx.timestamp for tx in txs), last_seen=max(tx.timestamp for tx in txs),
        transaction_ids=[tx.id for tx in txs],
    )


def _add_example(info: ParamInfo, value: str, limit: int = 5) -> None:
    masked = redact_string(value)
    if masked not in info.examples and len(info.examples) < limit:
        info.examples.append(masked)


def _value_type(values: list[str]) -> str:
    types = {classify_segment(v) or "string" for v in values}
    return types.pop() if len(types) == 1 else "string"


def _percentile(sorted_values: list[float], pct: float) -> float | None:
    """Nearest-rank percentile: the smallest value with at least pct% of values <= it."""
    if not sorted_values:
        return None
    rank = math.ceil(pct / 100 * len(sorted_values))
    return sorted_values[max(rank - 1, 0)]


def _json(text: str):
    """Parse a body we rendered as JSON. Bodies cut to the display limit no longer parse."""
    try:
        return json.loads(text)
    except ValueError:
        return None


def _ctype(headers) -> str:
    value = next((h.value for h in headers if h.name.lower() == "content-type"), "")
    return value.split(";")[0].strip()
