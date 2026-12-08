"""
Export formats built from one AnalysisResult:

- openapi: OpenAPI 3.0 spec from the endpoint inventory (paths, params, inferred
           schemas, masked examples, auth schemes). This is how traffic becomes
           documentation; API security tools use the spec to drive their tests.
- postman: Postman v2.1 collection, one request per endpoint, tokens as variables.
- har:     HTTP Archive 1.2, one entry per transaction (opens in browser dev tools).
- json:    the full analysis result.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from http import HTTPStatus
from typing import Any

from .models import AnalysisResult, Endpoint, HttpTransaction

FORMATS = {
    "openapi": ("openapi.json", "application/json"),
    "postman": ("postman_collection.json", "application/json"),
    "har": ("capture.har", "application/json"),
    "json": ("analysis.json", "application/json"),
}


def export(result: AnalysisResult, fmt: str) -> tuple[bytes, str, str]:
    """Return (file bytes, file name, media type) for one format."""
    builders = {"openapi": to_openapi, "postman": to_postman, "har": to_har, "json": to_json}
    if fmt not in builders:
        raise ValueError(f"unknown export format '{fmt}', choose one of {', '.join(builders)}")
    name, media_type = FORMATS[fmt]
    stem = re.sub(r"\.(pcapng|pcap|cap)$", "", result.filename)
    return json.dumps(builders[fmt](result), indent=2).encode(), f"{stem}_{name}", media_type


def to_json(result: AnalysisResult) -> dict[str, Any]:
    return result.model_dump(mode="json")


# ------------------------------------------------------------------ OpenAPI
PARAM_SCHEMAS = {
    "integer": {"type": "integer"},
    "uuid": {"type": "string", "format": "uuid"},
    "date": {"type": "string", "format": "date"},
    "email": {"type": "string", "format": "email"},
}
SECURITY_SCHEMES = {
    "bearer": ("bearerAuth", {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}),
    "basic": ("basicAuth", {"type": "http", "scheme": "basic"}),
    "cookie": ("cookieAuth", {"type": "apiKey", "in": "cookie", "name": "session"}),
}


def to_openapi(result: AnalysisResult) -> dict[str, Any]:
    schemes = {(t.scheme, t.host) for t in result.transactions}
    paths: dict[str, dict[str, Any]] = defaultdict(dict)
    used_schemes: dict[str, Any] = {}

    for e in result.endpoints:
        method = e.method.lower()
        if method in paths[e.path_template]:  # same method+path on another host
            paths[e.path_template][method]["tags"].append(e.host)
            continue
        operation: dict[str, Any] = {
            "tags": [e.host],
            "summary": f"{e.method} {e.path_template}",
            "operationId": _operation_id(e),
            "parameters": _parameters(e),
            "responses": _responses(e),
            "x-observed": {"requests": e.count, "distinct_urls": e.distinct_urls,
                           "latency_avg_ms": e.latency_avg_ms, "latency_p95_ms": e.latency_p95_ms},
        }
        if e.request_schema is not None:
            ctype = e.request_content_types[0] if e.request_content_types else "application/json"
            operation["requestBody"] = {"content": {ctype: _media(e.request_schema, e.request_example)}}
        security = []
        for auth in e.auth_types:
            if auth in SECURITY_SCHEMES:
                name, scheme = SECURITY_SCHEMES[auth]
            elif auth == "api_key":
                name, scheme = _api_key_scheme(e)
            else:
                continue
            used_schemes[name] = scheme
            security.append({name: []})
        if security:
            if "none" in e.auth_types:
                security.append({})  # {} = "no auth" is also accepted (we saw unauthenticated calls)
            operation["security"] = security
        paths[e.path_template][method] = operation

    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {
            "title": f"APIs discovered in {result.filename}",
            "version": "1.0.0",
            "description": "Generated from captured traffic by pcap-analyzer. "
                           "Schemas are inferred from observed bodies; example values are masked.",
        },
        "servers": [{"url": f"{scheme}://{host}"} for scheme, host in sorted(schemes)],
        "paths": dict(sorted(paths.items())),
    }
    if used_schemes:
        spec["components"] = {"securitySchemes": used_schemes}
    return spec


def _operation_id(e: Endpoint) -> str:
    words = re.findall(r"[A-Za-z0-9]+", e.path_template.replace("{", "by ").replace("}", ""))
    return e.method.lower() + "".join(w[:1].upper() + w[1:] for w in words) or e.method.lower()


def _parameters(e: Endpoint) -> list[dict[str, Any]]:
    params = []
    for p in e.path_params:
        params.append({"name": p.name, "in": "path", "required": True,
                       "schema": PARAM_SCHEMAS.get(p.type, {"type": "string"}),
                       **({"example": p.examples[0]} if p.examples else {})})
    for p in e.query_params:
        if p.name.lower() in ("api_key", "apikey"):  # described as a security scheme instead
            continue
        params.append({"name": p.name, "in": "query", "required": p.count == e.count,
                       "schema": PARAM_SCHEMAS.get(p.type, {"type": "string"}),
                       **({"example": p.examples[0]} if p.examples else {})})
    return params


def _responses(e: Endpoint) -> dict[str, Any]:
    responses: dict[str, Any] = {}
    for status in sorted(e.status_codes):
        if not status.isdigit():
            continue
        try:
            description = HTTPStatus(int(status)).phrase
        except ValueError:
            description = "Observed response"
        response: dict[str, Any] = {"description": description}
        if status in e.response_schemas:
            ctype = next((c for c in e.response_content_types if "json" in c), "application/json")
            response["content"] = {ctype: _media(e.response_schemas[status], e.response_examples.get(status))}
        responses[status] = response
    return responses or {"default": {"description": "No response was captured"}}


def _media(schema: dict[str, Any], example: Any) -> dict[str, Any]:
    media: dict[str, Any] = {"schema": _clean_schema(schema)}
    if example is not None:
        media["example"] = example
    return media


def _clean_schema(schema: Any) -> Any:
    """OpenAPI 3.0 does not allow an empty 'required' list."""
    if isinstance(schema, dict):
        return {k: _clean_schema(v) for k, v in schema.items() if not (k == "required" and not v)}
    if isinstance(schema, list):
        return [_clean_schema(v) for v in schema]
    return schema


def _api_key_scheme(e: Endpoint) -> tuple[str, dict[str, Any]]:
    query = next((p.name for p in e.query_params if p.name.lower() in ("api_key", "apikey", "key", "token")), None)
    if query:
        return "apiKeyQuery", {"type": "apiKey", "in": "query", "name": query}
    return "apiKeyHeader", {"type": "apiKey", "in": "header", "name": "X-API-Key"}


# ------------------------------------------------------------------ Postman
SKIP_HEADERS = {"host", "content-length", "connection", "authorization", "cookie", "accept-encoding"}


def to_postman(result: AnalysisResult) -> dict[str, Any]:
    by_id = {t.id: t for t in result.transactions}
    folders: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in result.endpoints:
        sample = by_id[e.transaction_ids[0]]
        folders[e.host].append(_postman_item(e, sample))
    return {
        "info": {
            "_postman_id": result.id,
            "name": f"Captured APIs - {result.filename}",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        "item": [{"name": host, "item": items} for host, items in sorted(folders.items())],
        "variable": [{"key": "bearerToken", "value": ""}, {"key": "basicUser", "value": ""},
                     {"key": "basicPassword", "value": ""}],
    }


def _postman_item(e: Endpoint, sample: HttpTransaction) -> dict[str, Any]:
    segments = [("/:" + s[1:-1]) if s.startswith("{") else "/" + s for s in e.path_template.split("/") if s]
    path = "".join(segments) or "/"
    query = [{"key": p.name, "value": p.examples[0] if p.examples else ""} for p in e.query_params]
    raw = f"{sample.scheme}://{e.host}{path}" + ("?" + "&".join(f"{q['key']}={q['value']}" for q in query) if query else "")
    request: dict[str, Any] = {
        "method": e.method,
        "header": [{"key": h.name, "value": h.value} for h in sample.request_headers if h.name.lower() not in SKIP_HEADERS],
        "url": {
            "raw": raw, "protocol": sample.scheme, "host": e.host.split(":")[0].split("."),
            **({"port": e.host.split(":")[1]} if ":" in e.host else {}),
            "path": [s.lstrip("/") for s in segments],
            "query": query,
            "variable": [{"key": p.name, "value": p.examples[0] if p.examples else ""} for p in e.path_params],
        },
    }
    if "bearer" in e.auth_types:
        request["auth"] = {"type": "bearer", "bearer": [{"key": "token", "value": "{{bearerToken}}", "type": "string"}]}
    elif "basic" in e.auth_types:
        request["auth"] = {"type": "basic", "basic": [{"key": "username", "value": "{{basicUser}}"},
                                                      {"key": "password", "value": "{{basicPassword}}"}]}
    if e.request_example is not None:
        request["body"] = {"mode": "raw", "raw": json.dumps(e.request_example, indent=2),
                           "options": {"raw": {"language": "json"}}}
    return {"name": f"{e.method} {e.path_template}", "request": request}


# ------------------------------------------------------------------ HAR
def to_har(result: AnalysisResult) -> dict[str, Any]:
    """HAR keeps the full captured data (like a browser's 'Save as HAR')."""
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "pcap-analyzer", "version": "1.0"},
            "entries": [_har_entry(t) for t in result.transactions],
        }
    }


def _har_entry(t: HttpTransaction) -> dict[str, Any]:
    def headers(hs):
        return [{"name": h.name, "value": h.value} for h in hs]

    wait = t.latency_ms or 0
    request: dict[str, Any] = {
        "method": t.method, "url": t.url, "httpVersion": t.http_version, "cookies": [],
        "headers": headers(t.request_headers),
        "queryString": [{"name": k, "value": v} for k, vs in t.query.items() for v in vs],
        "headersSize": -1, "bodySize": t.request_size,
    }
    if t.request_body.kind != "empty":
        request["postData"] = {"mimeType": t.request_body.content_type or "", "text": t.request_body.content}
    location = next((h.value for h in t.response_headers if h.name.lower() == "location"), "")
    entry = {
        "startedDateTime": t.time_iso,
        "time": wait,
        "request": request,
        "response": {
            "status": t.status or 0, "statusText": t.reason or "", "httpVersion": t.http_version,
            "cookies": [], "headers": headers(t.response_headers),
            "content": {"size": t.response_body.size, "mimeType": t.content_type or "",
                        **({"text": t.response_body.content} if t.response_body.kind in ("json", "text") else {})},
            "redirectURL": location, "headersSize": -1, "bodySize": t.response_size,
        },
        "cache": {},
        "timings": {"send": 0, "wait": wait, "receive": 0},
        "serverIPAddress": t.dst_ip,
        "connection": str(t.stream_id),
    }
    if not t.matched:
        entry["comment"] = "No response captured"
    return entry
