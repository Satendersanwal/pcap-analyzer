"""
Integration tests against the committed sample capture (samples/sample_http.pcap).

The traffic generator uses a fixed random seed, so the expected numbers below are
known exactly. Regenerating the sample with capture.sh keeps them the same.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from analyzer.exporters import export
from analyzer.pipeline import analyze

SAMPLE = Path(__file__).resolve().parents[2] / "samples" / "sample_http.pcap"


@pytest.fixture(scope="module")
def result():
    return analyze(str(SAMPLE))


def test_transaction_counts(result):
    assert result.summary.total_requests == 156  # generator sends 156 plain-HTTP requests
    assert result.summary.matched == 155
    assert result.summary.unmatched_requests == 1
    assert result.summary.hosts == 2


def test_unmatched_request_is_kept_and_flagged(result):
    unmatched = [t for t in result.transactions if not t.matched]
    assert [t.path for t in unmatched] == ["/slow"]
    assert unmatched[0].status is None


def test_top_url(result):
    top = result.frequency.by_url[0]
    assert top.key == "http://api.shop.local/users/1"
    assert top.count == 21
    assert result.frequency.by_host[0].key == "api.shop.local"


def test_gzip_body_decoded(result):
    tx = next(t for t in result.transactions if t.path == "/products")
    assert "gzip" in tx.response_body.encodings
    assert tx.response_body.kind == "json"
    body = json.loads(tx.response_body.content)
    assert len(body["items"]) == 10
    assert tx.response_body.wire_size < tx.response_body.size  # compressed on the wire


def test_chunked_body_reassembled(result):
    tx = next(t for t in result.transactions if t.path == "/orders/export")
    assert "chunked" in tx.response_body.encodings
    lines = tx.response_body.content.strip().splitlines()
    assert len(lines) == 5
    assert all(json.loads(line)["order_id"] for line in lines)


def test_request_body_and_headers_captured(result):
    tx = next(t for t in result.transactions if t.method == "POST" and t.path == "/users")
    assert json.loads(tx.request_body.content)["email"] == "meera.iyer@example.com"
    assert tx.status == 201
    assert any(h.name.lower() == "content-type" for h in tx.request_headers)


def test_tls_detected_but_not_decrypted(result):
    assert result.tls.tls_streams == 3
    assert result.tls.server_names == ["secure.shop.local"]
    assert any("could not be decrypted" in w for w in result.warnings)


def test_endpoint_templates(result):
    templates = {(e.method, e.path_template) for e in result.endpoints}
    for expected in [("GET", "/users/{userId}"), ("GET", "/orders/{orderId}"), ("GET", "/reports/{reportDate}"),
                     ("GET", "/blog/{blogId}"), ("GET", "/payments/{paymentId}"), ("GET", "/users/{userId}/kyc"),
                     ("GET", "/users/me"), ("GET", "/orders/export")]:
        assert expected in templates
    users = next(e for e in result.endpoints if e.path_template == "/users/{userId}")
    assert users.path_params[0].type == "integer"
    assert users.response_schemas["200"]["properties"]["email"]["format"] == "email"


def test_expected_findings(result):
    titles = {f.title for f in result.findings}
    for expected in ["Payment card number in response", "Credential in URL query string",
                     "Basic auth credentials over plain HTTP", "JWT with alg 'none' (unsigned)",
                     "Stack trace in error response", "Wildcard CORS with credentials",
                     "AWS access key in response", "Aadhaar number in response", "Missing security headers",
                     "Software version disclosed in Server"]:
        assert expected in titles, expected


def test_evidence_never_contains_full_secrets(result):
    blob = json.dumps([f.model_dump() for f in result.findings])
    for secret in ["4111 1111 1111 1111", "sk_live_51HxQz8kP2mN4vR7tY9wB3cD", "AKIAIOSFODNN7EXAMPLE",
                   "SuperSecret!23", "hunter2", "2345 6789 0124"]:
        assert secret not in blob


@pytest.mark.parametrize("fmt", ["openapi", "postman", "har", "json"])
def test_exports(result, fmt):
    content, name, _ = export(result, fmt)
    doc = json.loads(content)
    assert name.startswith("sample_http_")
    if fmt == "openapi":
        assert doc["openapi"] == "3.0.3"
        assert "/users/{userId}" in doc["paths"]
        assert "4111 1111 1111 1111" not in content.decode()  # examples are masked
    if fmt == "har":
        assert len(doc["log"]["entries"]) == 156
