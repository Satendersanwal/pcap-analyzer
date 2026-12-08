"""Unit tests for endpoint grouping, schema inference and the security detectors."""

from __future__ import annotations

import base64
import json

from analyzer import schema
from analyzer.grouping import classify_segment, group_endpoints
from analyzer.models import Body, Header, HttpTransaction
from analyzer.security import (
    CleartextAuthDetector, JwtWeaknessDetector, PermissiveCorsDetector, find_sensitive, luhn_valid, mask,
    redact, scan, verhoeff_valid,
)


def tx(path: str, method: str = "GET", host: str = "api.test", i: int = 0, **kw) -> HttpTransaction:
    return HttpTransaction(id=i, timestamp=float(i), time_iso="", stream_id=0, src_ip="1.1.1.1", src_port=1,
                           dst_ip="2.2.2.2", dst_port=80, method=method, host=host,
                           url=f"http://{host}{path}", path=path, **kw)


# ------------------------------------------------------------------ grouping
def test_segment_patterns():
    assert classify_segment("123") == "integer"
    assert classify_segment("3f2504e0-4f89-11d3-9a0c-0305e82c3301") == "uuid"
    assert classify_segment("5f8d0d55b54764421b7156c9") == "hex"  # Mongo ObjectId
    assert classify_segment("2026-12-08") == "date"
    assert classify_segment("a@b.com") == "email"
    assert classify_segment("pay_88231") == "id"
    assert classify_segment("users") is None
    assert classify_segment("v1") is None


def test_numeric_ids_grouped_and_named():
    eps = group_endpoints([tx("/users/1", i=1), tx("/users/2", i=2), tx("/users/2/orders/9", i=3)])
    templates = sorted(e.path_template for e in eps)
    assert templates == ["/users/{userId}", "/users/{userId}/orders/{orderId}"]


def test_cardinality_rule_and_threshold():
    slugs = [tx(f"/blog/post-{chr(97 + i)}", i=i) for i in range(12)]
    assert [e.path_template for e in group_endpoints(slugs, threshold=10)] == ["/blog/{blogId}"]
    assert len(group_endpoints(slugs, threshold=20)) == 12  # below threshold: kept separate


def test_root_level_never_collapsed():
    many = [tx(f"/{name}", i=i) for i, name in enumerate("abcdefghijklmnop")]
    assert len(group_endpoints(many, threshold=3)) == 16


def test_methods_and_hosts_are_separate_endpoints():
    eps = group_endpoints([tx("/a", "GET"), tx("/a", "POST"), tx("/a", "GET", host="other.test")])
    assert len(eps) == 3


# ------------------------------------------------------------------ schema
def test_schema_merge():
    a = schema.infer({"id": 1, "name": "x", "tags": ["a"], "email": "a@b.co"})
    b = schema.infer({"id": 2.5, "name": None, "extra": True})
    merged = schema.merge(a, b)
    props = merged["properties"]
    assert props["id"] == {"type": "number"}
    assert props["name"]["nullable"] is True
    assert props["email"]["format"] == "email"
    assert merged["required"] == ["id", "name"]  # only keys present in every sample


# ------------------------------------------------------------------ validators and masking
def test_luhn_and_verhoeff():
    assert luhn_valid("4111 1111 1111 1111") and not luhn_valid("4111 1111 1111 1112")
    assert verhoeff_valid("234567890124") and not verhoeff_valid("234567890123")


def test_sensitive_patterns_with_validation():
    kinds = lambda text: [p.kind for p, _ in find_sensitive(text)]  # noqa: E731
    assert kinds("card 4111-1111-1111-1111") == ["card"]
    assert kinds("order 1234 5678 9012 3456") == []  # fails Luhn: not a card
    assert kinds("call +91 98765 43210") == ["phone"]
    assert kinds("id 3f2504e0-4f89-11d3-9a0c-0305e82c3301") == []  # digits inside a UUID are not PII
    assert kinds("AKIAIOSFODNN7EXAMPLE") == ["aws_key"]
    assert kinds("pan ABCPE1234F") == ["pan"]


def test_mask_and_redact():
    assert mask("sk_live_abcdefghijklmnop") == "sk_l************op"
    assert mask("abc") == "***"
    assert mask("abcdefghijkl", 6, 0) == "abcdef******"  # keep_end=0 must not leak the value
    doc = redact({"password": "hunter2", "user": {"email": "jane@example.com"}, "n": 5})
    assert doc == {"password": "*******", "user": {"email": "j***@example.com"}, "n": 5}


# ------------------------------------------------------------------ detectors
def jwt(header: dict, payload: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{enc(header)}.{enc(payload)}."


def test_jwt_alg_none_and_missing_exp():
    token = jwt({"alg": "none"}, {"sub": "x"})
    hits = list(JwtWeaknessDetector().check(tx("/a", request_headers=[Header(name="Authorization",
                                                                             value=f"Bearer {token}")])))
    assert {h.title for h in hits} == {"JWT with alg 'none' (unsigned)", "JWT without expiry (exp claim)"}
    good = jwt({"alg": "HS256"}, {"sub": "x", "exp": 9999999999})
    assert list(JwtWeaknessDetector().check(tx("/a", request_headers=[Header(name="Authorization",
                                                                            value=f"Bearer {good}")]))) == []


def test_cors_reflection_is_high():
    t = tx("/a", status=200, request_headers=[Header(name="Origin", value="https://evil.test")],
           response_headers=[Header(name="Access-Control-Allow-Origin", value="https://evil.test"),
                             Header(name="Access-Control-Allow-Credentials", value="true")])
    assert [h.severity for h in PermissiveCorsDetector().check(t)] == ["high"]


def test_cleartext_auth_only_on_http():
    headers = [Header(name="Authorization", value="Basic " + base64.b64encode(b"bob:pw").decode())]
    assert len(list(CleartextAuthDetector().check(tx("/a", request_headers=headers)))) == 1
    assert list(CleartextAuthDetector().check(tx("/a", scheme="https", request_headers=headers))) == []


def test_findings_are_deduplicated_per_endpoint():
    body = Body(kind="json", content=json.dumps({"email": "a@example.com"}))
    txs = [tx(f"/users/{i}", i=i, status=200, response_body=body) for i in range(5)]
    eps = group_endpoints(txs)
    email = [f for f in scan(txs, eps) if f.title == "Email address in response"]
    assert len(email) == 1 and email[0].count == 5 and email[0].transaction_ids == [0, 1, 2, 3, 4]
    assert eps[0].findings["low"] >= 1
