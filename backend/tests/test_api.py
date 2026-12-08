"""
API tests: start the real server on a free port in a background thread and call it
over HTTP. (Starlette's TestClient would need httpx; this needs nothing extra.)
"""

from __future__ import annotations

import json
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import pytest
import uvicorn

SAMPLES = Path(__file__).resolve().parents[2] / "samples"


@pytest.fixture(scope="module")
def base_url(tmp_path_factory):
    import os

    os.environ["DB_PATH"] = str(tmp_path_factory.mktemp("db") / "test.db")
    from api.main import app

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=5)


def call(url: str, method: str = "GET", body: bytes | None = None, headers: dict | None = None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers)


def multipart(files: dict[str, tuple[str, bytes]]) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    out = b""
    for field, (name, data) in files.items():
        out += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{name}\"\r\n"
                f"Content-Type: application/octet-stream\r\n\r\n").encode() + data + b"\r\n"
    return out + f"--{boundary}--\r\n".encode(), f"multipart/form-data; boundary={boundary}"


@pytest.fixture(scope="module")
def analysis(base_url):
    body, ctype = multipart({"file": ("sample_http.pcap", (SAMPLES / "sample_http.pcap").read_bytes())})
    status, data, _ = call(f"{base_url}/api/analyses", "POST", body, {"Content-Type": ctype})
    assert status == 201
    return json.loads(data)


def test_upload_and_overview(base_url, analysis):
    assert analysis["summary"]["total_requests"] == 156
    status, data, headers = call(f"{base_url}/api/analyses/{analysis['id']}")
    assert status == 200 and json.loads(data)["filename"] == "sample_http.pcap"
    assert headers["x-content-type-options"] == "nosniff"


def test_transactions_pagination_and_filters(base_url, analysis):
    root = f"{base_url}/api/analyses/{analysis['id']}/transactions"
    page = json.loads(call(f"{root}?page=2&page_size=20")[1])
    assert page["total"] == 156 and len(page["items"]) == 20 and page["items"][0]["id"] == 20
    assert json.loads(call(f"{root}?status=5xx")[1])["total"] == 3
    assert json.loads(call(f"{root}?host=payments.shop.local&method=POST")[1])["total"] == 3
    assert json.loads(call(f"{root}?status=none")[1])["items"][0]["path"] == "/slow"
    assert json.loads(call(f"{root}?q=meera.iyer")[1])["total"] == 1
    detail = json.loads(call(f"{root}/0")[1])
    assert "request_headers" in detail and "response_body" in detail


def test_endpoints_findings_exports(base_url, analysis):
    root = f"{base_url}/api/analyses/{analysis['id']}"
    endpoints = json.loads(call(f"{root}/endpoints")[1])
    by_template = {e["path_template"] for e in endpoints}
    assert "/users/{userId}" in by_template
    highs = json.loads(call(f"{root}/findings?severity=high")[1])
    assert highs and all(f["severity"] == "high" for f in highs)
    status, data, headers = call(f"{root}/export?format=openapi")
    assert status == 200 and json.loads(data)["openapi"] == "3.0.3"
    assert "attachment" in headers["content-disposition"]
    assert call(f"{root}/export?format=xml")[0] == 400


def test_rejects_bad_uploads(base_url):
    body, ctype = multipart({"file": ("notes.txt", b"hello")})
    assert call(f"{base_url}/api/analyses", "POST", body, {"Content-Type": ctype})[0] == 400
    body, ctype = multipart({"file": ("fake.pcap", b"this is not a capture")})
    status, data, _ = call(f"{base_url}/api/analyses", "POST", body, {"Content-Type": ctype})
    assert status == 400 and "not a pcap" in json.loads(data)["detail"]


def test_sample_endpoint_and_unknown_id(base_url):
    status, data, _ = call(f"{base_url}/api/analyses/sample", "POST")
    assert status == 201 and json.loads(data)["summary"]["endpoints"] == 20
    assert call(f"{base_url}/api/analyses/doesnotexist")[0] == 404
    assert len(json.loads(call(f"{base_url}/api/analyses")[1])) >= 1
