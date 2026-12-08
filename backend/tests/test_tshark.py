"""
tshark engine tests. Skipped when tshark is not installed; they run inside the
Docker image (docker compose run --rm app pytest).

They check that both engines agree on the plain-HTTP traffic, and that the TLS
key log decrypts the 3 HTTPS requests in the sample.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from analyzer.pipeline import analyze

SAMPLES = Path(__file__).resolve().parents[2] / "samples"
pytestmark = pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")


def test_engines_agree_on_plain_http():
    py = analyze(str(SAMPLES / "sample_http.pcap"), engine="python")
    ts = analyze(str(SAMPLES / "sample_http.pcap"), engine="tshark")
    assert ts.engine == "tshark"
    assert sorted(t.url for t in ts.transactions) == sorted(t.url for t in py.transactions)
    assert sorted(str(t.status) for t in ts.transactions) == sorted(str(t.status) for t in py.transactions)


def test_keylog_decrypts_https():
    result = analyze(str(SAMPLES / "sample_http.pcap"), keylog=str(SAMPLES / "sample_tls.keylog"))
    https = [t for t in result.transactions if t.scheme == "https"]
    assert len(https) == 3
    assert {t.host for t in https} == {"secure.shop.local"}
    assert result.tls.decrypted_streams == 3
