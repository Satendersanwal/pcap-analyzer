"""Unit tests for the pcap reader, TCP reassembly and HTTP parser, on synthetic captures."""

from __future__ import annotations

import gzip
import zlib

import pytest

from analyzer.decoder import decode_python, parse_sni
from analyzer.http_parser import parse_messages
from analyzer.packets import ACK, TcpSegment
from analyzer.pcap_reader import PcapFormatError, read_packets
from analyzer.pipeline import analyze
from analyzer.tcp_reassembly import Direction

from .helpers import Conversation, pcap_file, pcapng_file, write

REQ = b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"
RESP = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"


# ------------------------------------------------------------------ pcap reader
def test_empty_file_gives_clear_warning(tmp_path):
    result = analyze(write(tmp_path, "empty.pcap", b""))
    assert result.summary.total_requests == 0
    assert "no packets" in result.warnings[0]


def test_not_a_pcap_is_rejected(tmp_path):
    with pytest.raises(PcapFormatError):
        list(read_packets(write(tmp_path, "x.pcap", b"hello world, not a capture")))


def test_pcap_and_pcapng_give_same_result(tmp_path):
    conv = Conversation().handshake().send(True, REQ).send(False, RESP).close()
    a = analyze(write(tmp_path, "a.pcap", pcap_file(conv.frames)))
    b = analyze(write(tmp_path, "b.pcapng", pcapng_file(conv.frames)))
    assert a.summary.total_requests == b.summary.total_requests == 1
    assert a.transactions[0].url == b.transactions[0].url == "http://example.com/a"
    assert abs(a.transactions[0].timestamp - b.transactions[0].timestamp) < 1e-5


def test_truncated_capture_still_analysed(tmp_path):
    conv = Conversation().handshake().send(True, REQ).send(False, RESP)
    data = pcap_file(conv.frames)
    result = analyze(write(tmp_path, "cut.pcap", data[:-10]))  # cut in the middle of the last packet
    assert result.capture.truncated_file
    assert result.summary.total_requests == 1
    assert result.transactions[0].matched is False  # the response packet was lost


def test_ipv6(tmp_path):
    conv = Conversation(client=("2001:db8::1", 50000), server=("2001:db8::2", 8080), v6=True)
    conv.handshake().send(True, REQ).send(False, RESP)
    result = analyze(write(tmp_path, "v6.pcap", pcap_file(conv.frames)))
    assert result.transactions[0].dst_ip == "2001:db8::2"
    assert result.transactions[0].status == 200


def test_non_http_traffic_counted_not_crashing(tmp_path):
    conv = Conversation(server=("10.0.0.2", 5432)).handshake().send(True, b"\x00\x00\x00\x08\x04\xd2\x16\x2f")
    result = analyze(write(tmp_path, "pg.pcap", pcap_file(conv.frames)))
    assert result.summary.total_requests == 0
    assert result.capture.non_http_streams == 1


# ------------------------------------------------------------------ TCP reassembly
def seg(seq: int, payload: bytes, ts: float = 1.0) -> TcpSegment:
    return TcpSegment(ts, "a", "b", 1, 2, seq, ACK, payload, False)


def test_out_of_order_and_retransmitted_segments():
    d = Direction()
    for s in [seg(105, b"world", 2), seg(100, b"hello", 1), seg(100, b"hello", 3), seg(103, b"lowo", 4)]:
        d.add(s)
    runs = d.runs()
    assert len(runs) == 1 and runs[0].data == b"helloworld"
    assert runs[0].time_at(0) == 1 and runs[0].time_at(7) == 2


def test_gap_starts_new_run():
    d = Direction()
    d.add(seg(100, b"aaaa"))
    d.add(seg(110, b"bbbb"))  # bytes 104-109 missing
    runs = d.runs()
    assert [r.data for r in runs] == [b"aaaa", b"bbbb"]
    assert runs[1].after_gap


def test_sequence_number_wraparound():
    d = Direction()
    d.add(seg(2**32 - 3, b"abc"))
    d.add(seg(0, b"def"))
    assert d.runs()[0].data == b"abcdef"


def test_message_split_across_many_segments(tmp_path):
    big = b'{"data": "' + b"x" * 5000 + b'"}'
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(big) + big
    conv = Conversation().handshake().send(True, REQ).send(False, resp, segment_size=500)
    tx = analyze(write(tmp_path, "big.pcap", pcap_file(conv.frames))).transactions[0]
    assert tx.response_body.size == len(big)
    assert tx.response_body.kind == "json"


# ------------------------------------------------------------------ HTTP parser
def test_keep_alive_pairs_in_order(tmp_path):
    conv = Conversation().handshake()
    for i in range(3):
        conv.send(True, f"GET /item/{i} HTTP/1.1\r\nHost: h\r\n\r\n".encode())
        body = f"item {i}".encode()
        conv.send(False, b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    txs = analyze(write(tmp_path, "ka.pcap", pcap_file(conv.frames))).transactions
    assert [(t.path, t.response_body.content) for t in txs] == [(f"/item/{i}", f"item {i}") for i in range(3)]


def test_chunked_with_extensions_and_trailers():
    data = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: yes\r\n\r\n" + RESP)
    msgs = parse_messages(data, is_request=False, request_methods=iter(["GET", "GET"]))
    assert msgs[0].body == b"hello world" and not msgs[0].incomplete
    assert msgs[1].status == 200 and msgs[1].body == b'{"ok":true}'  # next message parsed correctly


def test_head_response_has_no_body():
    data = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + RESP
    msgs = parse_messages(data, is_request=False, request_methods=iter(["HEAD", "GET"]))
    assert msgs[0].body == b"" and msgs[1].body == b'{"ok":true}'


def test_interim_100_continue_is_skipped_in_pairing(tmp_path):
    conv = Conversation().handshake()
    conv.send(True, b"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n")
    conv.send(False, b"HTTP/1.1 100 Continue\r\n\r\n")
    conv.send(True, b"hi")
    conv.send(False, b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
    tx = analyze(write(tmp_path, "100.pcap", pcap_file(conv.frames))).transactions[0]
    assert tx.status == 201 and tx.request_body.content == "hi"


def test_deflate_raw_and_zlib():
    for payload in (zlib.compress(b"abc"), zlib.compress(b"abc")[2:-4]):  # zlib-wrapped and raw deflate
        data = b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: %d\r\n\r\n" % len(payload) + payload
        assert parse_messages(data, False, iter(["GET"]))[0].body == b"abc"


def test_corrupt_gzip_reports_error_keeps_raw():
    payload = gzip.compress(b"hello")[:8]
    data = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 8\r\n\r\n" + payload
    msg = parse_messages(data, False, iter(["GET"]))[0]
    assert msg.decode_error and msg.body == payload


def test_incomplete_body_flagged():
    data = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nonly a bit"
    msg = parse_messages(data, False, iter(["GET"]))[0]
    assert msg.incomplete and msg.body == b"only a bit"


def test_resync_after_garbage():
    msgs = parse_messages(b"garbage from a lost segment" + REQ, is_request=True)
    assert len(msgs) == 1 and msgs[0].target == "/a"


def test_binary_body_summarised(tmp_path):
    png = b"\x89PNG\r\n\x1a\n" + bytes(range(256))
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n" % len(png) + png
    conv = Conversation().handshake().send(True, REQ).send(False, resp)
    body = analyze(write(tmp_path, "img.pcap", pcap_file(conv.frames))).transactions[0].response_body
    assert body.kind == "binary" and body.content == f"<binary, {len(png)} bytes, image/png>"


def test_capture_started_mid_connection(tmp_path):
    """No SYN seen: client/server must be inferred from who sends the request."""
    conv = Conversation(client=("10.0.0.1", 80), server=("10.0.0.2", 40000))  # odd ports on purpose
    conv.send(True, REQ).send(False, RESP)
    result = decode_python(write(tmp_path, "mid.pcap", pcap_file(conv.frames)))
    assert [m.kind for m in result.messages] == ["request", "response"]


# ------------------------------------------------------------------ TLS
def test_sni_parsing():
    name = b"api.example.com"
    sni_ext = b"\x00\x00" + (len(name) + 5).to_bytes(2, "big") + (len(name) + 3).to_bytes(2, "big") + b"\x00" + \
        len(name).to_bytes(2, "big") + name
    hello_body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + \
        len(sni_ext).to_bytes(2, "big") + sni_ext
    handshake = b"\x01" + len(hello_body).to_bytes(3, "big") + hello_body
    record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
    assert parse_sni(record) == "api.example.com"
    assert parse_sni(b"GET / HTTP/1.1") is None
