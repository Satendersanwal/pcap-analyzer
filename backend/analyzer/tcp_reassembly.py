"""
TCP stream reassembly: turns individual segments back into the two byte streams
of each connection (client -> server and server -> client).

Why it is needed: one HTTP message can be split across many TCP segments, and
segments can arrive out of order, be retransmitted (duplicates), or be missing.
HTTP can only be parsed from the ordered byte stream.

Algorithm, per direction:
1. Store every payload with its sequence number; convert to offsets relative to the
   first byte of data (the SYN's sequence number + 1 when we saw the SYN).
2. Sort by sequence number and walk through them with a cursor. Bytes before the
   cursor are retransmissions and are skipped; a segment starting after the cursor
   means bytes are missing (a gap), so a new "run" of contiguous bytes begins.
3. Remember the capture timestamp at the offset where each segment's new bytes start,
   so any byte offset can be mapped back to a time (for latency).
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field

from .packets import ACK, FIN, RST, SYN, TcpSegment

SEQ_MOD = 2**32  # sequence numbers wrap around at 32 bits


@dataclass
class Run:
    """A contiguous piece of one direction's byte stream."""

    data: bytes
    offsets: list[int]  # byte offset (within data) where each contributing segment starts
    timestamps: list[float]  # capture time of each of those segments
    after_gap: bool  # bytes were missing right before this run

    def time_at(self, offset: int) -> float:
        """Capture time of the segment that carried the byte at `offset`."""
        i = bisect.bisect_right(self.offsets, offset) - 1
        return self.timestamps[max(i, 0)]


@dataclass
class Direction:
    syn_seq: int | None = None  # sequence number of the first data byte, known if we saw the SYN
    first_seq: int | None = None  # first sequence number we saw (fallback when there was no SYN)
    segments: list[tuple[int, float, bytes]] = field(default_factory=list)  # (absolute seq, time, payload)
    truncated: bool = False

    def add(self, seg: TcpSegment) -> None:
        if seg.flags & SYN:
            self.syn_seq = (seg.seq + 1) % SEQ_MOD  # SYN consumes one sequence number
            return
        if not seg.payload:
            return
        if self.first_seq is None:
            self.first_seq = seg.seq
        self.segments.append((seg.seq, seg.timestamp, seg.payload))
        self.truncated |= seg.truncated

    def _relative(self) -> list[tuple[int, float, bytes]]:
        """
        Convert sequence numbers to offsets from the start of the stream.
        Differences are taken modulo 2^32 and read as signed, so wraparound works.
        Without a SYN the base is the first seen segment, then shifted so that an
        earlier segment that arrived late (out of order) still gets offset >= 0.
        """
        base = self.syn_seq if self.syn_seq is not None else self.first_seq
        out = []
        for seq, ts, payload in self.segments:
            rel = (seq - base) % SEQ_MOD
            rel = rel - SEQ_MOD if rel > SEQ_MOD // 2 else rel
            if rel < 0 and self.syn_seq is not None:
                continue  # data before the SYN: impossible, ignore
            out.append((rel, ts, payload))
        shift = min((r for r, _, _ in out), default=0)
        return [(r - shift, ts, p) for r, ts, p in out] if shift < 0 else out

    def runs(self) -> list[Run]:
        """Reassemble stored segments into contiguous runs (see module docstring)."""
        runs: list[Run] = []
        cursor = None
        buf, offsets, stamps, gap = bytearray(), [], [], False
        for rel, ts, payload in sorted(self._relative(), key=lambda s: (s[0], s[1])):
            end = rel + len(payload)
            if cursor is not None and end <= cursor:
                continue  # pure retransmission
            if cursor is not None and rel > cursor:
                runs.append(Run(bytes(buf), offsets, stamps, gap))  # missing bytes: close the run
                buf, offsets, stamps, gap = bytearray(), [], [], True
                cursor = rel
            if cursor is None:
                cursor = rel
            new_bytes = payload[cursor - rel:]  # trim any overlap with what we already have
            offsets.append(len(buf))
            stamps.append(ts)
            buf += new_bytes
            cursor = end
        if buf:
            runs.append(Run(bytes(buf), offsets, stamps, gap))
        return runs


@dataclass
class TcpStream:
    id: int
    a: tuple[str, int]  # the endpoint that sent the first packet we saw
    b: tuple[str, int]
    first_ts: float
    client: tuple[str, int] | None = None  # known for sure only if we saw the SYN
    closed: bool = False
    directions: dict[tuple[str, int], Direction] = field(default_factory=dict)

    def add(self, seg: TcpSegment) -> None:
        src = (seg.src, seg.sport)
        if seg.flags & SYN and not seg.flags & ACK:
            self.client = src  # the side sending the initial SYN is the client
        if seg.flags & (FIN | RST):
            self.closed = True
        self.directions.setdefault(src, Direction()).add(seg)

    def direction(self, endpoint: tuple[str, int]) -> Direction:
        return self.directions.get(endpoint, Direction())


class StreamTable:
    """Groups segments into connections, keyed by the (unordered) pair of endpoints."""

    def __init__(self) -> None:
        self.streams: list[TcpStream] = []
        self._active: dict[frozenset, TcpStream] = {}

    def add(self, seg: TcpSegment) -> None:
        src, dst = (seg.src, seg.sport), (seg.dst, seg.dport)
        key = frozenset((src, dst))
        stream = self._active.get(key)
        is_new_syn = seg.flags & SYN and not seg.flags & ACK
        # A fresh SYN on a 4-tuple that already carried data (or was closed) means the
        # port was reused for a new connection, so it must become a separate stream.
        # A SYN retransmission before any data stays in the same stream.
        has_data = stream is not None and any(d.segments for d in stream.directions.values())
        if stream is None or (is_new_syn and (stream.closed or has_data)):
            stream = TcpStream(id=len(self.streams), a=src, b=dst, first_ts=seg.timestamp)
            self.streams.append(stream)
            self._active[key] = stream
        stream.add(seg)
