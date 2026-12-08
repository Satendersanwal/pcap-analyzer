# Interview prep: how to learn this codebase fast

## The 30-second pitch

> "It reads a packet capture without any external tools: it parses the pcap format, rebuilds TCP streams, and parses HTTP/1.1 out of them, including chunked and gzip bodies. That answers the assignment: URLs, headers, bodies, frequency. Then I went in the direction Akto works in. I group URLs into an API inventory with inferred schemas and auth types, run eight passive security checks with masked evidence, and export OpenAPI, Postman and HAR. For HTTPS it switches to tshark with a TLS key log. It has a CLI, a REST API, a React UI, Docker, and 55 tests against a capture I generated myself, with known traffic."

## Study plan (about 2–3 hours)

Read the files in this order. Each one is short and starts with a docstring explaining *why*.

| # | File | Time | What you must be able to explain |
|---|---|---|---|
| 1 | `README.md` | 15 min | The pipeline diagram and the "Design decisions" section. |
| 2 | `analyzer/models.py` | 10 min | What a `HttpTransaction`, `Endpoint` and `Finding` contain. |
| 3 | `analyzer/pcap_reader.py` | 15 min | pcap = 24-byte header + (16-byte record header + bytes) repeated. Magic number gives the byte order and timestamp unit. pcapng = typed blocks. |
| 4 | `analyzer/packets.py` | 15 min | Ethernet (14 bytes) → IPv4 (IHL × 4 bytes) → TCP (data offset × 4). Why fragments/UDP are counted, not crashed on. |
| 5 | `analyzer/tcp_reassembly.py` | 25 min | **Most likely deep-dive.** Sort by sequence number, use a cursor to skip retransmissions, split into "runs" on gaps, handle 32-bit wraparound, map byte offsets to timestamps with `bisect`. |
| 6 | `analyzer/http_parser.py` | 25 min | The 5 framing rules (HEAD/204/304 → no body; chunked; Content-Length; request → none; response → read to close). Chunk format. Decompress in reverse order, zip-bomb cap. Resync. |
| 7 | `analyzer/decoder.py` | 15 min | How a stream is classified (TLS record header `16 03 0x`, SNI, `PRI *` for HTTP/2). When tshark is used and why. |
| 8 | `analyzer/transactions.py` | 15 min | Pairing by order per stream, latency definition, body rendering. |
| 9 | `analyzer/grouping.py` | 20 min | Pattern rule + cardinality (trie) rule, level by level, root skipped, naming. |
| 10 | `analyzer/security.py` | 20 min | Detector pattern, Luhn, Verhoeff, masking, de-duplication key. |
| 11 | `api/main.py`, `exporters.py`, frontend | 15 min | Skim: routes, upload validation, run_in_threadpool, how the UI calls the API. |

Then run it yourself: `python cli.py analyze ../samples/sample_http.pcap` and the web UI, and **change one thing** (e.g. add a detector, see section below). Explaining something you modified yourself is far more convincing.

## Practice exercise: add a detector in 5 minutes

Interviewers often ask "how would you add X?". Practise this one:

```python
class SessionCookieOverHttpDetector(Detector):
    name = "cookie-over-http"

    def check(self, tx):
        if tx.scheme == "http" and header(tx.request_headers, "cookie"):
            yield Hit(title="Session cookie over plain HTTP", severity="medium", category="auth",
                      location="request.header Cookie", evidence="Cookie: " + mask(header(tx.request_headers, "cookie")),
                      description="Cookies sent without TLS can be stolen and replayed.",
                      remediation="Use HTTPS and mark cookies Secure.", per_host=True)
```

Add it to `DETECTORS`, run the CLI, and the new finding appears in the CLI, API, UI and JSON with no other changes.

## The 10 questions you're most likely to get

**1. Walk me through what happens when I upload a pcap.**
The API checks the extension, size and magic number, then runs `analyze()` in a worker thread. Pipeline: read packets → decode down to TCP → group into connections and reassemble each direction's byte stream → parse HTTP messages → pair requests with responses → group into endpoints → run security detectors → build the summary. The result is a Pydantic model, saved as JSON in SQLite, and served to the UI in pages.

**2. Why did you write your own TCP reassembly instead of using tshark or scapy?**
Zero dependencies for the default path, and it's the core of the problem, so I wanted to understand and test it (out-of-order, retransmission, gaps, wraparound are all unit-tested). tshark is used where it's clearly better: TLS decryption. Trade-off: fewer protocols supported than Wireshark (no HTTP/2, no IP fragment reassembly).

**3. How does reassembly handle out-of-order and retransmitted packets?**
Store every segment with its sequence number relative to the SYN. Sort by sequence number and walk with a cursor (the next byte expected). If a segment ends before the cursor, it's a duplicate, so skip it. If it overlaps, keep only the new bytes. If it starts after the cursor, bytes are missing, so start a new run (the HTTP parser resynchronises there). Sequence numbers are compared modulo 2³² so wraparound works.

**4. How do you know where one HTTP message ends and the next starts on a keep-alive connection?**
HTTP/1.1 framing: responses to HEAD and 1xx/204/304 have no body. Otherwise chunked encoding wins (read `size\r\n data\r\n` until a 0-size chunk). Otherwise Content-Length. A request with neither has no body. A response with neither runs until the connection closes. That's why the response parser needs the request methods in order (for HEAD).

**5. How do you pair requests with responses?**
HTTP/1.1 responds in order on a connection, even with pipelining, so the n-th final response in a TCP stream belongs to the n-th request. 100-Continue responses are skipped. With tshark, its explicit `request_in` frame links are used first. Unanswered requests are kept with `matched=false`.

**6. How does endpoint grouping work, and when does it fail?**
Two rules. Pattern: integers, UUIDs, hashes, dates, emails, prefixed IDs become parameters. Cardinality: treat each host's paths as a tree; a node with more than N distinct static children (default 10) has values as children, not routes, so merge them. Processed level by level so lower levels aggregate. The root is skipped. Fails when real routes have many siblings (would merge them) or when IDs have few distinct values and no pattern (stays split). N is configurable.

**7. How do you avoid false positives in sensitive-data detection?**
Validation beyond regex: Luhn checksum for cards, Verhoeff checksum for Aadhaar, PAN structure (4th letter is the holder type), and word boundaries so digits inside UUIDs or IDs don't match. JSON bodies are scanned field by field, so the location is precise (`$.payment.card_number`). Expected things get low severity (a JWT in a login response is `info`).

**8. How do you handle HTTPS?**
Without keys: detect TLS by the record header, count the streams, and read the SNI host name from the ClientHello (it's sent in clear), then show a warning. With an `SSLKEYLOGFILE` key log: run tshark with `tls.keylog_file`, which decrypts TLS 1.2 and 1.3, and parse its JSON output. We tell tshark which ports carry HTTP/TLS based on our own first pass.

**9. What would you change to handle a 10 GB pcap?**
Stream instead of loading everything: process each TCP connection when it closes (FIN/RST or idle timeout) and free its buffers; write transactions to SQLite (or Postgres/Mongo) as you go; do filtering, search and pagination in SQL with indexes; run analysis as a background job with progress; store bodies separately (or only hashes plus samples). Possibly shard by connection across workers, since connections are independent.

**10. How does this connect to Akto's product?**
Akto builds an API inventory from real traffic and then runs security tests against it. This project does the passive half: discover endpoints, parameters, schemas and auth from traffic, flag sensitive data and misconfigurations, export OpenAPI. The next step is active testing driven by the inventory: replay with another user's token (BOLA/IDOR), drop auth headers, tamper JWTs (alg none), fuzz parameters by inferred type, check mass assignment against the inferred schema.

## Quick facts to remember

- Sample: 772 packets, 10 TCP streams (7 HTTP, 3 TLS), 156 HTTP requests, 1 unanswered (`/slow`), 73 unique URLs, 20 endpoints, 2 hosts; findings 10 high / 5 medium / 29 low / 2 info.
- Detectors (8): sensitive data, credentials in URL, cleartext auth, missing security headers, permissive CORS, verbose server header, stack trace, JWT weakness.
- Latency = last request byte → first response byte.
- Display limit 64 KB per body; decompression cap 20 MB; upload limit 200 MB.
- Stack substitutions and why: Starlette (FastAPI's base), sqlite3 directly (one table, no ORM needed), esbuild instead of Vite (one build script), SVG charts instead of Recharts (three simple charts).

## Things to be honest about if asked

- Built with AI assistance (Akto explicitly allows that). You reviewed, ran and understand each part, and you can show that by modifying it live.
- The tshark path is covered by tests that run in Docker/CI where tshark is installed.
- Security checks are heuristics on passive traffic; severity is a default, not a business risk rating.
