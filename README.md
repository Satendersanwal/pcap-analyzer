# PCAP API Traffic Analyzer
![tests](https://github.com/Satendersanwal/pcap-analyzer/actions/workflows/tests.yml/badge.svg)
Give it a packet capture (`.pcap` / `.pcapng`) and it tells you **which URLs were called, their request/response headers and bodies, and how often each URL was called**. It then goes further, in the direction an API security product needs: it **groups URLs into an API inventory** (`/users/1`, `/users/2` → `GET /users/{userId}` with inferred JSON schemas and auth type), **scans the traffic for security issues** (PII and secrets in responses, tokens in URLs, credentials over plain HTTP, unsigned JWTs, CORS and header misconfigurations, stack traces), and **exports an OpenAPI 3.0 spec**, a Postman collection or a HAR file. It ships as a CLI, a REST API and a web UI, with a reproducible sample capture.

![demo](docs/demo.gif)

> Full-quality video: [docs/demo.mp4](docs/demo.mp4) · Screenshots: [docs/screenshots](docs/screenshots)

---

## Quick start (Docker)

```bash
docker compose up --build
```

Open <http://localhost:8080> and click **Try with sample pcap**. The image includes `tshark`, so HTTPS decryption with a key log works out of the box.

Run the test suite inside the image (this also runs the tshark tests):

```bash
docker compose run --rm app python -m pytest
```

## Local setup (no Docker)

Requires Python 3.11+. Node is only needed if you want to change the UI; the built UI is committed in `backend/static/`.

```bash
cd backend
pip install -r requirements-dev.txt
python -m pytest                                  # 53 tests (+2 that need tshark)
uvicorn api.main:app --port 8080                  # UI + API on http://localhost:8080
```

Rebuilding the UI after changes:

```bash
cd frontend && npm install && npm run build       # writes ../backend/static
```

### CLI

```bash
cd backend
python cli.py analyze ../samples/sample_http.pcap                     # URL frequency, endpoints, findings
python cli.py analyze ../samples/sample_http.pcap --json out.json     # full result as JSON
python cli.py analyze ../samples/sample_http.pcap --show-bodies --limit 5   # print headers + bodies
python cli.py analyze ../samples/sample_http.pcap --export openapi --out openapi.json
python cli.py analyze ../samples/sample_http.pcap --keylog ../samples/sample_tls.keylog   # decrypt HTTPS (tshark)
python cli.py analyze capture.pcap --threshold 20                     # grouping sensitivity
```

Sample output (shortened):

```
sample_http.pcap  (engine: python, 772 packets, 10 TCP streams, 10.965s)
! TLS traffic detected in 3 TCP stream(s) (hosts: secure.shop.local) but it could not be decrypted. ...
! 1 request(s) have no captured response; they are listed and flagged.

156 requests, 73 unique URLs, 20 endpoints, 2 hosts, 1 without response, avg latency 1.166 ms

URLs by frequency (top 25 of 73)
METHOD  URL                                                   COUNT  STATUS        AVG MS
GET     http://api.shop.local/users/1                         21     200×21        0.73
GET     http://api.shop.local/health                          6      200×6         8.40
...
Endpoints (grouped)
METHOD  HOST                 TEMPLATE               COUNT  URLS  STATUS         AUTH         P95 MS
GET     api.shop.local       /users/{userId}        52     12    200×51, 404×1  none         1.223
GET     api.shop.local       /orders/{orderId}      20     6     200×19, 401×1  bearer,none  1.021
...
Security findings  high: 10  medium: 5  low: 29  info: 2
HIGH      Payment card number in response   GET api.shop.local/orders/{orderId}   response.body $.payment.card_number  ************1111
HIGH      Credential in URL query string    GET api.shop.local/weather            request.query api_key                api_key=sk_l************cD
...
```

## Generating your own pcap

### 1. Loopback traffic generator (what produced `samples/`)

`traffic-generator/` contains a small mock e-commerce API with deliberate flaws, and a client that calls it about 160 times with a fixed random seed:

```bash
pip install -r traffic-generator/requirements.txt
sudo ./traffic-generator/capture.sh            # writes samples/sample_http.pcap + samples/sample_tls.keylog
```

`capture.sh` starts the mock API on `:8000` (HTTP) and `:8443` (HTTPS, self-signed), runs `tcpdump` on the loopback interface (`lo` / `lo0`), runs the generator, and stops the capture. If `tcpdump` is missing on Linux it falls back to `pycapture.py`, a 100-line raw-socket capturer.

What the sample contains: numeric/UUID/date/slug path params, query params, a JWT login flow, gzip and chunked responses, 401/404/500 responses, an API key in a query string, basic auth over HTTP, a wildcard-CORS endpoint, leaked card/Aadhaar/PAN/AWS key, a stack trace, an unsigned (`alg: none`) JWT, two virtual hosts, three HTTPS requests, and one request whose response never arrives.

### 2. Real HTTPS traffic from your browser

Browsers can write their TLS session keys to a file, which lets the analyzer decrypt the capture afterwards:

```bash
export SSLKEYLOGFILE=$HOME/sslkeys.log
sudo tcpdump -i any -s 0 -w mytraffic.pcap 'tcp port 443' &
google-chrome --user-data-dir=/tmp/chrome-capture   # or firefox; must be started from this shell
# ...browse, then stop tcpdump (fg, Ctrl+C)
python backend/cli.py analyze mytraffic.pcap --keylog $HOME/sslkeys.log
```

In the UI, upload the key log next to the pcap. **Note:** browsers use HTTP/2 for most HTTPS sites, and this tool decodes HTTP/1.x (see limitations). For HTTP/1.1 traffic, disable HTTP/2 in Firefox (`about:config` → `network.http.http2.enabled = false`) or use `curl --http1.1 https://...` with `SSLKEYLOGFILE` set.

## Architecture

```mermaid
flowchart LR
    A[".pcap / .pcapng"] --> B["pcap_reader<br/>file format"]
    B --> C["packets<br/>Ethernet/loopback → IPv4/IPv6 → TCP"]
    C --> D["tcp_reassembly<br/>order, de-duplicate, detect gaps"]
    D --> E["http_parser<br/>HTTP/1.x framing, chunked, gzip"]
    A -. "key log given" .-> T["tshark<br/>TLS decryption"]
    E --> F["transactions<br/>pair requests ↔ responses"]
    T --> F
    F --> G["grouping<br/>endpoint templates + schemas"]
    G --> H["security<br/>8 detectors, masked evidence"]
    H --> R[("AnalysisResult<br/>Pydantic")]
    R --> CLI["CLI tables / JSON"]
    R --> API["Starlette API + SQLite"]
    API --> UI["React UI"]
    R --> X["exporters<br/>OpenAPI · Postman · HAR · JSON"]
```

| Step | Module | What it does |
|---|---|---|
| Read | `pcap_reader.py` | Parses pcap (µs/ns, both byte orders) and pcapng (per-interface link type and timestamp resolution). Reports truncated files instead of failing. |
| Decode | `packets.py` | Strips the link layer (Ethernet + VLAN, BSD loopback, Linux cooked v1/v2, raw IP), parses IPv4/IPv6 and TCP. Counts UDP, fragments and malformed packets. |
| Reassemble | `tcp_reassembly.py` | Groups segments into connections, orders bytes by sequence number (with 32-bit wraparound), drops retransmissions, splits on gaps, and keeps a timestamp per byte range for latency. |
| Parse | `http_parser.py` | Splits each byte stream into messages using HTTP/1.1 framing rules (HEAD/204/304, chunked, Content-Length, read-to-close), decompresses gzip/deflate/br with a size cap, and resynchronises after garbage. |
| Classify | `decoder.py` | Labels each connection HTTP / TLS (and reads the SNI host name) / HTTP/2 / other. Runs tshark when a key log is given. |
| Pair | `transactions.py` | Matches requests with responses (tshark frame links first, otherwise order within the TCP stream), renders bodies (pretty JSON / text / binary summary), computes frequency and the timeline. |
| Inventory | `grouping.py`, `schema.py` | Turns URLs into endpoint templates and merges JSON schemas across samples. |
| Scan | `security.py` | Runs independent detector classes over every transaction and de-duplicates findings. |
| Export | `exporters.py` | OpenAPI 3.0.3, Postman v2.1, HAR 1.2, JSON. |
| Serve | `api/main.py`, `storage.py` | REST API, upload validation, SQLite persistence, static UI. |

### API

| Method | Path | Notes |
|---|---|---|
| POST | `/api/analyses` | multipart `file` (+ optional `keylog`, `threshold`). Checks extension, magic number and size (200 MB default). |
| POST | `/api/analyses/sample` | Analyses the bundled sample (used by the UI button). |
| GET | `/api/analyses` | Recent analyses. |
| GET | `/api/analyses/{id}` | Overview: summary, frequency, timeline, warnings. |
| GET | `/api/analyses/{id}/transactions` | `page`, `page_size`, `host`, `method`, `status` (`404`, `4xx`, `none`), `endpoint`, `q` (searches URL, headers, bodies). |
| GET | `/api/analyses/{id}/transactions/{tx}` | One transaction with headers and bodies. |
| GET | `/api/analyses/{id}/endpoints` | API inventory. |
| GET | `/api/analyses/{id}/findings` | Optional `severity`. |
| GET | `/api/analyses/{id}/export?format=openapi\|postman\|har\|json` | File download. |

## Design decisions and trade-offs

**Two decoding engines.** The default engine is pure Python (standard library only). It is fast to install, fully unit-tested, and it makes the core of the problem visible in the code: TCP reassembly and HTTP framing. TLS decryption is the one thing it doesn't attempt, because a correct TLS 1.2/1.3 implementation is a project of its own. When a key log is supplied, the analyzer switches to **tshark**, which decrypts TLS. The Python pass still runs first, for capture statistics, the TLS SNI list, and to tell tshark which ports carry HTTP (tshark only recognises HTTP on a few well-known ports, and `8000` is not one of them). Both engines produce the same `RawHttpMessage` list, so everything after decoding is shared.

**Why not tshark only?** It would add a hard dependency on Wireshark for every user and CI run, and tshark's JSON output changes between versions (for example, `http.file_data` is text in some releases and hex in others; the code handles both). The trade-off is that the Python engine covers fewer protocols than tshark.

**Request/response pairing.** HTTP/1.1 answers requests on one connection in order, so the n-th response in a TCP stream belongs to the n-th request (1xx interim responses are skipped). tshark's explicit `http.request_in` links are used when available. Requests without a response are kept and flagged, not dropped.

**Latency** is measured from the last byte of the request to the first byte of the response, which approximates server processing time (TTFB).

**Endpoint grouping heuristic.**
1. *Pattern rule:* a segment that is an integer, UUID, ≥16-character hex hash, date, email, or prefixed ID (`pay_12345`) is a parameter.
2. *Cardinality rule:* view each host's paths as a tree; if a node has more than `threshold` (default 10) distinct static children, those children are values (slugs), not route names. The tree is processed level by level, so `/users/{userId}/orders` aggregates across all users. The root level is excluded, because an API usually has more than 10 top-level resources.
3. Parameter names come from the parent segment: `users` → `{userId}`, `reports` + date → `{reportDate}`.

*Limits:* a real static route with many siblings (for example 50 category routes) would be merged; a parameter with few distinct values and no recognisable pattern stays separate. The threshold is configurable (`--threshold`).

**Security detectors** are small independent classes listed in `DETECTORS`. Adding a check means writing one class. Findings are de-duplicated per (check, endpoint, location), or per host for host-wide issues such as version banners. Sensitive-data matches are validated to reduce false positives: **Luhn** for card numbers, **Verhoeff** for Aadhaar, PAN structure, and word boundaries so digits inside UUIDs don't match. Evidence is always masked. Example values in the OpenAPI export are redacted too.

**Safety of the tool itself.** Bodies are untrusted input. The UI never uses `innerHTML` (the JSON highlighter builds React elements), decompression is capped at 20 MB (zip-bomb protection), uploads are size-limited and checked by magic number, and the server sends the security headers it checks other servers for.

**Storage.** Each analysis is one SQLite row holding the JSON result, plus a small LRU cache in memory. This keeps the code simple. Filtering and pagination happen in Python, which is fine for captures of up to tens of thousands of requests.

**Stack choices.** The UI is React + TypeScript bundled by esbuild (one small build script, no config), with hand-written SVG charts instead of a chart library. The API uses Starlette, the ASGI toolkit FastAPI is built on, and Pydantic models are shared by CLI, API and exports. The CLI uses argparse. The goal was few dependencies and code that's small enough to read end to end.

## Assumptions

- Traffic of interest is HTTP/1.0 or HTTP/1.1, in cleartext or decryptable TLS. HTTP/2 and HTTP/3 are detected and counted but not decoded.
- "URL" means scheme + `Host` header + request target. Frequency is reported three ways: by exact URL (including the query string), by method + URL, and by host.
- When the `Host` header is missing, the destination `ip:port` is used.
- Captures can be truncated, start mid-connection, or miss packets. The analyzer reports these cases in the warnings and analyses what it can.
- The client side of a connection is whoever sent the SYN. Without a SYN, it is whoever sent a request line (falling back to the higher port).
- Bodies are shown after removing chunked encoding and compression. Text/JSON bodies are cut at 64 KB for display (flagged as truncated). Binary bodies are summarised as `<binary, N bytes, type>`.
- Security checks are passive (based only on observed traffic) and use heuristics, so they can produce false positives. Severity is a reasonable default, not a risk rating for a specific business.
- The HAR export contains the full captured data, like a browser's "Save as HAR". The UI's findings and the OpenAPI examples are masked.

## Limitations and future work

- **HTTP/2 and HTTP/3**: add an HTTP/2 frame + HPACK decoder (or use tshark's `http2` dissector); HTTP/3 needs QUIC decryption.
- **gRPC**: decode protobuf bodies on HTTP/2, using `.proto` files or reflection if available.
- **Streaming large pcaps**: today the whole capture is decoded in memory. A streaming design would parse each connection when it closes, write transactions to SQLite as it goes, and do pagination/search in SQL.
- **WebSocket frames**: parsing stops after `101 Switching Protocols`; decoding frames is a natural extension.
- **IP fragment reassembly** is not implemented (fragments are counted).
- **From inventory to active testing**: the endpoint inventory (parameters, auth type, schemas) is exactly the input an automated API security tester needs: replay requests with another user's token (BOLA/IDOR), remove auth, tamper JWTs (`alg: none`), fuzz parameters by inferred type, and check for mass assignment against the inferred request schema.

## Tests

```bash
cd backend && python -m pytest
```

- `test_parsing.py`: pcap vs pcapng, empty/garbage/truncated files, IPv6, non-HTTP streams, out-of-order/retransmitted/missing segments, sequence wraparound, keep-alive pairing, chunked with trailers, HEAD, 100-continue, deflate variants, corrupt gzip, resync, binary bodies, capture started mid-connection, SNI parsing. Synthetic captures are built byte by byte in `tests/helpers.py`.
- `test_sample_pcap.py`: against the committed sample (156 transactions, top URL, gzip decoded, chunked reassembled, TLS detected, templates, expected findings, no secrets in evidence, exports).
- `test_inventory_security.py`: grouping rules, schema merging, Luhn/Verhoeff, masking, individual detectors, de-duplication.
- `test_api.py`: starts the real server, then tests upload, validation, pagination, filters, exports and errors.
- `test_tshark.py`: both engines agree on plain HTTP; the key log decrypts the 3 HTTPS requests (skipped if tshark is not installed).

## Repository layout

```
backend/
  analyzer/  pcap_reader · packets · tcp_reassembly · http_parser · decoder · transactions
             grouping · schema · security · exporters · pipeline · storage · models
  api/main.py   cli.py   tests/   static/ (built UI)
frontend/        React + TypeScript source (esbuild)
traffic-generator/  mock_api.py · generate_traffic.py · capture.sh · pycapture.py
samples/         sample_http.pcap · sample_tls.keylog
docs/            demo video, screenshots, interview prep notes
```

## Author

Satender Sanwal · satendersanwal15@gmail.com
