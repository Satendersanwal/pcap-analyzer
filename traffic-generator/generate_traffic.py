"""
Client that exercises mock_api.py so the capture has realistic, known traffic.

Design notes
- A fixed random seed makes the pcap reproducible, so tests can assert exact counts.
- Most calls go through one requests.Session (HTTP keep-alive). That puts many
  request/response pairs on the same TCP connection, which is exactly the case
  where the analyzer must pair messages by their order inside the stream.
- Two virtual hosts (api.shop.local, payments.shop.local) are served by the same
  process; we only change the Host header. This gives "frequency by host" real data.
- A few calls use HTTPS on port 8443. If SSLKEYLOGFILE is set, the TLS session
  keys are written there, so the HTTPS part of the capture can be decrypted later.

Usage: python generate_traffic.py [--http-port 8000] [--https-port 8443]
"""

from __future__ import annotations

import argparse
import base64
import os
import random
import socket
import ssl
import time
import uuid

import requests

API = "api.shop.local"
PAYMENTS = "payments.shop.local"


class Client:
    def __init__(self, port: int, rng: random.Random):
        self.rng = rng
        self.base = f"http://127.0.0.1:{port}"
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "shop-mobile/3.2.1 (Android 14)"
        self.count = 0

    def call(self, method: str, path: str, host: str = API, fresh: bool = False, **kwargs) -> requests.Response | None:
        """Send one request. fresh=True uses a new TCP connection instead of the session."""
        headers = {"Host": host, **kwargs.pop("headers", {})}
        sender = requests if fresh else self.session
        self.count += 1
        time.sleep(self.rng.uniform(0, 0.12))  # spread calls out so "requests over time" has a shape
        try:
            return sender.request(method, self.base + path, headers=headers, timeout=kwargs.pop("timeout", 5), **kwargs)
        except requests.exceptions.ReadTimeout:
            return None


def run_http(client: Client, rng: random.Random) -> None:
    c = client
    c.call("GET", "/health")

    # Login, then use the JWT as a bearer token on later calls.
    c.call("POST", "/login", json={"username": "asha", "password": "wrong"})
    token = c.call("POST", "/login", json={"username": "asha", "password": "hunter2"}).json()["access_token"]
    auth = {"Authorization": f"Bearer {token}"}
    legacy = c.call("POST", "/v1/legacy/token").json()["token"]

    # Numeric IDs, repeated so frequency counts are interesting (user 1 is "hot").
    for _ in range(40):
        user_id = rng.choice([1, 1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233])
        c.call("GET", f"/users/{user_id}")
    c.call("GET", "/users/99999")  # 404
    c.call("GET", "/users/me", headers=auth)

    c.call("POST", "/users", json={"name": "Meera Iyer", "email": "meera.iyer@example.com", "phone": "+91 98765 43210"})
    c.call("GET", "/users/1/kyc", headers=auth)
    c.call("GET", "/users/2/kyc")  # 401, no token

    # UUID path params, mostly authorised, a couple without a token (401).
    order_ids = [str(uuid.UUID(int=rng.getrandbits(128))) for _ in range(6)]
    for _ in range(18):
        c.call("GET", f"/orders/{rng.choice(order_ids)}", headers=auth)
    c.call("GET", f"/orders/{order_ids[0]}")
    c.call("GET", f"/orders/{order_ids[1]}", headers={"Authorization": f"Bearer {legacy}"})
    c.call("GET", "/orders/export", headers=auth)  # chunked response
    c.call("GET", "/orders/export", headers=auth, fresh=True)

    # Query parameters + gzip-compressed responses.
    for _ in range(25):
        category = rng.choice(["shoes", "shirts", "watches", "bags"])
        c.call("GET", "/products", params={"category": category, "page": rng.randint(1, 4)},
               headers={"Accept-Encoding": "gzip"})

    # Many distinct slugs: no pattern matches, so only the cardinality rule can group them.
    slugs = [
        "summer-sale-2026", "how-to-choose-running-shoes", "our-story", "care-guide-leather",
        "monsoon-essentials", "gift-ideas-for-dad", "sustainable-cotton", "size-guide",
        "new-arrivals-december", "festive-lookbook", "behind-the-seams", "watch-buying-guide",
    ]
    for slug in slugs + rng.sample(slugs, 4):
        c.call("GET", f"/blog/{slug}", fresh=rng.random() < 0.3)

    for day in ["2026-12-01", "2026-12-02", "2026-12-03", "2026-12-04"]:
        c.call("GET", f"/reports/{day}", headers=auth)

    # Bad practices the security scanner should flag.
    for city in ["Ranchi", "Pune", "Delhi"]:
        c.call("GET", "/weather", params={"city": city, "api_key": "sk_live_51HxQz8kP2mN4vR7tY9wB3cD"})
    basic = base64.b64encode(b"admin:SuperSecret!23").decode()
    c.call("GET", "/admin/stats", headers={"Authorization": f"Basic {basic}"})
    c.call("GET", "/admin/stats")  # 401
    c.call("GET", "/profile", headers={"Origin": "https://evil.example", "Cookie": "session=abc123def456"})
    c.call("GET", "/config")

    # Second host: payments service, including a 500 that leaks a stack trace.
    for _ in range(8):
        c.call("GET", f"/payments/pay_{rng.randint(10000, 99999)}", host=PAYMENTS, headers=auth)
    for _ in range(3):
        c.call("POST", "/payments/charge", host=PAYMENTS, headers=auth, json={"amount": 998, "currency": "INR"})

    c.call("GET", "/does-not-exist")  # 404

    # Keep a little more realistic noise: repeated hot endpoints.
    for _ in range(20):
        c.call("GET", rng.choice(["/users/1", "/health", "/products?category=shoes&page=1"]))

    # Last: a request whose response never arrives before the capture stops.
    c.call("GET", "/slow", fresh=True, timeout=1)


def https_request(port: int, path: str, token: str | None = None) -> None:
    """
    Minimal HTTPS client on a raw socket. We use it instead of `requests` to control
    the TLS SNI name (secure.shop.local) while connecting to 127.0.0.1.
    Python's ssl module writes session keys to SSLKEYLOGFILE when keylog_filename is set.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # self-signed test certificate
    if os.environ.get("SSLKEYLOGFILE"):
        ctx.keylog_filename = os.environ["SSLKEYLOGFILE"]
    lines = [f"GET {path} HTTP/1.1", "Host: secure.shop.local", "User-Agent: shop-web/1.0", "Connection: close"]
    if token:
        lines.append(f"Authorization: Bearer {token}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname="secure.shop.local") as tls:
            tls.sendall(raw)
            while tls.recv(65536):
                pass


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--http-port", type=int, default=8000)
    parser.add_argument("--https-port", type=int, default=8443)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    client = Client(args.http_port, random.Random(args.seed + 1))
    https_paths = ["/users/me", "/orders/export", "/health"]
    for path in https_paths:
        https_request(args.https_port, path, token="demo-token")
    run_http(client, rng)
    print(f"sent {client.count} HTTP requests and {len(https_paths)} HTTPS requests")


if __name__ == "__main__":
    main()
