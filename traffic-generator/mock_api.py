"""
A small, deliberately *imperfect* e-commerce API used to generate realistic traffic.

Why this exists: the assignment asks us to analyse a pcap, so we need a pcap
whose contents we know exactly. Every endpoint here exercises one feature of
the analyzer (path parameters, gzip, chunked encoding, auth) or plants one
security problem the scanner should find (PII in responses, an API key in the
query string, a stack trace in a 500, a JWT with alg "none", ...).

Run:  python mock_api.py --port 8000
      python mock_api.py --port 8443 --tls cert.pem key.pem
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import gzip
import hashlib
import hmac
import json
import time
import uuid

import starlette
import uvicorn
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
from starlette.routing import Route

JWT_SECRET = b"not-a-real-secret"


# --------------------------------------------------------------------------- helpers
def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_jwt(payload: dict, alg: str = "HS256") -> str:
    """Build a JWT by hand (no library) so the token format is easy to explain."""
    header = b64url(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = b64url(json.dumps(payload).encode())
    signing_input = f"{header}.{body}".encode()
    if alg == "none":
        return f"{header}.{body}."  # unsigned token: an intentional vulnerability
    sig = hmac.new(JWT_SECRET, signing_input, hashlib.sha256).digest()
    return f"{header}.{body}.{b64url(sig)}"


def has_bearer(request: Request) -> bool:
    return request.headers.get("authorization", "").lower().startswith("bearer ")


def fake_user(user_id: int) -> dict:
    """Deterministic fake user. Contains PII on purpose (email + Indian phone)."""
    first = ["asha", "rahul", "neha", "vikram", "priya", "arjun", "kavya", "rohan"][user_id % 8]
    return {
        "id": user_id,
        "name": first.title() + " Sharma",
        "email": f"{first}.{user_id}@example.com",
        "phone": f"+91 98{user_id % 10}{(user_id * 7) % 10}5 {10000 + user_id * 37 % 89999:05d}",
        "created_at": "2025-03-14T10:22:00Z",
        "is_admin": user_id == 1,
    }


# --------------------------------------------------------------------------- endpoints
async def health(_: Request) -> Response:
    # The one "well configured" endpoint, so the report shows a contrast.
    return JSONResponse(
        {"status": "ok"},
        headers={
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'none'",
        },
    )


async def login(request: Request) -> Response:
    body = await request.json()
    if body.get("password") != "hunter2":
        return JSONResponse({"error": "invalid credentials"}, status_code=401)
    now = int(time.time())
    token = make_jwt({"sub": body.get("username"), "role": "customer", "iat": now, "exp": now + 3600})
    return JSONResponse({"access_token": token, "token_type": "bearer", "expires_in": 3600})


async def legacy_token(_: Request) -> Response:
    # Old endpoint that still issues unsigned tokens without expiry.
    token = make_jwt({"sub": "legacy-service", "role": "admin"}, alg="none")
    return JSONResponse({"token": token})


async def get_user(request: Request) -> Response:
    user_id = request.path_params["user_id"]
    if user_id > 1000:
        return JSONResponse({"error": "user not found"}, status_code=404)
    return JSONResponse(fake_user(user_id))


async def create_user(request: Request) -> Response:
    body = await request.json()
    return JSONResponse({"id": 1001, **body, "created_at": "2026-12-08T09:00:00Z"}, status_code=201)


async def user_kyc(request: Request) -> Response:
    if not has_bearer(request):
        return JSONResponse({"error": "missing token"}, status_code=401)
    # Aadhaar number below is a fake that passes the Verhoeff checksum.
    return JSONResponse(
        {"user_id": request.path_params["user_id"], "pan": "ABCPE1234F",
         "aadhaar": "2345 6789 0124", "verified": True}
    )


async def get_order(request: Request) -> Response:
    if not has_bearer(request):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    order_id = request.path_params["order_id"]
    return JSONResponse(
        {
            "order_id": order_id,
            "status": "shipped",
            "items": [{"sku": "TSHIRT-BLK-M", "qty": 2, "price": 499.0}],
            "total": 998.0,
            # Full card number in an API response: a classic data-exposure bug.
            "payment": {"method": "card", "card_number": "4111 1111 1111 1111", "expiry": "12/28"},
        }
    )


async def export_orders(_: Request) -> Response:
    """No Content-Length, so uvicorn uses Transfer-Encoding: chunked."""

    async def rows():
        for i in range(5):
            yield json.dumps({"order_id": str(uuid.UUID(int=i + 1)), "total": 100 * (i + 1)}) + "\n"
            await asyncio.sleep(0.01)  # forces several separate chunks on the wire

    return StreamingResponse(rows(), media_type="application/x-ndjson")


async def list_products(request: Request) -> Response:
    """Always gzip-compressed, so the analyzer must decompress the body."""
    category = request.query_params.get("category", "all")
    page = int(request.query_params.get("page", "1"))
    items = [
        {"id": page * 100 + i, "name": f"{category.title()} item {i}", "price": 199.0 + i * 50, "in_stock": i % 3 != 0}
        for i in range(10)
    ]
    payload = json.dumps({"category": category, "page": page, "items": items}).encode()
    return Response(
        gzip.compress(payload),
        media_type="application/json",
        headers={"Content-Encoding": "gzip", "Vary": "Accept-Encoding"},
    )


async def blog_post(request: Request) -> Response:
    slug = request.path_params["slug"]
    return JSONResponse({"slug": slug, "title": slug.replace("-", " ").title(), "words": 800})


async def daily_report(request: Request) -> Response:
    return JSONResponse({"date": request.path_params["day"], "orders": 42, "revenue": 18450.5})


async def weather(request: Request) -> Response:
    # The API key arrives in the query string: it will end up in proxy and server logs.
    if not request.query_params.get("api_key"):
        return JSONResponse({"error": "api_key required"}, status_code=401)
    return JSONResponse({"city": request.query_params.get("city"), "temp_c": 24.5})


async def admin_stats(request: Request) -> Response:
    if not request.headers.get("authorization", "").startswith("Basic "):
        return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="admin"'})
    return JSONResponse({"users": 1000, "orders_today": 42})


async def profile(request: Request) -> Response:
    # Wildcard CORS together with credentials: a misconfiguration.
    return JSONResponse(
        {"user": "asha", "theme": "dark"},
        headers={"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"},
    )


async def config(_: Request) -> Response:
    # Leaks cloud credentials (these are AWS's documented example values).
    return JSONResponse({"region": "ap-south-1", "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE", "debug": True})


async def charge(_: Request) -> Response:
    trace = (
        "Traceback (most recent call last):\n"
        '  File "/srv/payments/app.py", line 88, in charge\n'
        "    result = gateway.capture(amount)\n"
        '  File "/srv/payments/gateway.py", line 41, in capture\n'
        "    raise ConnectionError('gateway timeout: 10.0.3.17:5432')\n"
        "ConnectionError: gateway timeout: 10.0.3.17:5432\n"
    )
    return PlainTextResponse("Internal Server Error\n\n" + trace, status_code=500)


async def payment_status(request: Request) -> Response:
    return JSONResponse({"payment_id": request.path_params["payment_id"], "status": "captured"})


async def me(request: Request) -> Response:
    return JSONResponse({"id": 7, "email": "rohan.7@example.com", "plan": "pro"})


async def slow(_: Request) -> Response:
    # The client gives up long before this returns, so the capture holds a
    # request with no response: the analyzer must keep it and flag it.
    await asyncio.sleep(30)
    return JSONResponse({"done": True})


async def server_headers(request: Request, call_next):
    """Add verbose server banners to every response, like an untuned reverse proxy."""
    response = await call_next(request)
    response.headers["Server"] = "nginx/1.18.0 (Ubuntu)"
    response.headers["X-Powered-By"] = f"Starlette/{starlette.__version__}"
    return response


routes = [
    Route("/health", health),
    Route("/login", login, methods=["POST"]),
    Route("/v1/legacy/token", legacy_token, methods=["POST"]),
    Route("/users", create_user, methods=["POST"]),
    Route("/users/me", me),
    Route("/users/{user_id:int}", get_user),
    Route("/users/{user_id:int}/kyc", user_kyc),
    Route("/orders/export", export_orders),
    Route("/orders/{order_id}", get_order),
    Route("/products", list_products),
    Route("/blog/{slug}", blog_post),
    Route("/reports/{day}", daily_report),
    Route("/weather", weather),
    Route("/admin/stats", admin_stats),
    Route("/profile", profile),
    Route("/config", config),
    Route("/payments/charge", charge, methods=["POST"]),
    Route("/payments/{payment_id}", payment_status),
    Route("/slow", slow),
]

# BaseHTTPMiddleware runs server_headers() around every request.
app = Starlette(routes=routes, middleware=[Middleware(BaseHTTPMiddleware, dispatch=server_headers)])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--tls", nargs=2, metavar=("CERT", "KEY"), help="serve HTTPS with this cert/key")
    args = parser.parse_args()
    tls = {"ssl_certfile": args.tls[0], "ssl_keyfile": args.tls[1]} if args.tls else {}
    # server_header=False: our middleware sets a (deliberately verbose) Server header instead.
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning", server_header=False, **tls)
