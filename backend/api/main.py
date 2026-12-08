"""
HTTP API + static web UI.

Built on Starlette (the ASGI toolkit FastAPI is built on). Responses are the same
Pydantic models the CLI writes, serialised with model_dump(mode="json").

Run:  uvicorn api.main:app --port 8080      (from the backend/ folder)

Routes
  POST /api/analyses                   upload a .pcap/.pcapng (+ optional TLS key log)
  POST /api/analyses/sample            analyse the bundled sample capture
  GET  /api/analyses                   recent analyses
  GET  /api/analyses/{id}              overview (summary, charts data, warnings)
  GET  /api/analyses/{id}/transactions paginated + filterable list
  GET  /api/analyses/{id}/transactions/{tx_id}   one transaction with headers and bodies
  GET  /api/analyses/{id}/endpoints    API inventory
  GET  /api/analyses/{id}/findings     security findings
  GET  /api/analyses/{id}/export?format=openapi|postman|har|json
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from analyzer.decoder import DecodeError
from analyzer.exporters import FORMATS, export
from analyzer.grouping import DEFAULT_THRESHOLD
from analyzer.models import AnalysisResult, HttpTransaction
from analyzer.pcap_reader import PcapFormatError, sniff_format
from analyzer.pipeline import analyze
from analyzer.storage import Store

BACKEND = Path(__file__).resolve().parents[1]
ROOT = BACKEND.parent
SAMPLE_PCAP = Path(os.environ.get("SAMPLE_PCAP", ROOT / "samples" / "sample_http.pcap"))
STATIC_DIR = Path(os.environ.get("STATIC_DIR", BACKEND / "static"))
DB_PATH = os.environ.get("DB_PATH", str(BACKEND / "analyses.db"))
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "200"))
MAX_KEYLOG_MB = 5
ALLOWED_EXTENSIONS = (".pcap", ".pcapng", ".cap")

store = Store(DB_PATH)


# ------------------------------------------------------------------ helpers
def error(status: int, detail: str) -> HTTPException:
    return HTTPException(status_code=status, detail=detail)


def get_result(request: Request) -> AnalysisResult:
    result = store.get(request.path_params["analysis_id"])
    if result is None:
        raise error(404, "analysis not found")
    return result


async def save_upload(upload, dest: Path, limit_mb: int) -> int:
    """Copy an upload to disk in 1 MB chunks, refusing it once it passes the size limit."""
    size = 0
    with open(dest, "wb") as out:
        while chunk := await upload.read(1024 * 1024):
            size += len(chunk)
            if size > limit_mb * 1024 * 1024:
                raise error(413, f"file is larger than {limit_mb} MB")
            out.write(chunk)
    return size


async def run_analysis(pcap: Path, filename: str, keylog: Path | None, threshold: int) -> AnalysisResult:
    try:
        # Analysis is CPU-bound, so it runs in a worker thread and doesn't block the event loop.
        result = await run_in_threadpool(analyze, str(pcap), str(keylog) if keylog else None, "auto", threshold, filename)
    except PcapFormatError as exc:
        raise error(400, str(exc)) from exc
    except DecodeError as exc:
        raise error(422, str(exc)) from exc
    store.save(result)
    return result


def overview(result: AnalysisResult) -> dict[str, Any]:
    """Everything the Overview tab needs, without the (large) transaction list."""
    data = result.model_dump(mode="json", exclude={"transactions", "endpoints", "findings"})
    data["frequency"] = {k: v[:50] for k, v in data["frequency"].items()}
    data["top_endpoints"] = [
        {"id": e.id, "method": e.method, "host": e.host, "path_template": e.path_template, "count": e.count}
        for e in result.endpoints[:10]
    ]
    data["hosts"] = sorted({t.host for t in result.transactions})
    data["endpoint_options"] = [{"id": e.id, "label": f"{e.method} {e.host}{e.path_template}"} for e in result.endpoints]
    return data


def tx_row(t: HttpTransaction) -> dict[str, Any]:
    """Light-weight row for the request table (bodies are fetched on click)."""
    return {
        "id": t.id, "timestamp": t.timestamp, "time_iso": t.time_iso, "method": t.method, "scheme": t.scheme,
        "host": t.host, "path": t.path, "url": t.url, "status": t.status, "latency_ms": t.latency_ms,
        "content_type": t.content_type, "response_size": t.response_body.size, "matched": t.matched,
        "endpoint_id": t.endpoint_id, "auth": t.auth,
    }


def status_matches(t: HttpTransaction, wanted: str) -> bool:
    if wanted == "none":
        return t.status is None
    if len(wanted) == 3 and wanted.endswith("xx"):
        return t.status is not None and str(t.status)[0] == wanted[0]
    return str(t.status) == wanted


def text_matches(t: HttpTransaction, needle: str) -> bool:
    haystacks = [t.url, t.request_body.content, t.response_body.content]
    haystacks += [f"{h.name}: {h.value}" for h in t.request_headers + t.response_headers]
    return any(needle in h.lower() for h in haystacks)


# ------------------------------------------------------------------ routes
async def health(_: Request) -> Response:
    return JSONResponse({"status": "ok", "tshark": shutil.which("tshark") is not None})


async def create_analysis(request: Request) -> Response:
    form = await request.form(max_files=2, max_fields=5)
    upload = form.get("file")
    if upload is None or not hasattr(upload, "filename"):
        raise error(400, "send the capture as multipart field 'file'")
    filename = os.path.basename(upload.filename or "capture.pcap")
    if not filename.lower().endswith(ALLOWED_EXTENSIONS):
        raise error(400, f"unsupported file type; expected one of {', '.join(ALLOWED_EXTENSIONS)}")
    try:
        threshold = int(form.get("threshold") or DEFAULT_THRESHOLD)
    except ValueError as exc:
        raise error(400, "threshold must be an integer") from exc

    with tempfile.TemporaryDirectory() as tmp:
        pcap = Path(tmp) / "capture"
        await save_upload(upload, pcap, MAX_UPLOAD_MB)
        with open(pcap, "rb") as f:
            if sniff_format(f.read(4)) is None:  # the extension can lie; the magic number can't
                raise error(400, "the file is not a pcap or pcapng capture")
        keylog = None
        keylog_upload = form.get("keylog")
        if keylog_upload is not None and hasattr(keylog_upload, "filename") and keylog_upload.filename:
            keylog = Path(tmp) / "keylog.txt"
            await save_upload(keylog_upload, keylog, MAX_KEYLOG_MB)
        result = await run_analysis(pcap, filename, keylog, threshold)
    return JSONResponse(overview(result), status_code=201)


async def analyse_sample(request: Request) -> Response:
    if not SAMPLE_PCAP.exists():
        raise error(404, "sample capture not found on the server")
    result = await run_analysis(SAMPLE_PCAP, SAMPLE_PCAP.name, None, DEFAULT_THRESHOLD)
    return JSONResponse(overview(result), status_code=201)


async def list_analyses(_: Request) -> Response:
    return JSONResponse(store.list())


async def get_analysis(request: Request) -> Response:
    return JSONResponse(overview(get_result(request)))


async def list_transactions(request: Request) -> Response:
    result, q = get_result(request), request.query_params
    try:
        page = max(int(q.get("page", 1)), 1)
        page_size = min(max(int(q.get("page_size", 50)), 1), 500)
    except ValueError as exc:
        raise error(400, "page and page_size must be integers") from exc
    items = result.transactions
    if host := q.get("host"):
        items = [t for t in items if t.host == host]
    if method := q.get("method"):
        items = [t for t in items if t.method == method.upper()]
    if status := q.get("status"):
        items = [t for t in items if status_matches(t, status)]
    if endpoint := q.get("endpoint"):
        items = [t for t in items if t.endpoint_id == endpoint]
    if search := q.get("q", "").strip().lower():
        items = [t for t in items if text_matches(t, search)]
    start = (page - 1) * page_size
    return JSONResponse({"total": len(items), "page": page, "page_size": page_size,
                         "items": [tx_row(t) for t in items[start:start + page_size]]})


async def get_transaction(request: Request) -> Response:
    result = get_result(request)
    tx_id = request.path_params["tx_id"]
    if not 0 <= tx_id < len(result.transactions):
        raise error(404, "transaction not found")
    return JSONResponse(result.transactions[tx_id].model_dump(mode="json"))


async def list_endpoints(request: Request) -> Response:
    return JSONResponse([e.model_dump(mode="json") for e in get_result(request).endpoints])


async def list_findings(request: Request) -> Response:
    findings = get_result(request).findings
    if severity := request.query_params.get("severity"):
        findings = [f for f in findings if f.severity == severity]
    return JSONResponse([f.model_dump(mode="json") for f in findings])


async def export_analysis(request: Request) -> Response:
    fmt = request.query_params.get("format", "json")
    if fmt not in FORMATS:
        raise error(400, f"format must be one of {', '.join(FORMATS)}")
    content, filename, media_type = export(get_result(request), fmt)
    return Response(content, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


async def http_error(_: Request, exc: HTTPException) -> Response:
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)


async def security_headers(request: Request, call_next):
    """We flag missing security headers in others' traffic, so our own server sends them."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


routes = [
    Route("/api/health", health),
    Route("/api/analyses", create_analysis, methods=["POST"]),
    Route("/api/analyses", list_analyses, methods=["GET"]),
    Route("/api/analyses/sample", analyse_sample, methods=["POST"]),
    Route("/api/analyses/{analysis_id}", get_analysis),
    Route("/api/analyses/{analysis_id}/transactions", list_transactions),
    Route("/api/analyses/{analysis_id}/transactions/{tx_id:int}", get_transaction),
    Route("/api/analyses/{analysis_id}/endpoints", list_endpoints),
    Route("/api/analyses/{analysis_id}/findings", list_findings),
    Route("/api/analyses/{analysis_id}/export", export_analysis),
]
if STATIC_DIR.exists():  # the built React UI; html=True serves index.html for "/"
    routes.append(Mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="ui"))

app = Starlette(
    routes=routes,
    exception_handlers={HTTPException: http_error},
    middleware=[Middleware(BaseHTTPMiddleware, dispatch=security_headers)],
)
