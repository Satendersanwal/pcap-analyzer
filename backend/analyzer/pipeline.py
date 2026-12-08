"""
The whole analysis in one function: decode -> pair -> group -> scan -> summarise.

The CLI and the web API both call analyze(), so they always produce the same result.
"""

from __future__ import annotations

import os
import uuid
from collections import Counter
from datetime import datetime, timezone

from .decoder import decode
from .grouping import DEFAULT_THRESHOLD, group_endpoints
from .models import AnalysisResult, Summary
from .security import scan
from .transactions import build_transactions, compute_frequency, compute_timeline, pair_messages


def analyze(
    path: str,
    keylog: str | None = None,
    engine: str = "auto",
    threshold: int = DEFAULT_THRESHOLD,
    filename: str | None = None,
) -> AnalysisResult:
    decoded = decode(path, keylog=keylog, engine=engine)
    pairs, orphans = pair_messages(decoded.messages)
    transactions = build_transactions(pairs)
    endpoints = group_endpoints(transactions, threshold)
    findings = scan(transactions, endpoints)
    timeline, bucket = compute_timeline(transactions)

    warnings = list(decoded.warnings)
    if decoded.capture.packets and not transactions:
        warnings.append("No HTTP/1.x requests were found in this capture.")
    if orphans:
        warnings.append(f"{orphans} response(s) had no matching request (capture probably started mid-connection).")
    unmatched = sum(not t.matched for t in transactions)
    if unmatched:
        warnings.append(f"{unmatched} request(s) have no captured response; they are listed and flagged.")

    latencies = [t.latency_ms for t in transactions if t.latency_ms is not None]
    severity_counts = Counter(f.severity for f in findings)
    summary = Summary(
        total_requests=len(transactions),
        matched=len(transactions) - unmatched,
        unmatched_requests=unmatched,
        orphan_responses=orphans,
        unique_urls=len({t.url for t in transactions}),
        endpoints=len(endpoints),
        hosts=len({t.host for t in transactions}),
        status_codes=dict(sorted(Counter(str(t.status) if t.status else "none" for t in transactions).items())),
        methods=dict(Counter(t.method for t in transactions).most_common()),
        findings_by_severity={s: severity_counts.get(s, 0) for s in ("high", "medium", "low", "info")},
        avg_latency_ms=round(sum(latencies) / len(latencies), 3) if latencies else None,
    )
    return AnalysisResult(
        id=uuid.uuid4().hex[:12],
        filename=filename or os.path.basename(path),
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        engine=decoded.engine,
        summary=summary,
        capture=decoded.capture,
        tls=decoded.tls,
        warnings=warnings,
        frequency=compute_frequency(transactions),
        timeline=timeline,
        timeline_bucket_s=bucket,
        endpoints=endpoints,
        findings=findings,
        transactions=transactions,
    )
