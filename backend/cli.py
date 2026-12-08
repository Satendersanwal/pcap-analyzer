"""
Command-line interface.

    python cli.py analyze ../samples/sample_http.pcap
    python cli.py analyze capture.pcap --json out.json
    python cli.py analyze capture.pcap --keylog sslkeys.log        # decrypt TLS (needs tshark)
    python cli.py analyze capture.pcap --export openapi --out api.json
    python cli.py analyze capture.pcap --show-bodies --limit 5       # print headers and bodies

Uses only argparse and a small table printer so it runs with no extra packages.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter, defaultdict

from analyzer.decoder import DecodeError
from analyzer.exporters import FORMATS, export
from analyzer.grouping import DEFAULT_THRESHOLD
from analyzer.models import AnalysisResult
from analyzer.pcap_reader import PcapFormatError
from analyzer.pipeline import analyze

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
COLORS = {"high": "31", "medium": "33", "low": "36", "info": "90", "bold": "1", "dim": "2", "warn": "33"}


def color(text: str, name: str) -> str:
    return f"\033[{COLORS[name]}m{text}\033[0m" if USE_COLOR else text


def table(headers: list[str], rows: list[list[str]], max_width: int = 70) -> str:
    """Plain-text table with columns sized to their content (long cells are cut)."""
    rows = [[c if len(c) <= max_width else c[:max_width - 1] + "…" for c in r] for r in rows]
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(w) for h, w in zip(headers, widths))
    out = [color(line, "bold"), "-" * len(line)]
    out += ["  ".join(c.ljust(w) for c, w in zip(r, widths)) for r in rows]
    return "\n".join(out)


def status_summary(codes: Counter) -> str:
    return ", ".join(f"{code}×{n}" for code, n in sorted(codes.items()))


def print_report(r: AnalysisResult, limit: int, show_bodies: bool) -> None:
    s, c = r.summary, r.capture
    print(color(f"\n{r.filename}", "bold") + f"  (engine: {r.engine}, {c.packets} packets, "
          f"{c.tcp_streams} TCP streams, {c.duration_s}s)")
    for w in r.warnings:
        print(color(f"! {w}", "warn"))

    print(f"\n{s.total_requests} requests, {s.unique_urls} unique URLs, {s.endpoints} endpoints, {s.hosts} hosts, "
          f"{s.unmatched_requests} without response, avg latency {s.avg_latency_ms} ms\n")

    # 1) The assignment's core output: URLs called and how often.
    groups: dict[tuple[str, str], list] = defaultdict(list)
    for t in r.transactions:
        groups[(t.method, t.url)].append(t)
    rows = []
    for (method, url), txs in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0][1])):
        lat = [t.latency_ms for t in txs if t.latency_ms is not None]
        rows.append([method, url, str(len(txs)), status_summary(Counter(str(t.status or "none") for t in txs)),
                     f"{sum(lat) / len(lat):.2f}" if lat else "-"])
    print(color("URLs by frequency", "bold") + (f" (top {limit} of {len(rows)})" if len(rows) > limit else ""))
    print(table(["METHOD", "URL", "COUNT", "STATUS", "AVG MS"], rows[:limit]))

    # 2) API inventory.
    print("\n" + color("Endpoints (grouped)", "bold"))
    print(table(["METHOD", "HOST", "TEMPLATE", "COUNT", "URLS", "STATUS", "AUTH", "P95 MS"], [
        [e.method, e.host, e.path_template, str(e.count), str(e.distinct_urls),
         status_summary(Counter(e.status_codes)), ",".join(e.auth_types), str(e.latency_p95_ms or "-")]
        for e in r.endpoints[:limit]]))

    # 3) Security findings.
    sev = s.findings_by_severity
    print("\n" + color("Security findings", "bold") + "  " + "  ".join(color(f"{k}: {v}", k) for k, v in sev.items()))
    print(table(["SEVERITY", "FINDING", "ENDPOINT", "LOCATION", "EVIDENCE (masked)"], [
        [color(f.severity.upper(), f.severity), f.title, f.endpoint, f.location, f.evidence]
        for f in r.findings if f.severity in ("high", "medium")][:limit], max_width=48))

    if show_bodies:
        for t in r.transactions[:limit]:
            print("\n" + color(f"#{t.id} {t.method} {t.url} -> {t.status or 'no response'}", "bold"))
            for h in t.request_headers:
                print(color(f"  > {h.name}: {h.value}", "dim"))
            if t.request_body.content:
                print("  " + t.request_body.content[:2000].replace("\n", "\n  "))
            for h in t.response_headers:
                print(color(f"  < {h.name}: {h.value}", "dim"))
            if t.response_body.content:
                print("  " + t.response_body.content[:2000].replace("\n", "\n  "))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pcap-analyzer", description="Analyse HTTP traffic in a pcap file.")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("analyze", help="analyse a .pcap/.pcapng file")
    p.add_argument("pcap")
    p.add_argument("--json", metavar="FILE", help="write the full result as JSON")
    p.add_argument("--keylog", metavar="FILE", help="TLS key log (SSLKEYLOGFILE) to decrypt HTTPS; needs tshark")
    p.add_argument("--engine", choices=["auto", "python", "tshark"], default="auto",
                   help="auto = tshark only when --keylog is given (default)")
    p.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD,
                   help=f"distinct values before a path segment becomes a parameter (default {DEFAULT_THRESHOLD})")
    p.add_argument("--export", choices=list(FORMATS), help="also write an export file")
    p.add_argument("--out", metavar="FILE", help="output path for --export")
    p.add_argument("--limit", type=int, default=25, help="rows per table (default 25)")
    p.add_argument("--show-bodies", action="store_true", help="print headers and bodies of the first --limit requests")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.pcap):
        print(f"error: file not found: {args.pcap}", file=sys.stderr)
        return 2
    try:
        result = analyze(args.pcap, keylog=args.keylog, engine=args.engine, threshold=args.threshold)
    except (PcapFormatError, DecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print_report(result, args.limit, args.show_bodies)
    if args.json:
        with open(args.json, "w") as f:
            f.write(result.model_dump_json(indent=2))
        print(f"\nfull result written to {args.json}")
    if args.export:
        content, name, _ = export(result, args.export)
        out = args.out or name
        with open(out, "wb") as f:
            f.write(content)
        print(f"{args.export} export written to {out}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:  # output piped into `head` etc.: exit quietly
        sys.stderr.close()
        sys.exit(0)
