// Lightweight charts drawn with plain HTML/SVG (no chart library needed for three charts).
import React, { useState } from "react";
import { statusClass } from "./ui";

/** Horizontal bars, one per item, scaled to the largest value. */
export function BarList({ items, onClick }: {
  items: { label: React.ReactNode; value: number; key: string }[];
  onClick?: (key: string) => void;
}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <div className="barlist">
      {items.map((item) => (
        <div key={item.key} className={`bar-row ${onClick ? "clickable" : ""}`} onClick={() => onClick?.(item.key)}>
          <div className="bar-label">{item.label}</div>
          <div className="bar-track">
            <div className="bar-fill" style={{ width: `${(item.value / max) * 100}%` }} />
          </div>
          <div className="bar-value">{item.value}</div>
        </div>
      ))}
    </div>
  );
}

/** Vertical bars for status codes, coloured by class (2xx green, 4xx amber, 5xx red). */
export function StatusChart({ codes }: { codes: Record<string, number> }) {
  const entries = Object.entries(codes);
  const max = Math.max(1, ...entries.map(([, v]) => v));
  return (
    <div className="status-chart">
      {entries.map(([code, count]) => (
        <div key={code} className="status-col" title={`${code}: ${count}`}>
          <div className="status-count">{count}</div>
          <div className="status-bar-wrap">
            <div className={`status-bar ${statusClass(code)}`} style={{ height: `${Math.max((count / max) * 100, 2)}%` }} />
          </div>
          <div className="status-code">{code === "none" ? "none" : code}</div>
        </div>
      ))}
    </div>
  );
}

/** Requests over time: area for all requests, line for errors (4xx/5xx/no response). */
export function Timeline({ points, bucket }: { points: { t: number; count: number; errors: number }[]; bucket: number }) {
  const [hover, setHover] = useState<number | null>(null);
  if (points.length === 0) return null;
  const W = 640, H = 180, PAD = 28;
  const max = Math.max(1, ...points.map((p) => p.count));
  const x = (i: number) => PAD + (i / Math.max(points.length - 1, 1)) * (W - PAD * 2);
  const y = (v: number) => H - PAD - (v / max) * (H - PAD * 2);
  const line = (key: "count" | "errors") => points.map((p, i) => `${i ? "L" : "M"}${x(i)},${y(p[key])}`).join(" ");
  const area = `${line("count")} L${x(points.length - 1)},${H - PAD} L${x(0)},${H - PAD} Z`;
  const start = points[0].t;
  const label = (t: number) => `+${(t - start).toFixed(bucket < 1 ? 1 : 0)}s`;
  const h = hover !== null ? points[hover] : null;
  return (
    <div className="timeline">
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" onMouseLeave={() => setHover(null)}>
        {[0, 0.5, 1].map((f) => (
          <g key={f}>
            <line x1={PAD} x2={W - PAD} y1={y(max * f)} y2={y(max * f)} className="grid" />
            <text x={PAD - 6} y={y(max * f) + 4} className="axis" textAnchor="end">{Math.round(max * f)}</text>
          </g>
        ))}
        <path d={area} className="area" />
        <path d={line("count")} className="line" />
        <path d={line("errors")} className="line-err" />
        {points.map((p, i) => (
          <rect key={i} x={x(i) - (W - PAD * 2) / points.length / 2} y={PAD} width={(W - PAD * 2) / points.length}
            height={H - PAD * 2} fill="transparent" onMouseEnter={() => setHover(i)} />
        ))}
        {h && hover !== null && <line x1={x(hover)} x2={x(hover)} y1={PAD} y2={H - PAD} className="cursor" />}
        <text x={PAD} y={H - 8} className="axis">{label(points[0].t)}</text>
        <text x={W - PAD} y={H - 8} className="axis" textAnchor="end">{label(points[points.length - 1].t)}</text>
      </svg>
      <div className="timeline-legend">
        <span><i className="dot dot-all" /> requests</span>
        <span><i className="dot dot-err" /> errors</span>
        <span className="muted">{h ? `${label(h.t)}: ${h.count} requests, ${h.errors} errors` : `bucket: ${bucket}s`}</span>
      </div>
    </div>
  );
}
