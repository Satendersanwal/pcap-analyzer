// Analysis page shell: header, warnings, tabs and export buttons. Each tab is its own component.
import React, { useEffect, useState } from "react";
import { api } from "../api";
import { navigate, type Route } from "../router";
import type { Overview } from "../types";
import { OverviewTab } from "./OverviewTab";
import { EndpointsTab } from "./EndpointsTab";
import { RequestsTab } from "./RequestsTab";
import { FindingsTab } from "./FindingsTab";

const TABS = [
  ["overview", "Overview"],
  ["endpoints", "Endpoints"],
  ["requests", "Requests"],
  ["findings", "Findings"],
] as const;

const EXPORTS = [
  ["openapi", "OpenAPI 3.0"],
  ["postman", "Postman"],
  ["har", "HAR"],
  ["json", "JSON report"],
] as const;

export function AnalysisPage({ route }: { route: Route & { analysisId: string } }) {
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setData(null);
    api.overview(route.analysisId).then(setData).catch((e) => setError(e.message));
  }, [route.analysisId]);

  if (error) return <div className="alert alert-error">Could not load analysis: {error}</div>;
  if (!data) return <div className="loading">Loading analysis…</div>;

  const high = data.summary.findings_by_severity.high ?? 0;
  return (
    <div className="analysis">
      <div className="analysis-head">
        <div>
          <h2 className="mono">{data.filename}</h2>
          <div className="muted small">
            {data.capture.packets} packets · {data.capture.tcp_streams} TCP streams · {data.capture.duration_s}s ·
            engine: {data.engine} · {new Date(data.created_at).toLocaleString()}
          </div>
        </div>
        <div className="exports">
          <span className="muted small">Export</span>
          {EXPORTS.map(([fmt, label]) => (
            <a key={fmt} className="btn btn-sm" href={api.exportUrl(data.id, fmt)} download>{label}</a>
          ))}
        </div>
      </div>

      {data.warnings.map((w) => <div key={w} className="alert alert-warn">{w}</div>)}

      <nav className="tabs">
        {TABS.map(([key, label]) => (
          <button key={key} className={`tab ${route.tab === key ? "active" : ""}`} onClick={() => navigate(data.id, key)}>
            {label}
            {key === "endpoints" && <span className="tab-count">{data.summary.endpoints}</span>}
            {key === "requests" && <span className="tab-count">{data.summary.total_requests}</span>}
            {key === "findings" && <span className={`tab-count ${high ? "tab-count-high" : ""}`}>
              {Object.values(data.summary.findings_by_severity).reduce((a, b) => a + b, 0)}
            </span>}
          </button>
        ))}
      </nav>

      {route.tab === "overview" && <OverviewTab data={data} />}
      {route.tab === "endpoints" && <EndpointsTab analysisId={data.id} />}
      {route.tab === "requests" && <RequestsTab data={data} params={route.params} />}
      {route.tab === "findings" && <FindingsTab analysisId={data.id} />}
    </div>
  );
}
