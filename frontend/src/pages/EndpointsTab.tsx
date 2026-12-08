// Endpoints tab: the grouped API inventory. Click a row to see URLs, params, schema and auth.
import React, { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import { navigate } from "../router";
import type { Endpoint } from "../types";
import { Empty, fmtMs, JsonView, MethodBadge, SEVERITIES, statusClass } from "../ui";

type SortKey = "count" | "path_template" | "method" | "latency_p95_ms" | "distinct_urls";

export function EndpointsTab({ analysisId }: { analysisId: string }) {
  const [endpoints, setEndpoints] = useState<Endpoint[] | null>(null);
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: "count", desc: true });
  const [open, setOpen] = useState<string | null>(null);

  useEffect(() => {
    api.endpoints(analysisId).then(setEndpoints);
  }, [analysisId]);

  const sorted = useMemo(() => {
    if (!endpoints) return [];
    const dir = sort.desc ? -1 : 1;
    return [...endpoints].sort((a, b) => {
      const va = a[sort.key] ?? -1, vb = b[sort.key] ?? -1;
      return (va < vb ? -1 : va > vb ? 1 : 0) * dir;
    });
  }, [endpoints, sort]);

  if (!endpoints) return <div className="loading">Loading endpoints…</div>;
  if (!endpoints.length) return <Empty>No HTTP endpoints were found.</Empty>;

  const th = (key: SortKey, label: string) => (
    <th className="sortable" onClick={() => setSort({ key, desc: sort.key === key ? !sort.desc : key === "count" })}>
      {label}{sort.key === key ? (sort.desc ? " ↓" : " ↑") : ""}
    </th>
  );

  return (
    <div className="card flush">
      <table className="table">
        <thead>
          <tr>
            {th("method", "Method")}<th>Host</th>{th("path_template", "Endpoint")}{th("count", "Calls")}
            {th("distinct_urls", "URLs")}<th>Status</th><th>Auth</th>{th("latency_p95_ms", "p95")}<th>Findings</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((e) => (
            <React.Fragment key={e.id}>
              <tr className={`clickable ${open === e.id ? "open" : ""}`} onClick={() => setOpen(open === e.id ? null : e.id)}>
                <td><MethodBadge method={e.method} /></td>
                <td className="muted">{e.host}</td>
                <td className="mono">{e.path_template}</td>
                <td className="num">{e.count}</td>
                <td className="num">{e.distinct_urls}</td>
                <td>{Object.entries(e.status_codes).map(([c, n]) => (
                  <span key={c} className={`pill ${statusClass(c)}`}>{c}{n > 1 ? ` ×${n}` : ""}</span>
                ))}</td>
                <td>{e.auth_types.map((a) => <span key={a} className={`pill auth-${a}`}>{a}</span>)}</td>
                <td className="num">{fmtMs(e.latency_p95_ms)}</td>
                <td>{SEVERITIES.filter((s) => e.findings[s]).map((s) => (
                  <span key={s} className={`pill sev-${s}`}>{e.findings[s]} {s}</span>
                ))}</td>
              </tr>
              {open === e.id && (
                <tr className="detail-row"><td colSpan={9}><EndpointDetail e={e} analysisId={analysisId} /></td></tr>
              )}
            </React.Fragment>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function EndpointDetail({ e, analysisId }: { e: Endpoint; analysisId: string }) {
  const statuses = Object.keys(e.response_schemas);
  const [status, setStatus] = useState(statuses[0] ?? "");
  const params = [...e.path_params, ...e.query_params];
  return (
    <div className="endpoint-detail">
      <div className="detail-cols">
        <div>
          <h4>Concrete URLs ({e.distinct_urls})</h4>
          <ul className="url-list">{e.sample_urls.map((u) => <li key={u} className="mono">{u}</li>)}</ul>
          {e.distinct_urls > e.sample_urls.length && <div className="muted small">…and {e.distinct_urls - e.sample_urls.length} more</div>}
          <button className="btn btn-sm" onClick={() => navigate(analysisId, "requests", { endpoint: e.id })}>
            View {e.count} requests →
          </button>
        </div>
        <div>
          <h4>Parameters</h4>
          {params.length === 0 ? <div className="muted small">none observed</div> : (
            <table className="table compact">
              <thead><tr><th>Name</th><th>In</th><th>Type</th><th>Examples (masked)</th></tr></thead>
              <tbody>{params.map((p) => (
                <tr key={p.location + p.name}>
                  <td className="mono">{p.name}</td><td>{p.location}</td><td>{p.type}</td>
                  <td className="mono small">{p.examples.join(", ")}</td>
                </tr>
              ))}</tbody>
            </table>
          )}
          <h4>Authentication</h4>
          <div>{e.auth_types.map((a) => <span key={a} className={`pill auth-${a}`}>{a}</span>)}</div>
        </div>
      </div>
      <div className="detail-cols">
        <div>
          <h4>Request body schema</h4>
          {e.request_schema ? <JsonView text={JSON.stringify(e.request_schema, null, 2)} /> : <div className="muted small">no JSON request body</div>}
        </div>
        <div>
          <h4>
            Response schema
            {statuses.length > 1 && statuses.map((s) => (
              <button key={s} className={`chip ${s === status ? "active" : ""}`} onClick={() => setStatus(s)}>{s}</button>
            ))}
            {statuses.length === 1 && <span className="chip active">{statuses[0]}</span>}
          </h4>
          {status ? <JsonView text={JSON.stringify(e.response_schemas[status], null, 2)} /> : <div className="muted small">no JSON response body</div>}
        </div>
      </div>
    </div>
  );
}
