// Overview: summary cards, charts, and the frequency tables the assignment asks for.
import React, { useState } from "react";
import { BarList, StatusChart, Timeline } from "../charts";
import { navigate } from "../router";
import type { Overview } from "../types";
import { fmtMs, MethodBadge, SEVERITIES } from "../ui";

export function OverviewTab({ data }: { data: Overview }) {
  const s = data.summary;
  const [freqView, setFreqView] = useState<"by_method_url" | "by_url" | "by_host">("by_method_url");
  const cards = [
    ["Total requests", s.total_requests, s.unmatched_requests ? `${s.unmatched_requests} without response` : "all answered"],
    ["Unique URLs", s.unique_urls, "exact URL incl. query"],
    ["Endpoints discovered", s.endpoints, "grouped templates"],
    ["Hosts", s.hosts, data.hosts.slice(0, 2).join(", ")],
    ["Avg latency", fmtMs(s.avg_latency_ms), "time to first response byte"],
  ] as const;

  return (
    <div className="overview">
      <div className="cards">
        {cards.map(([label, value, sub]) => (
          <div key={label} className="card stat">
            <div className="stat-label">{label}</div>
            <div className="stat-value">{value}</div>
            <div className="stat-sub muted">{sub}</div>
          </div>
        ))}
        <div className="card stat clickable" onClick={() => navigate(data.id, "findings")}>
          <div className="stat-label">Security findings</div>
          <div className="sev-row">
            {SEVERITIES.map((sev) => (
              <div key={sev} className={`sev-count sev-text-${sev}`}>
                <span className="sev-num">{s.findings_by_severity[sev] ?? 0}</span>
                <span className="sev-name">{sev}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h3>Top endpoints by frequency</h3>
          <BarList
            items={data.top_endpoints.map((e) => ({
              key: e.id, value: e.count,
              label: <><MethodBadge method={e.method} /> <span className="mono">{e.path_template}</span></>,
            }))}
            onClick={(id) => navigate(data.id, "requests", { endpoint: id })}
          />
        </div>
        <div className="card">
          <h3>Status codes</h3>
          <StatusChart codes={s.status_codes} />
        </div>
      </div>

      <div className="card">
        <h3>Requests over time</h3>
        <Timeline points={data.timeline} bucket={data.timeline_bucket_s} />
      </div>

      <div className="card">
        <div className="card-head">
          <h3>URL frequency</h3>
          <div className="seg">
            {([["by_method_url", "Method + URL"], ["by_url", "URL"], ["by_host", "Host"]] as const).map(([k, l]) => (
              <button key={k} className={freqView === k ? "active" : ""} onClick={() => setFreqView(k)}>{l}</button>
            ))}
          </div>
        </div>
        <table className="table">
          <thead><tr><th style={{ width: 70 }}>Count</th><th>{freqView === "by_host" ? "Host" : "URL"}</th></tr></thead>
          <tbody>
            {data.frequency[freqView].slice(0, 20).map((item) => (
              <tr key={item.key}>
                <td className="num">{item.count}</td>
                <td className="mono wrap">{item.key}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {data.frequency[freqView].length > 20 && (
          <div className="muted small table-foot">
            Showing 20 of {data.frequency[freqView].length}. All URLs are in the Requests tab and the JSON export.
          </div>
        )}
      </div>

      {data.tls.tls_streams > 0 && (
        <div className="card">
          <h3>Encrypted traffic</h3>
          <p className="muted">
            {data.tls.tls_streams} TLS stream(s), {data.tls.decrypted_streams} decrypted.
            {data.tls.server_names.length > 0 && <> Server names (SNI): <span className="mono">{data.tls.server_names.join(", ")}</span>.</>}
            {data.tls.decrypted_streams < data.tls.tls_streams &&
              " Upload the SSLKEYLOGFILE key log recorded during the capture to see these requests."}
          </p>
        </div>
      )}
    </div>
  );
}
