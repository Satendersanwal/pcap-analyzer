// Requests tab: every transaction with filters, search and pagination; a side panel shows details.
import React, { useEffect, useState } from "react";
import { api } from "../api";
import { navigate } from "../router";
import type { Body, Overview, Transaction, TxRow } from "../types";
import { CopyButton, Empty, fmtBytes, fmtMs, JsonView, MethodBadge, StatusBadge, toCurl } from "../ui";

const PAGE_SIZE = 50;

export function RequestsTab({ data, params }: { data: Overview; params: URLSearchParams }) {
  const filters = {
    host: params.get("host") ?? "",
    method: params.get("method") ?? "",
    status: params.get("status") ?? "",
    endpoint: params.get("endpoint") ?? "",
    q: params.get("q") ?? "",
  };
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState(filters.q);
  const [rows, setRows] = useState<{ total: number; items: TxRow[] } | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const key = JSON.stringify(filters);

  useEffect(() => setPage(1), [key]);
  useEffect(() => {
    api.transactions(data.id, { ...filters, page, page_size: PAGE_SIZE }).then(setRows);
  }, [data.id, key, page]); // eslint-disable-line react-hooks/exhaustive-deps

  // Filters live in the URL hash, so a filtered view can be bookmarked or linked to.
  const setFilter = (name: string, value: string) => navigate(data.id, "requests", { ...filters, [name]: value });
  const pages = rows ? Math.max(1, Math.ceil(rows.total / PAGE_SIZE)) : 1;

  return (
    <div className="requests">
      <div className="filters">
        <form onSubmit={(e) => { e.preventDefault(); setFilter("q", search); }} className="search">
          <input placeholder="Search URLs, headers, bodies…" value={search} onChange={(e) => setSearch(e.target.value)} />
        </form>
        <select value={filters.host} onChange={(e) => setFilter("host", e.target.value)}>
          <option value="">All hosts</option>
          {data.hosts.map((h) => <option key={h}>{h}</option>)}
        </select>
        <select value={filters.method} onChange={(e) => setFilter("method", e.target.value)}>
          <option value="">All methods</option>
          {Object.keys(data.summary.methods).map((m) => <option key={m}>{m}</option>)}
        </select>
        <select value={filters.status} onChange={(e) => setFilter("status", e.target.value)}>
          <option value="">All statuses</option>
          {["2xx", "3xx", "4xx", "5xx"].map((s) => <option key={s}>{s}</option>)}
          {Object.keys(data.summary.status_codes).filter((c) => c !== "none").map((c) => <option key={c}>{c}</option>)}
          <option value="none">no response</option>
        </select>
        <select value={filters.endpoint} onChange={(e) => setFilter("endpoint", e.target.value)} className="endpoint-select">
          <option value="">All endpoints</option>
          {data.endpoint_options.map((o) => <option key={o.id} value={o.id}>{o.label}</option>)}
        </select>
        {Object.values(filters).some(Boolean) && (
          <button className="btn btn-ghost btn-sm" onClick={() => { setSearch(""); navigate(data.id, "requests"); }}>Clear</button>
        )}
      </div>

      {!rows ? <div className="loading">Loading…</div> : rows.items.length === 0 ? <Empty>No requests match these filters.</Empty> : (
        <div className="card flush">
          <table className="table">
            <thead>
              <tr><th>#</th><th>Time</th><th>Method</th><th>URL</th><th>Status</th><th>Latency</th><th>Size</th><th>Type</th></tr>
            </thead>
            <tbody>
              {rows.items.map((t) => (
                <tr key={t.id} className={`clickable ${selected === t.id ? "open" : ""}`} onClick={() => setSelected(t.id)}>
                  <td className="muted num">{t.id}</td>
                  <td className="muted small nowrap">{t.time_iso.slice(11, 23)}</td>
                  <td><MethodBadge method={t.method} /></td>
                  <td className="mono url-cell" title={t.url}>{t.url}</td>
                  <td><StatusBadge status={t.status} /></td>
                  <td className="num">{fmtMs(t.latency_ms)}</td>
                  <td className="num">{t.matched ? fmtBytes(t.response_size) : "–"}</td>
                  <td className="muted small">{(t.content_type ?? "").split(";")[0]}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="pager">
            <span className="muted small">{rows.total} requests</span>
            <button className="btn btn-sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>← Prev</button>
            <span className="small">Page {page} / {pages}</span>
            <button className="btn btn-sm" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next →</button>
          </div>
        </div>
      )}

      {selected !== null && <TransactionPanel analysisId={data.id} txId={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}

function TransactionPanel({ analysisId, txId, onClose }: { analysisId: string; txId: number; onClose: () => void }) {
  const [tx, setTx] = useState<Transaction | null>(null);
  const [side, setSide] = useState<"request" | "response">("request");
  useEffect(() => {
    setTx(null);
    api.transaction(analysisId, txId).then(setTx);
  }, [analysisId, txId]);
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);

  return (
    <>
      <div className="backdrop" onClick={onClose} />
      <aside className="panel">
        {!tx ? <div className="loading">Loading…</div> : (
          <>
            <div className="panel-head">
              <div className="panel-title">
                <MethodBadge method={tx.method} /> <StatusBadge status={tx.status} />
                <span className="muted small">{fmtMs(tx.latency_ms)}</span>
              </div>
              <button className="btn btn-ghost btn-sm" onClick={onClose} aria-label="Close">✕</button>
            </div>
            <div className="mono panel-url">{tx.url}</div>
            <div className="panel-meta muted small">
              {tx.src_ip}:{tx.src_port} → {tx.dst_ip}:{tx.dst_port} · TCP stream {tx.stream_id} · {tx.http_version} · {tx.time_iso}
              {!tx.matched && <span className="pill s-none">no response captured</span>}
            </div>
            <div className="panel-actions">
              <div className="seg">
                <button className={side === "request" ? "active" : ""} onClick={() => setSide("request")}>Request</button>
                <button className={side === "response" ? "active" : ""} onClick={() => setSide("response")}>Response</button>
              </div>
              <CopyButton text={toCurl(tx)} label="Copy as curl" />
            </div>
            {side === "request" ? (
              <>
                {Object.keys(tx.query).length > 0 && (
                  <Section title="Query parameters">
                    <table className="table compact kv"><tbody>
                      {Object.entries(tx.query).flatMap(([k, vs]) => vs.map((v, i) => (
                        <tr key={k + i}><td className="mono">{k}</td><td className="mono wrap">{v}</td></tr>
                      )))}
                    </tbody></table>
                  </Section>
                )}
                <Section title={`Headers (${tx.request_headers.length})`}><Headers headers={tx.request_headers} /></Section>
                <Section title="Body"><BodyView body={tx.request_body} /></Section>
              </>
            ) : !tx.matched ? <Empty>No response was captured for this request.</Empty> : (
              <>
                <Section title={`Headers (${tx.response_headers.length})`}><Headers headers={tx.response_headers} /></Section>
                <Section title="Body"><BodyView body={tx.response_body} /></Section>
              </>
            )}
          </>
        )}
      </aside>
    </>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return <section className="panel-section"><h4>{title}</h4>{children}</section>;
}

function Headers({ headers }: { headers: { name: string; value: string }[] }) {
  return (
    <table className="table compact kv">
      <tbody>{headers.map((h, i) => <tr key={i}><td className="mono">{h.name}</td><td className="mono wrap">{h.value}</td></tr>)}</tbody>
    </table>
  );
}

function BodyView({ body }: { body: Body }) {
  if (body.kind === "empty") return <div className="muted small">empty</div>;
  const notes = [
    body.encodings.length ? `decoded: ${body.encodings.join(" + ")}` : "",
    body.wire_size !== body.size ? `${fmtBytes(body.wire_size)} on the wire → ${fmtBytes(body.size)}` : fmtBytes(body.size),
    body.truncated ? "display truncated" : "",
    body.incomplete ? "capture ended before the body finished" : "",
    body.decode_error ?? "",
  ].filter(Boolean);
  return (
    <>
      <div className="body-notes muted small">
        {notes.join(" · ")}
        <CopyButton text={body.content} />
      </div>
      {body.kind === "json" ? <JsonView text={body.content} /> : <pre className="code">{body.content}</pre>}
    </>
  );
}
