// Upload page: drag & drop a capture, optional TLS key log, or try the bundled sample.
import React, { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { navigate } from "../router";
import type { AnalysisListItem } from "../types";

const ACCEPT = [".pcap", ".pcapng", ".cap"];

export function UploadPage() {
  const [file, setFile] = useState<File | null>(null);
  const [keylog, setKeylog] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState<"upload" | "sample" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [recent, setRecent] = useState<AnalysisListItem[]>([]);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    api.list().then(setRecent).catch(() => setRecent([]));
  }, []);

  const pick = (f: File | undefined) => {
    if (!f) return;
    if (!ACCEPT.some((ext) => f.name.toLowerCase().endsWith(ext))) {
      setError(`"${f.name}" is not a capture file. Use ${ACCEPT.join(", ")}.`);
      return;
    }
    setError(null);
    setFile(f);
  };

  const run = async (kind: "upload" | "sample") => {
    setBusy(kind);
    setError(null);
    try {
      const result = kind === "sample" ? await api.sample() : await api.upload(file!, keylog);
      navigate(result.id);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="upload-page">
      <section className="hero">
        <h1>See every API call inside a packet capture</h1>
        <p>
          Upload a <code>.pcap</code> or <code>.pcapng</code> file to list the URLs that were called with their
          headers, bodies and frequency, group them into an API inventory, and scan the traffic for security issues.
        </p>
      </section>

      <div
        className={`dropzone ${dragging ? "dragging" : ""} ${file ? "has-file" : ""}`}
        onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => { e.preventDefault(); setDragging(false); pick(e.dataTransfer.files[0]); }}
        onClick={() => input.current?.click()}
        role="button"
        tabIndex={0}
      >
        <input ref={input} type="file" accept={ACCEPT.join(",")} hidden onChange={(e) => pick(e.target.files?.[0])} />
        <svg viewBox="0 0 24 24" width="40" height="40" aria-hidden>
          <path d="M12 16V4m0 0l-4 4m4-4l4 4M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" stroke="currentColor" strokeWidth="1.6" fill="none" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        {file ? (
          <div><strong>{file.name}</strong> <span className="muted">({(file.size / 1024).toFixed(1)} KB)</span></div>
        ) : (
          <div><strong>Drop a capture here</strong> or click to choose a file</div>
        )}
        <div className="muted small">.pcap · .pcapng · up to 200 MB</div>
      </div>

      <div className="upload-options">
        <label className="keylog">
          <span>TLS key log <span className="muted">(optional, decrypts HTTPS)</span></span>
          <input type="file" onChange={(e) => setKeylog(e.target.files?.[0] ?? null)} />
        </label>
        <div className="upload-actions">
          <button className="btn btn-primary" disabled={!file || busy !== null} onClick={() => run("upload")}>
            {busy === "upload" ? "Analysing…" : "Analyse capture"}
          </button>
          <button className="btn" disabled={busy !== null} onClick={() => run("sample")}>
            {busy === "sample" ? "Analysing…" : "Try with sample pcap"}
          </button>
        </div>
      </div>
      {error && <div className="alert alert-error">{error}</div>}

      {recent.length > 0 && (
        <section className="recent">
          <h3>Recent analyses</h3>
          <table className="table">
            <thead><tr><th>File</th><th>Requests</th><th>Endpoints</th><th>High findings</th><th>Analysed</th></tr></thead>
            <tbody>
              {recent.slice(0, 8).map((a) => (
                <tr key={a.id} className="clickable" onClick={() => navigate(a.id)}>
                  <td className="mono">{a.filename}</td>
                  <td>{a.summary.total_requests}</td>
                  <td>{a.summary.endpoints}</td>
                  <td>{a.summary.findings_by_severity.high ?? 0}</td>
                  <td className="muted">{new Date(a.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
