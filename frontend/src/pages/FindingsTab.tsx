// Findings tab: security findings grouped by severity, evidence always masked by the backend.
import React, { useEffect, useState } from "react";
import { api } from "../api";
import { navigate } from "../router";
import type { Finding, Severity } from "../types";
import { Empty, SEVERITIES, SeverityBadge } from "../ui";

export function FindingsTab({ analysisId }: { analysisId: string }) {
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [hidden, setHidden] = useState<Set<Severity>>(new Set(["info"]));

  useEffect(() => {
    api.findings(analysisId).then(setFindings);
  }, [analysisId]);

  if (!findings) return <div className="loading">Loading findings…</div>;
  if (!findings.length) return <Empty>No security findings. 🎉</Empty>;

  const toggle = (s: Severity) => {
    const next = new Set(hidden);
    next.has(s) ? next.delete(s) : next.add(s);
    setHidden(next);
  };

  return (
    <div className="findings">
      <div className="filters">
        {SEVERITIES.map((s) => (
          <button key={s} className={`chip sev-chip sev-${s} ${hidden.has(s) ? "off" : ""}`} onClick={() => toggle(s)}>
            {s} · {findings.filter((f) => f.severity === s).length}
          </button>
        ))}
        <span className="muted small">Passive checks on captured traffic. Evidence is masked.</span>
      </div>
      {SEVERITIES.filter((s) => !hidden.has(s)).map((sev) => {
        const group = findings.filter((f) => f.severity === sev);
        if (!group.length) return null;
        return (
          <section key={sev} className="finding-group">
            <h3 className={`sev-text-${sev}`}>{sev} <span className="muted">({group.length})</span></h3>
            {group.map((f) => (
              <article key={f.id} className={`card finding sev-border-${f.severity}`}>
                <div className="finding-head">
                  <SeverityBadge severity={f.severity} />
                  <strong>{f.title}</strong>
                  <span className="muted small">seen in {f.count} request{f.count > 1 ? "s" : ""}</span>
                </div>
                <div className="finding-meta">
                  <span className="mono">{f.endpoint}</span>
                  <span className="muted">·</span>
                  <span className="mono muted">{f.location}</span>
                </div>
                <code className="evidence">{f.evidence}</code>
                <p>{f.description}</p>
                <p className="fix"><strong>Fix:</strong> {f.remediation}</p>
                {f.endpoint_id && (
                  <button className="btn btn-sm btn-ghost" onClick={() => navigate(analysisId, "requests", { endpoint: f.endpoint_id! })}>
                    View affected requests →
                  </button>
                )}
              </article>
            ))}
          </section>
        );
      })}
    </div>
  );
}
