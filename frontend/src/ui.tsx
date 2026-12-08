// Shared UI pieces: badges, JSON highlighting, copy buttons, formatting helpers.
import React, { useState } from "react";
import type { Header, Severity, Transaction } from "./types";

export const SEVERITIES: Severity[] = ["high", "medium", "low", "info"];

export function fmtMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "–";
  return ms < 10 ? `${ms.toFixed(2)} ms` : `${Math.round(ms)} ms`;
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function statusClass(status: number | string | null): string {
  const s = String(status ?? "");
  if (!/^\d/.test(s)) return "s-none";
  return `s-${s[0]}xx`;
}

export function MethodBadge({ method }: { method: string }) {
  return <span className={`method m-${method.toLowerCase()}`}>{method}</span>;
}

export function StatusBadge({ status }: { status: number | null }) {
  return <span className={`status ${statusClass(status)}`}>{status ?? "no response"}</span>;
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`sev sev-${severity}`}>{severity}</span>;
}

/**
 * JSON syntax highlighting built from React elements. Captured bodies are untrusted
 * input, so we never use innerHTML: React escapes every string we render.
 */
const TOKEN = /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(?:\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;

export function JsonView({ text }: { text: string }) {
  const parts: React.ReactNode[] = [];
  let last = 0;
  for (const m of text.matchAll(TOKEN)) {
    const i = m.index ?? 0;
    if (i > last) parts.push(text.slice(last, i));
    const tok = m[0];
    const cls = tok.startsWith('"') ? (tok.trimEnd().endsWith(":") ? "j-key" : "j-str")
      : /true|false/.test(tok) ? "j-bool" : tok === "null" ? "j-null" : "j-num";
    parts.push(<span key={i} className={cls}>{tok}</span>);
    last = i + tok.length;
  }
  parts.push(text.slice(last));
  return <pre className="code">{parts}</pre>;
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      className="btn btn-ghost btn-sm"
      onClick={() => {
        navigator.clipboard?.writeText(text).then(() => {
          setDone(true);
          setTimeout(() => setDone(false), 1200);
        });
      }}
    >
      {done ? "Copied" : label}
    </button>
  );
}

const SKIP_CURL_HEADERS = new Set(["host", "content-length", "connection"]);

/** Rebuild the request as a curl command. Single quotes are escaped for POSIX shells. */
export function toCurl(tx: Transaction): string {
  const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
  const parts = [`curl -X ${tx.method} ${q(tx.url)}`];
  tx.request_headers
    .filter((h: Header) => !SKIP_CURL_HEADERS.has(h.name.toLowerCase()))
    .forEach((h) => parts.push(`-H ${q(`${h.name}: ${h.value}`)}`));
  if (tx.request_body.kind === "json" || tx.request_body.kind === "text") {
    parts.push(`--data-raw ${q(tx.request_body.content)}`);
  }
  if (tx.request_headers.some((h) => h.name.toLowerCase() === "accept-encoding")) parts.push("--compressed");
  return parts.join(" \\\n  ");
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <div className="empty">{children}</div>;
}
