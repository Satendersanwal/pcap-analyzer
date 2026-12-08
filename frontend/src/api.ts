// Small fetch wrapper around the backend API. Errors carry the server's "detail" message.
import type { AnalysisListItem, Endpoint, Finding, Overview, Transaction, TxRow } from "./types";

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      detail = (await res.json()).detail ?? detail;
    } catch {
      /* body was not JSON */
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  list: () => request<AnalysisListItem[]>("/api/analyses"),
  upload: (file: File, keylog: File | null) => {
    const form = new FormData();
    form.append("file", file);
    if (keylog) form.append("keylog", keylog);
    return request<Overview>("/api/analyses", { method: "POST", body: form });
  },
  sample: () => request<Overview>("/api/analyses/sample", { method: "POST" }),
  overview: (id: string) => request<Overview>(`/api/analyses/${id}`),
  endpoints: (id: string) => request<Endpoint[]>(`/api/analyses/${id}/endpoints`),
  findings: (id: string) => request<Finding[]>(`/api/analyses/${id}/findings`),
  transactions: (id: string, params: Record<string, string | number>) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== "" && v !== undefined).map(([k, v]) => [k, String(v)]),
    );
    return request<{ total: number; page: number; page_size: number; items: TxRow[] }>(
      `/api/analyses/${id}/transactions?${qs}`,
    );
  },
  transaction: (id: string, txId: number) => request<Transaction>(`/api/analyses/${id}/transactions/${txId}`),
  exportUrl: (id: string, format: string) => `/api/analyses/${id}/export?format=${format}`,
};
