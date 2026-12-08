// TypeScript mirrors of the backend's Pydantic models (backend/analyzer/models.py).

export type Severity = "high" | "medium" | "low" | "info";

export interface Header { name: string; value: string }

export interface Body {
  kind: "empty" | "json" | "text" | "binary";
  content: string;
  size: number;
  wire_size: number;
  content_type: string | null;
  encodings: string[];
  truncated: boolean;
  incomplete: boolean;
  decode_error: string | null;
}

export interface Transaction {
  id: number;
  timestamp: number;
  time_iso: string;
  stream_id: number;
  src_ip: string; src_port: number; dst_ip: string; dst_port: number;
  scheme: string;
  method: string;
  host: string;
  url: string;
  path: string;
  query: Record<string, string[]>;
  http_version: string;
  request_headers: Header[];
  request_body: Body;
  status: number | null;
  reason: string | null;
  response_headers: Header[];
  response_body: Body;
  content_type: string | null;
  latency_ms: number | null;
  matched: boolean;
  auth: string[];
  endpoint_id: string | null;
}

export interface TxRow {
  id: number; timestamp: number; time_iso: string; method: string; scheme: string; host: string;
  path: string; url: string; status: number | null; latency_ms: number | null; content_type: string | null;
  response_size: number; matched: boolean; endpoint_id: string | null; auth: string[];
}

export interface CountItem { key: string; count: number }

export interface ParamInfo { name: string; location: string; type: string; count: number; examples: string[] }

export interface Endpoint {
  id: string;
  method: string;
  host: string;
  path_template: string;
  count: number;
  distinct_urls: number;
  sample_urls: string[];
  status_codes: Record<string, number>;
  path_params: ParamInfo[];
  query_params: ParamInfo[];
  request_schema: unknown;
  response_schemas: Record<string, unknown>;
  request_example: unknown;
  response_examples: Record<string, unknown>;
  auth_types: string[];
  latency_avg_ms: number | null;
  latency_p95_ms: number | null;
  findings: Partial<Record<Severity, number>>;
}

export interface Finding {
  id: string;
  detector: string;
  title: string;
  severity: Severity;
  category: string;
  description: string;
  remediation: string;
  location: string;
  endpoint_id: string | null;
  endpoint: string;
  evidence: string;
  transaction_ids: number[];
  count: number;
}

export interface Overview {
  id: string;
  filename: string;
  created_at: string;
  engine: string;
  summary: {
    total_requests: number; matched: number; unmatched_requests: number; unique_urls: number;
    endpoints: number; hosts: number; status_codes: Record<string, number>; methods: Record<string, number>;
    findings_by_severity: Record<Severity, number>; avg_latency_ms: number | null;
  };
  capture: { packets: number; tcp_streams: number; http_streams: number; duration_s: number };
  tls: { tls_streams: number; decrypted_streams: number; server_names: string[] };
  warnings: string[];
  frequency: { by_url: CountItem[]; by_method_url: CountItem[]; by_host: CountItem[] };
  timeline: { t: number; count: number; errors: number }[];
  timeline_bucket_s: number;
  top_endpoints: { id: string; method: string; host: string; path_template: string; count: number }[];
  hosts: string[];
  endpoint_options: { id: string; label: string }[];
}

export interface AnalysisListItem {
  id: string;
  filename: string;
  created_at: string;
  summary: Overview["summary"];
}
