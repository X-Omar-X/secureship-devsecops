export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'unknown'] as const;
export const STATUSES = ['open', 'resolved', 'accepted_risk', 'false_positive'] as const;
export const CATEGORIES = ['secret', 'sast', 'dependency', 'misconfiguration'] as const;

export type Severity = (typeof SEVERITIES)[number];
export type Status = (typeof STATUSES)[number];
export type Counts = Record<string, number>;

export interface Project {
  id: number;
  name: string;
  open_findings: number;
}

export interface ScannerInfo {
  status: string;
  scope: string;
  message: string | null;
  version: string | null;
}

export interface Scan {
  id: string;
  started_at: string;
  status: 'completed' | 'incomplete' | 'failed';
  scanners: Record<string, ScannerInfo>;
  open_counts: Counts;
  new_count: number;
  resolved_count: number;
}

export interface TrendPoint {
  started_at: string;
  status: Scan['status'];
  open_counts: Counts;
  new_count: number;
  resolved_count: number;
}

export interface Finding {
  id: number;
  title: string;
  tool: string;
  detected_by: string[];
  category: string;
  severity: Severity;
  severity_source: string | null;
  description: string | null;
  remediation: string | null;
  file_path: string | null;
  line_number: number | null;
  vulnerability_id: string | null;
  aliases: string[];
  affected_package: string | null;
  affected_version: string | null;
  fixed_version: string | null;
  references: string[];
  status: Status;
  risk_score: number;
  priority: string;
  risk_factors: string[];
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
}

export interface FindingEvent {
  kind: string;
  at: string;
  note: string | null;
}

export interface FindingDetail extends Finding {
  history: FindingEvent[];
}

export interface FindingPage {
  total: number;
  page: number;
  page_size: number;
  items: Finding[];
}

export interface Metrics {
  project: { id: number; name: string };
  open_total: number;
  by_severity: Counts;
  by_category: Counts;
  by_priority: Counts;
  by_status: Counts;
  mean_hours_to_resolve: number | null;
  top_risks: Finding[];
  latest_scan: Scan | null;
  trend: TrendPoint[];
}

export interface FindingFilters {
  status: string;
  severity: string;
  category: string;
  q: string;
  page: number;
}
