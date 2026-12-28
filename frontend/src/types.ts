export type Severity = "low" | "medium" | "high" | "critical";

export type AlertStatus = "open" | "investigating" | "resolved" | "false_positive";

export type FindingStatus = "open" | "in_progress" | "remediated" | "accepted_risk";

export type ControlStatus = "pass" | "partial" | "fail" | "manual_review" | "not_applicable";

export interface AlertRecord {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: AlertStatus;
  source: string;
  source_ip: string | null;
  dest_ip: string | null;
  mitre_technique: string | null;
  confidence: number;
  tags: string[];
  created_at: string;
  updated_at: string;
}

export interface AlertSummary {
  total: number;
  by_severity: Record<string, number>;
  by_status: Record<string, number>;
  open_critical: number;
}

export interface IOCRecord {
  id: string;
  ioc_type: "ipv4" | "ipv6" | "domain" | "url" | "md5" | "sha1" | "sha256" | "email";
  value: string;
  confidence: number;
  severity: Severity;
  source: string;
  tags: string[];
  description: string;
  first_seen: string;
  last_seen: string;
}

export interface AppSecFinding {
  id: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  cwe: string | null;
  asset: string;
  file_path: string | null;
  line: number | null;
  remediation: string;
  detected_at: string;
}

export interface ComplianceControlRow {
  control_id: string;
  title: string;
  domain: string;
  status: ControlStatus;
  severity: Severity;
  evidence_count: number;
}

export interface ComplianceScorecard {
  framework: string;
  score_percentage: number;
  passing: number;
  failing: number;
  partial: number;
  controls: ComplianceControlRow[];
}

export interface DashboardSnapshot {
  alerts: AlertRecord[];
  summary: AlertSummary;
  iocs: IOCRecord[];
  findings: AppSecFinding[];
  scorecards: ComplianceScorecard[];
}
