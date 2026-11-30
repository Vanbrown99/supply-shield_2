export type Level = "none" | "low" | "medium" | "high" | "critical";
export type Lang = "fr" | "en";

export interface Reason {
  code: string;
  params: Record<string, string | number>;
}

export interface Dependency {
  name: string;
  version: string | null;
  ecosystem: string;
  direct: boolean;
  dev: boolean;
  source: string;
  pinned: boolean;
  inferred: boolean;
  purl: string;
}

export interface SkippedFile {
  file: string;
  reason: string;
  by?: string;
  lock?: string;
  count?: number;
}

export interface UploadFile {
  name: string;
  content: string;
  encoding: "utf-8" | "base64";
  size: number;
}

export interface Vulnerability {
  id: string;
  summary: string;
  aliases: string[];
  cvss_score: number | null;
  cvss_vector: string | null;
  severity: Level;
  fixed_versions: string[];
  references: string[];
  published: string | null;
  malicious: boolean;
  summary_params?: Record<string, string | number>;
  distro_urgency?: string | null;
}

export interface Finding {
  dependency: Dependency;
  vulnerabilities: Vulnerability[];
  typosquat: { target: string; technique: string; similarity: number } | null;
  risk_score: number;
  risk_level: Level;
  reasons: Reason[];
}

export interface Summary {
  dependencies: number;
  direct: number;
  inferred: number;
  vulnerable: number;
  vulnerabilities: number;
  typosquats: number;
  malicious: number;
  by_level: Record<Level, number>;
  by_ecosystem: Record<string, number>;
  risk_index: number;
  grade: string;
  gate: { threshold: Level; passed: boolean; failing: number };
}

export interface Scan {
  id: string;
  created_at: string;
  project: string;
  kind?: "dependencies" | "host" | "image" | "network";
  osv_status: "ok" | "partial" | "error" | "offline" | "n/a";
  parsed_files: string[];
  skipped_files?: SkippedFile[];
  errors: { file: string; error: string }[];
  summary: Summary;
  findings: Finding[];
}

export interface ScanListItem {
  id: string;
  created_at: string;
  project: string;
  summary: Summary;
}

export interface ProjectInfo {
  project: string;
  scans: number;
  last_scan: string;
  risk_index: number;
  grade: string;
}

export interface TrendPoint {
  id: string;
  created_at: string;
  risk_index: number;
  grade: string;
  dependencies: number;
  vulnerabilities: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  malicious: number;
  typosquats: number;
  gate_passed: boolean;
}

export interface Settings {
  language: Lang;
  fail_on: Level;
  offline: boolean;
  include_dev: boolean;
  typosquat_detection: boolean;
  source_imports: boolean;
  cache_ttl_hours: number;
  osv_url: string;
  weights: Record<string, number>;
}
