import axios from 'axios';

const API_BASE = '/api';

export interface SignalBundle {
  device?: string;
  ip_subnet?: string;
  face_lsh?: string;
  pan?: string;
  ua?: string;
}

export interface LocalShieldSignals {
  deepfake_score: number;
  liveness_score: number;
  virtual_camera_detected: boolean;
  emulator_detected: boolean;
  headless_browser: boolean;
  attack_tags: string[];
}

export interface PrecheckMatch {
  session_id: string;
  bank_id: string;
  bank_name: string;
  decision: string;
  risk_score: number;
  minutes_ago: number;
  matched_signals: string[];
}

export interface PrecheckResponse {
  decision: 'CLEAR' | 'REVIEW' | 'BLOCK';
  risk_score: number;
  risk_tier: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  matches: PrecheckMatch[];
  cluster_size: number;
  reasons: string[];
}

export interface ReportResponse {
  session_id: string;
  decision: string;
  risk_score: number;
  risk_tier: string;
  cluster_id: string | null;
  cluster_size: number;
  audit_entry_hash: string;
}

export interface SessionSummary {
  id: string;
  bank_id: string;
  bank_name: string;
  created_at: string;
  decision: string;
  risk_score: number;
  risk_tier: string;
  attack_tags: string[];
}

export interface ClusterNode {
  id: string;
  type: 'session' | 'signal';
  label: string;
  bank_id?: string;
  risk_tier?: string;
  signal_type?: string;
}

export interface ClusterEdge {
  source: string;
  target: string;
  via_signal_type: string;
}

export interface ClusterResponse {
  cluster_id: string;
  nodes: ClusterNode[];
  edges: ClusterEdge[];
  risk_score: number;
  bank_count: number;
}

export interface Stats {
  total_sessions: number;
  total_blocked: number;
  total_clear: number;
  sessions_last_hour: number;
  cluster_count: number;
  largest_cluster_size: number;
  audit_entries: number;
}

export interface AuditEntry {
  sequence: number;
  timestamp: string;
  action: string;
  bank_id: string;
  session_id: string | null;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerify {
  valid: boolean;
  entries: number;
  latest_hash: string;
  tampered_at: number | null;
  message: string;
}

export const api = {
  precheck: (bank_id: string, bank_name: string, signals: SignalBundle, local: LocalShieldSignals) =>
    axios.post<PrecheckResponse>(`${API_BASE}/precheck`, { bank_id, bank_name, signals, local }).then(r => r.data),
  report: (bank_id: string, bank_name: string, signals: SignalBundle, local: LocalShieldSignals, final_decision: string) =>
    axios.post<ReportResponse>(`${API_BASE}/report`, { bank_id, bank_name, signals, local, final_decision }).then(r => r.data),
  sessions: () => axios.get<SessionSummary[]>(`${API_BASE}/sessions`).then(r => r.data),
  cluster: (sessionId: string) => axios.get<ClusterResponse>(`${API_BASE}/cluster/${sessionId}`).then(r => r.data),
  largestCluster: () => axios.get<ClusterResponse>(`${API_BASE}/clusters/largest`).then(r => r.data),
  stats: () => axios.get<Stats>(`${API_BASE}/stats`).then(r => r.data),
  auditLog: () => axios.get<AuditEntry[]>(`${API_BASE}/audit/log`).then(r => r.data),
  auditVerify: () => axios.get<AuditVerify>(`${API_BASE}/audit/verify`).then(r => r.data),
  reset: () => axios.post(`${API_BASE}/admin/reset`).then(r => r.data),
};
