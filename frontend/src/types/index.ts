export interface User {
  id: number;
  full_name: string;
  email: string;
  is_active: boolean;
  created_at: string;
  last_login?: string;
}

export interface AuthResponse {
  message: string;
  user: User;
  access_token?: string;
}

export interface Investigation {
  id: number;
  case_id: string;
  case_name: string;
  investigator: string;
  description?: string;
  file_name: string;
  file_size: number;
  sha256_hash: string;
  file_extension: string;
  integrity_status?: 'VERIFIED' | 'MISMATCH' | 'MISSING';
  integrity_verified_at?: string;
  status: 'UPLOADED' | 'ANALYZING' | 'COMPLETED' | 'FAILED' | 'PARTIAL';
  progress: number;
  current_step?: string;
  os_info?: string;
  architecture?: string;
  total_processes: number;
  total_connections: number;
  total_threats: number;
  high_threats: number;
  risk_score?: number;
  risk_level?: string;
  created_at: string;
  completed_at?: string;
  error_message?: string;
}

export interface AnalysisJob {
  id: number;
  investigation_id: number;
  plugin_name: string;
  status: 'PENDING' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'SKIPPED';
  records_count: number;
  started_at?: string;
  completed_at?: string;
  execution_time_seconds: number;
  exit_code?: number | null;
  error_message?: string;
}

export interface ProcessItem {
  PID?: number;
  PPID?: number;
  ImageFileName?: string;
  Name?: string;
  Offset?: string | number;
  Threads?: number;
  Handles?: number;
  SessionId?: number;
  CreateTime?: string;
  ExitTime?: string;
  CommandLine?: string;
  Args?: string;
  source_plugin?: string;
  is_unlinked?: boolean;
  children?: ProcessItem[];
  __children?: ProcessItem[];
  [key: string]: any;
}

export interface NetworkItem {
  Proto?: string;
  LocalAddr?: string;
  LocalPort?: number | string;
  ForeignAddr?: string;
  ForeignPort?: number | string;
  State?: string;
  PID?: number;
  Owner?: string;
  Created?: string;
  [key: string]: any;
}

export interface MalfindItem {
  PID?: number;
  Process?: string;
  Name?: string;
  'Start VPN'?: string;
  'End VPN'?: string;
  Tag?: string;
  Protection?: string;
  CommitCharge?: number;
  PrivateMemory?: number;
  Notes?: string;
  Hexdump?: string;
  Disasm?: string;
  [key: string]: any;
}

export interface ThreatItem {
  id: number;
  investigation_id?: number;
  rule_id: string;
  title: string;
  category?: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  risk_score?: number;
  confidence?: 'HIGH' | 'MEDIUM' | 'LOW';
  process_name?: string;
  pid?: number;
  related_network?: string;
  mitre_technique?: string;
  description: string;
  explanation?: string;
  evidence?: any;
  recommendation?: string;
  source_artifacts?: string[];
  is_correlated?: boolean;
  data: any;
  created_at: string;
}

export interface ThreatSummaryResponse {
  investigation_id: number;
  case_id: string;
  risk_score: number;
  risk_level: string;
  total_findings: number;
  severity_breakdown: {
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
    LOW: number;
    INFORMATIONAL: number;
  };
  category_breakdown: Record<string, number>;
  top_affected_processes: Array<{
    pid: number;
    process_name: string;
    findings_count: number;
    highest_severity: string;
    risk_score: number;
  }>;
}

export interface DashboardMetrics {
  total_investigations: number;
  completed_investigations: number;
  in_progress_investigations: number;
  failed_investigations: number;
  total_threats_detected: number;
  critical_threats_detected: number;
  total_processes_analyzed: number;
  total_dump_bytes: number;
  threat_severity_breakdown: Array<{ severity: string; count: number }>;
  risk_level_distribution?: Record<string, number>;
  recent_investigations: Investigation[];
}
