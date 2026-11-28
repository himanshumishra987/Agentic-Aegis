// ============================================================================
// AGENTIC AEGIS — SHARED CONTRACT TYPES
// Reflects agreed baseline endpoints and provisional extensions.
// Source: docs/development/COMMON_DEVELOPMENT_CONTRACT_v1.0.md
// ============================================================================

export type RiskLevel = 'LOW' | 'MID' | 'HIGH' | 'CRITICAL';
export type Decision = 'ALLOW' | 'CONFIRM' | 'BLOCK';
export type OperatingMode = 'ENFORCE' | 'SHADOW';
export type IndicatorSeverity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

// ----------------------------------------------------------------------------
// 1. AGREED BASELINE SCHEMAS
// ----------------------------------------------------------------------------

export interface SecurityIndicator {
  indicator_type: string;
  severity: IndicatorSeverity;
  field: string;
  description: string;
  confidence: number;
  matched_pattern?: string;
}

export interface RuleViolation {
  rule_id: string;
  name: string;
  category: string;
  severity: string;
  action: string;
  details: string;
}

/** Schema for POST /api/v1/scan */
export interface ScanRequest {
  prompt_context?: string;
  retrieved_context?: string;
  tool_name?: string;
  arguments?: Record<string, unknown>;
  agent_id?: string;
  session_id?: string;
}

export interface ScanResponse {
  decision: Decision;
  risk_score: number;
  risk_level: RiskLevel;
  reasons: string[];
  indicators: SecurityIndicator[];
  matched_rules: RuleViolation[];
  fingerprint?: string;
}

/** Schema for POST /api/v1/tool-requests */
export interface ToolRequestPayload {
  session_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  prompt_context?: string;
  retrieved_context?: string;
}

export interface ToolExecutionResult {
  status: 'SUCCESS' | 'RUNTIME_ERROR' | 'TIMEOUT';
  data?: unknown;
  error?: string;
  duration_ms: number;
}

export interface ToolRequestResponse {
  request_id: string;
  status: 'EXECUTED' | 'PENDING_APPROVAL' | 'APPROVED' | 'REJECTED' | 'BLOCKED';
  decision: Decision;
  risk_score: number;
  risk_level: RiskLevel;
  execution_result?: ToolExecutionResult;
  approval_id?: string;
  fingerprint?: string;
  expires_at?: string;
  reasons: string[];
  indicators: SecurityIndicator[];
}

/** Schema for POST /api/v1/approvals/{request_id} */
export interface ApprovalDecisionPayload {
  decision: 'APPROVE' | 'REJECT';
  reason: string;
}

export interface ApprovalDecisionResponse {
  request_id: string;
  status: 'APPROVED' | 'REJECTED';
  execution_result?: ToolExecutionResult;
  decided_at: string;
}

/** Schema for GET /api/v1/audit/events */
export interface AuditEvent {
  id: string;
  event_timestamp: string;
  event_type: string;
  severity: 'INFO' | 'WARNING' | 'ERROR' | 'CRITICAL';
  actor_type: 'AGENT' | 'USER' | 'SYSTEM';
  actor_id: string;
  request_id?: string;
  details: Record<string, unknown>;
  client_ip?: string;
}

/** Schema for GET /api/v1/agents */
export interface AgentRecord {
  id: string;
  name: string;
  description?: string;
  role_id: string;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

/** Schema for GET /api/v1/tools */
export interface ToolRecord {
  id: string;
  name: string;
  description: string;
  argument_schema: Record<string, unknown>;
  risk_tier: RiskLevel;
  is_active: boolean;
}

// ----------------------------------------------------------------------------
// 2. PROVISIONAL SCHEMAS (Subject to shared contract finalization)
// ----------------------------------------------------------------------------

export interface PendingApprovalItem {
  approval_id: string;
  request_id: string;
  agent_id: string;
  agent_name: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  risk_score: number;
  risk_level: RiskLevel;
  fingerprint: string;
  reasons: string[];
  expires_at: string;
  created_at: string;
}

export interface DashboardStats {
  system_status: {
    kill_switch_active: boolean;
    operating_mode: OperatingMode;
    active_agents_count: number;
    active_rules_count: number;
  };
  metrics_24h: {
    total_requests: number;
    allowed_count: number;
    confirmed_count: number;
    blocked_count: number;
    average_latency_ms: number;
  };
  risk_distribution: {
    low: number;
    mid: number;
    high: number;
    critical: number;
  };
  top_violating_rules: Array<{
    rule_id: string;
    name: string;
    count: number;
  }>;
}

export interface SystemStatus {
  kill_switch_active: boolean;
  operating_mode: OperatingMode;
  uptime_seconds?: number;
  db_healthy?: boolean;
}

export interface SecurityRule {
  id: string;
  name: string;
  description?: string;
  category: string;
  rule_type: string;
  target_field: string;
  pattern: string;
  action: string;
  severity: string;
  is_active: boolean;
  version: number;
}
