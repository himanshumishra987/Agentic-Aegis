// ============================================================================
// AGENTIC AEGIS — SOC APPROVAL CENTER TYPES (FRONTEND-ONLY)
// Synthetic mock models for human-in-the-loop triage, request inspection,
// and historical lifecycle tracking. Kept separate from frozen backend types.
// ============================================================================

import type { RiskLevel, SecurityIndicator, RuleViolation } from './index';

export type ApprovalRequestStatus = 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED';

/** Strongly-typed mock approval request for SOC operator inspection */
export interface MockApprovalRequest {
  approval_id: string;
  request_id: string;
  agent_id: string;
  agent_name: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  prompt_context?: string;
  retrieved_context?: string;
  risk_score: number;
  risk_level: RiskLevel;
  reasons: string[];
  indicators: SecurityIndicator[];
  matched_rules: RuleViolation[];
  fingerprint: string;
  status: ApprovalRequestStatus;
  created_at: string;
  expires_at: string;
  decided_at?: string;
  decided_by?: string;
  decision_reason?: string;
  isSimulated: true;
}

/** Summary metric counts for Approval Center overview cards */
export interface ApprovalOverviewCounts {
  pending: number;
  approved: number;
  rejected: number;
  expired: number;
  total: number;
}
