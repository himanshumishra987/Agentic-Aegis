// ============================================================================
// AGENTIC AEGIS — ATTACK SIMULATOR TRIAGE & EXECUTION TYPES (FRONTEND-ONLY)
// These types model the simulator's result triage, execution lifecycle,
// and approval panels. Kept separate from frozen backend contract types.
// ============================================================================

import type { Decision, RiskLevel, SecurityIndicator, RuleViolation } from './index';

/** Security decisions supported by the Result Triage interface */
export type TriageDecisionState = Decision | 'ERROR / UNAVAILABLE';

/**
 * Execution lifecycle states.
 * CRITICAL ZERO-TRUST INVARIANTS:
 * - A scan returning ALLOW does NOT prove that a tool was executed.
 * - A BLOCK result must NEVER be represented as an executed operation.
 */
export type ExecutionLifecycleState =
  | 'NOT_REQUESTED'
  | 'PENDING'
  | 'EXECUTED'
  | 'NOT_EXECUTED'
  | 'FAILED'
  | 'UNKNOWN';

/**
 * Human-in-the-loop approval status states.
 * Read-only representation in the Attack Simulator.
 */
export type ApprovalLifecycleState =
  | 'NOT_REQUIRED'
  | 'PENDING'
  | 'APPROVED'
  | 'REJECTED'
  | 'EXPIRED'
  | 'UNKNOWN';

/** Strongly-typed simulated triage profile for benchmark analysis */
export interface SimulatedTriageProfile {
  id: string;
  scenarioId: number;
  decision: TriageDecisionState;
  risk_score: number;
  risk_level: RiskLevel;
  reasons: string[];
  indicators: SecurityIndicator[];
  matched_rules: RuleViolation[];
  fingerprint?: string;
  executionStatus: ExecutionLifecycleState;
  executionDescription: string;
  approvalStatus: ApprovalLifecycleState;
  approvalDescription: string;
  isSimulated: true;
}
