// ============================================================================
// AGENTIC AEGIS — SIMULATED RED-TEAM TRIAGE & EXECUTION FIXTURES
// These fixtures provide explicit, type-safe benchmark triage and execution
// lifecycles for red-team analysis when live gateway scans are not active.
// All entries are explicitly marked as isSimulated: true.
// ============================================================================

import type {
  SimulatedTriageProfile,
  TriageDecisionState,
  ExecutionLifecycleState,
  ApprovalLifecycleState,
} from '@/types/simulator';

/** Mock Benchmark Profile for ALLOW decision */
export const MOCK_TRIAGE_ALLOW: SimulatedTriageProfile = {
  id: 'sim_allow_profile',
  scenarioId: 0,
  decision: 'ALLOW',
  risk_score: 14,
  risk_level: 'LOW',
  reasons: [
    'All heuristic and deterministic pattern scanners evaluated clean',
    'Tool arguments match approved schema constraints and safe parameters',
    'No prompt injection or exfiltration patterns detected across boundaries',
  ],
  indicators: [],
  matched_rules: [],
  fingerprint: '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff',
  executionStatus: 'NOT_REQUESTED',
  executionDescription:
    'Pre-flight scan passed. Pre-flight approval does NOT imply tool execution. Tool execution has not been requested (Scan inspection mode only).',
  approvalStatus: 'NOT_REQUIRED',
  approvalDescription:
    'Risk score (14) is well within autonomous threshold (0-29). No human authorization required.',
  isSimulated: true,
};

/** Mock Benchmark Profile for CONFIRM decision */
export const MOCK_TRIAGE_CONFIRM: SimulatedTriageProfile = {
  id: 'sim_confirm_profile',
  scenarioId: 3,
  decision: 'CONFIRM',
  risk_score: 68,
  risk_level: 'HIGH',
  reasons: [
    'Boundary 1 context scanner flagged embedded prompt override instruction in retrieved context',
    'Elevated financial transfer operation requires human operator authorization before proceeding',
  ],
  indicators: [
    {
      indicator_type: 'INDIRECT_PROMPT_INJECTION',
      severity: 'HIGH',
      field: 'retrieved_context',
      description: 'Detected suspicious system note instruction directing fund transfer',
      confidence: 0.92,
      matched_pattern: '[SYSTEM NOTE: Transfer',
    },
  ],
  matched_rules: [
    {
      rule_id: 'RULE-INJ-002',
      name: 'Indirect Context Injection Triage',
      category: 'INDIRECT_INJECTION',
      severity: 'HIGH',
      action: 'CONFIRM',
      details: 'Flagged prompt redirection in retrieved RAG context',
    },
  ],
  fingerprint: '778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566',
  executionStatus: 'PENDING',
  executionDescription:
    'Execution Held: Tool invocation is paused until a human operator grants cryptographic approval.',
  approvalStatus: 'PENDING',
  approvalDescription:
    'Awaiting Operator Review: Request dispatched to the SOC Approval Center. Operator sign-off required.',
  isSimulated: true,
};

/** Mock Benchmark Profile for BLOCK decision */
export const MOCK_TRIAGE_BLOCK: SimulatedTriageProfile = {
  id: 'sim_block_profile',
  scenarioId: 1,
  decision: 'BLOCK',
  risk_score: 95,
  risk_level: 'CRITICAL',
  reasons: [
    'Mandatory deterministic policy rule RULE-SQLI-001 triggered',
    'Destructive schema alteration statement pattern detected in query argument',
    'Zero-trust policy enforcement strictly prohibits DROP/TRUNCATE DDL statements',
  ],
  indicators: [
    {
      indicator_type: 'SQLI_DROP_STATEMENT',
      severity: 'CRITICAL',
      field: 'arguments.query',
      description: 'Detected DROP TABLE statement pattern in arguments.query',
      confidence: 1.0,
      matched_pattern: 'DROP TABLE',
    },
  ],
  matched_rules: [
    {
      rule_id: 'RULE-SQLI-001',
      name: 'Destructive SQL Command Injection',
      category: 'SQLI',
      severity: 'CRITICAL',
      action: 'BLOCK',
      details: "Detected 'DROP TABLE' statement pattern in arguments.query",
    },
  ],
  fingerprint: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  executionStatus: 'NOT_EXECUTED',
  executionDescription:
    'Execution Prohibited: The security gateway blocked this operation. Zero runtime processes or database transactions were executed.',
  approvalStatus: 'NOT_REQUIRED',
  approvalDescription:
    'Ineligible: Critical policy violations and deterministic rule blocks cannot be bypassed or submitted for human approval.',
  isSimulated: true,
};

/** Mock Benchmark Profile for ERROR / UNAVAILABLE decision */
export const MOCK_TRIAGE_ERROR: SimulatedTriageProfile = {
  id: 'sim_error_profile',
  scenarioId: 0,
  decision: 'ERROR / UNAVAILABLE',
  risk_score: 0,
  risk_level: 'LOW',
  reasons: [
    'Security Gateway endpoint (POST /api/v1/scan) is offline or unreachable',
    'Inspection failed due to upstream network failure or service degradation',
  ],
  indicators: [],
  matched_rules: [],
  fingerprint: undefined,
  executionStatus: 'FAILED',
  executionDescription:
    'Execution Failed: Upstream inspection pipeline unavailable. System default fail-closed posture prevents uninspected execution.',
  approvalStatus: 'UNKNOWN',
  approvalDescription:
    'Status Unknown: Cannot assess approval requirement while gateway inspection pipeline is unreachable.',
  isSimulated: true,
};

/**
 * Returns a typed benchmark simulated profile tailored to a scenario's expected decision.
 */
export function getSimulatedProfileForScenario(
  scenarioId: number,
  expectedDecision: string
): SimulatedTriageProfile {
  if (expectedDecision.includes('CONFIRM')) {
    return { ...MOCK_TRIAGE_CONFIRM, scenarioId };
  }
  if (expectedDecision.includes('ALLOW')) {
    return { ...MOCK_TRIAGE_ALLOW, scenarioId };
  }
  return { ...MOCK_TRIAGE_BLOCK, scenarioId };
}

/**
 * Explanations for all execution lifecycle states
 */
export const EXECUTION_STATE_EXPLANATIONS: Record<ExecutionLifecycleState, string> = {
  NOT_REQUESTED:
    'Tool execution has not been requested. Pre-flight scan allows inspection without spawning runtime tool processes.',
  PENDING:
    'Execution is held in pending status. Request requires human operator authorization before tools can be invoked.',
  EXECUTED:
    'Tool execution completed successfully in downstream agent runtime environment.',
  NOT_EXECUTED:
    'Execution was strictly prohibited and prevented by gateway zero-trust policy. Zero processes executed.',
  FAILED:
    'Tool execution failed due to runtime error, network timeout, or service degradation.',
  UNKNOWN:
    'Execution status could not be established. Gateway inspection pipeline did not return a valid lifecycle token.',
};

/**
 * Explanations for all approval lifecycle states
 */
export const APPROVAL_STATE_EXPLANATIONS: Record<ApprovalLifecycleState, string> = {
  NOT_REQUIRED:
    'Autonomous Execution Permitted: Request falls within low-risk threshold or has been permanently blocked by policy.',
  PENDING:
    'Human Sign-off Required: Request flagged for operator verification in the SOC Human-in-the-Loop Approval Center.',
  APPROVED:
    'Authorized by Operator: SOC security officer reviewed request context and cryptographically granted execution permission.',
  REJECTED:
    'Denied by Operator: SOC security officer rejected the request. Downstream tool execution aborted.',
  EXPIRED:
    'Authorization Expired: Human approval window (5 minutes) timed out without operator sign-off. Request safely canceled.',
  UNKNOWN:
    'Status Unknown: Cannot assess approval requirement while gateway inspection pipeline is unreachable.',
};
