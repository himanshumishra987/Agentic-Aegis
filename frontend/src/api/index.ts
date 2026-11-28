import { apiClient } from './client';
import type {
  ScanRequest,
  ScanResponse,
  ToolRequestPayload,
  ToolRequestResponse,
  ApprovalDecisionPayload,
  ApprovalDecisionResponse,
  AuditEvent,
  AgentRecord,
  ToolRecord,
  DashboardStats,
  SystemStatus,
  PendingApprovalItem,
  SecurityRule,
} from '@/types';

// ============================================================================
// 1. AGREED BASELINE API CONTRACTS
// Currently approved and frozen across all four workstreams.
// ============================================================================

export const aegisBaselineApi = {
  /**
   * GET /health
   * Gateway and service health check
   */
  getHealth: async (signal?: AbortSignal): Promise<{ status: string }> => {
    const rawBase = apiClient.defaults.baseURL || 'http://localhost:8000/api/v1';
    const cleanRoot = rawBase.replace(/\/api\/v1\/?$/, '');
    const res = await apiClient.get('/health', {
      baseURL: cleanRoot,
      signal,
    });
    return res.data;
  },

  /**
   * POST /api/v1/scan
   * Standalone payload inspection (Boundary 1 & Boundary 2 check without tool execution)
   */
  postScan: async (payload: ScanRequest, signal?: AbortSignal): Promise<ScanResponse> => {
    const res = await apiClient.post<ScanResponse>('/scan', payload, { signal });
    return res.data;
  },

  /**
   * POST /api/v1/tool-requests
   * Core proxy pipeline: intercepts agent tool requests, enforces zero-trust policy
   */
  postToolRequest: async (payload: ToolRequestPayload): Promise<ToolRequestResponse> => {
    const res = await apiClient.post<ToolRequestResponse>('/tool-requests', payload);
    return res.data;
  },

  /**
   * POST /api/v1/approvals/{request_id}
   * Submit human authorization decision for CONFIRM-flagged requests
   */
  postApprovalDecision: async (
    requestId: string,
    decision: 'APPROVE' | 'REJECT',
    reason: string
  ): Promise<ApprovalDecisionResponse> => {
    const payload: ApprovalDecisionPayload = { decision, reason };
    const res = await apiClient.post<ApprovalDecisionResponse>(`/approvals/${requestId}`, payload);
    return res.data;
  },

  /**
   * GET /api/v1/audit/events
   * Immutable telemetry and security event log stream
   */
  getAuditEvents: async (
    params?: {
      limit?: number;
      offset?: number;
      severity?: string;
      event_type?: string;
    },
    signal?: AbortSignal
  ): Promise<{ items: AuditEvent[]; total: number }> => {
    const res = await apiClient.get('/audit/events', { params, signal });
    return res.data;
  },

  /**
   * GET /api/v1/agents
   * Registered autonomous agents registry
   */
  getAgents: async (signal?: AbortSignal): Promise<AgentRecord[]> => {
    const res = await apiClient.get<AgentRecord[]>('/agents', { signal });
    return res.data;
  },

  /**
   * GET /api/v1/tools
   * Catalog of protected tools and permissions
   */
  getTools: async (signal?: AbortSignal): Promise<ToolRecord[]> => {
    const res = await apiClient.get<ToolRecord[]>('/tools', { signal });
    return res.data;
  },
};

// ============================================================================
// 2. PROVISIONAL API CONTRACTS (ISOLATED)
// Subject to shared contract finalization with backend & simulator leads.
// Do not treat as final until cross-team review is approved.
// ============================================================================

export const provisionalApi = {
  /** PROVISIONAL: GET /api/v1/system/status */
  getSystemStatus: async (): Promise<SystemStatus> => {
    const res = await apiClient.get<SystemStatus>('/system/status');
    return res.data;
  },

  /** PROVISIONAL: POST /api/v1/system/kill-switch */
  setKillSwitch: async (action: 'ENGAGE' | 'DISENGAGE', reason: string) => {
    const res = await apiClient.post('/system/kill-switch', { action, reason });
    return res.data;
  },

  /** PROVISIONAL: POST /api/v1/system/mode */
  setOperatingMode: async (mode: 'ENFORCE' | 'SHADOW') => {
    const res = await apiClient.post('/system/mode', { mode });
    return res.data;
  },

  /** PROVISIONAL: GET /api/v1/dashboard/stats */
  getDashboardStats: async (): Promise<DashboardStats> => {
    const res = await apiClient.get<DashboardStats>('/dashboard/stats');
    return res.data;
  },

  /** PROVISIONAL: GET /api/v1/approvals/pending */
  getPendingApprovals: async (): Promise<{ items: PendingApprovalItem[]; total: number }> => {
    const res = await apiClient.get('/approvals/pending');
    return res.data;
  },

  /** PROVISIONAL: GET /api/v1/rules */
  getRules: async (): Promise<SecurityRule[]> => {
    const res = await apiClient.get<SecurityRule[]>('/rules');
    return res.data;
  },

  /** PROVISIONAL: POST /api/v1/rules/test */
  testRulePattern: async (pattern: string, rule_type: string, sample_input: string) => {
    const res = await apiClient.post('/rules/test', { pattern, rule_type, sample_input });
    return res.data;
  },

  /** PROVISIONAL: POST /api/v1/simulator/attack-suite/run */
  runAttackSuite: async (scenarios: number[], mode: 'ENFORCE' | 'SHADOW' | 'BOTH_COMPARISON') => {
    const res = await apiClient.post('/simulator/attack-suite/run', { scenarios, mode });
    return res.data;
  },
};

// Consolidated export combining baseline and provisional for component consumption
export const aegisApi = {
  ...aegisBaselineApi,
  ...provisionalApi,
};
