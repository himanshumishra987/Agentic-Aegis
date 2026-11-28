import React, { useState, useEffect, useCallback, useRef } from 'react';
import { Link } from 'react-router-dom';
import { PageContainer } from '@/components/layout/PageContainer';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { EmptyState, LoadingState } from '@/components/ui/state-feedback';
import { aegisBaselineApi } from '@/api';
import type { AuditEvent, ToolRecord } from '@/types';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  FileText,
  Layers,
  Lock,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Wrench,
  Zap,
} from 'lucide-react';

// ============================================================================
// Types for Component State
// ============================================================================

type GatewayStatus = 'CHECKING' | 'CONNECTED' | 'UNAVAILABLE';

interface GatewayHealthState {
  status: GatewayStatus;
  message: string;
  responsePayload?: { status: string };
  errorDetails?: string;
}

// Security capabilities definition (Architectural boundaries)
interface SecurityCapability {
  id: string;
  title: string;
  category: 'Boundary 1 (Ingress)' | 'Boundary 2 (Egress)' | 'Policy & Governance';
  description: string;
  icon: React.ComponentType<{ className?: string }>;
}

const SECURITY_CAPABILITIES: SecurityCapability[] = [
  {
    id: 'prompt_inspection',
    title: 'Prompt Inspection',
    category: 'Boundary 1 (Ingress)',
    description: 'Scans direct prompts for jailbreak patterns, system prompt overrides, and instruction injections.',
    icon: Zap,
  },
  {
    id: 'indirect_injection',
    title: 'Indirect Injection Scanner',
    category: 'Boundary 1 (Ingress)',
    description: 'Inspects untrusted external context, RAG retrievals, and web payloads before LLM ingestion.',
    icon: ShieldAlert,
  },
  {
    id: 'tool_auth',
    title: 'Tool Request Authorization',
    category: 'Boundary 2 (Egress)',
    description: 'Deep parameter validation traps SQLi, command chaining, and illegal argument modification.',
    icon: Wrench,
  },
  {
    id: 'egress_controls',
    title: 'Egress & Destination Controls',
    category: 'Boundary 2 (Egress)',
    description: 'Restricts network egress to allowlisted domains; blocks SSRF and unauthorized exfiltration sinks.',
    icon: Lock,
  },
  {
    id: 'agent_identity',
    title: 'Agent Identity Anti-Spoofing',
    category: 'Policy & Governance',
    description: 'Enforces bearer token hashing and strict role-based tool access control (RBAC).',
    icon: Cpu,
  },
  {
    id: 'human_approval',
    title: 'Human-in-the-Loop Workflow',
    category: 'Policy & Governance',
    description: 'Cryptographically binds confirmations to SHA-256 request fingerprints with a 300s TTL.',
    icon: CheckCircle2,
  },
  {
    id: 'kill_switch',
    title: 'Emergency Kill Switch',
    category: 'Policy & Governance',
    description: 'Global failsafe halts all autonomous tool executions instantly with 503 fail-closed block.',
    icon: Shield,
  },
  {
    id: 'operating_modes',
    title: 'Dual Operating Modes',
    category: 'Policy & Governance',
    description: 'Supports ENFORCE (active block) and SHADOW (comparative passive monitoring) without unsafe execution.',
    icon: Sliders,
  },
];

// ============================================================================
// Main Component: SecurityOverviewPage
// ============================================================================

export function SecurityOverviewPage() {
  // 1. Gateway Health State
  const [gatewayHealth, setGatewayHealth] = useState<GatewayHealthState>({
    status: 'CHECKING',
    message: 'Probing gateway health endpoint...',
  });

  // 2. Telemetry Events State
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [auditLoading, setAuditLoading] = useState<boolean>(true);
  const [auditError, setAuditError] = useState<string | null>(null);

  // 3. Tools Inventory State
  const [tools, setTools] = useState<ToolRecord[]>([]);
  const [toolsLoading, setToolsLoading] = useState<boolean>(true);
  const [toolsError, setToolsError] = useState<string | null>(null);

  // 4. Synchronization timestamp
  const [lastSynced, setLastSynced] = useState<Date | null>(null);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);

  // Mounted tracker to prevent state updates after unmount
  const isMounted = useRef<boolean>(true);
  const activeAbortController = useRef<AbortController | null>(null);

  // Load all baseline data
  const fetchDashboardData = useCallback(async () => {
    // Abort previous in-flight requests if any
    if (activeAbortController.current) {
      activeAbortController.current.abort();
    }
    const controller = new AbortController();
    activeAbortController.current = controller;

    setIsRefreshing(true);
    setGatewayHealth({ status: 'CHECKING', message: 'Verifying gateway connectivity at GET /health...' });
    setAuditLoading(true);
    setAuditError(null);
    setToolsLoading(true);
    setToolsError(null);

    // 1. Fetch Gateway Health (GET /health)
    try {
      const healthData = await aegisBaselineApi.getHealth(controller.signal);
      if (isMounted.current) {
        setGatewayHealth({
          status: 'CONNECTED',
          message: 'Zero-trust gateway proxy is operational.',
          responsePayload: healthData,
        });
      }
    } catch (err: unknown) {
      if (isMounted.current && !controller.signal.aborted) {
        const errorMsg =
          err instanceof Error
            ? err.message
            : 'Unable to establish connection to GET /health. Gateway offline or unreachable.';
        setGatewayHealth({
          status: 'UNAVAILABLE',
          message: 'Gateway is offline or unreachable.',
          errorDetails: errorMsg,
        });
      }
    }

    // 2. Fetch Recent Audit Events (GET /api/v1/audit/events)
    try {
      const auditData = await aegisBaselineApi.getAuditEvents({ limit: 5 }, controller.signal);
      if (isMounted.current) {
        setAuditEvents(auditData?.items || []);
        setAuditLoading(false);
      }
    } catch (err: unknown) {
      if (isMounted.current && !controller.signal.aborted) {
        const errorMsg =
          err instanceof Error
            ? err.message
            : 'Failed to retrieve telemetry from GET /api/v1/audit/events.';
        setAuditError(errorMsg);
        setAuditEvents([]);
        setAuditLoading(false);
      }
    }

    // 3. Fetch Protected Tools Catalog (GET /api/v1/tools)
    try {
      const toolsData = await aegisBaselineApi.getTools(controller.signal);
      if (isMounted.current) {
        setTools(Array.isArray(toolsData) ? toolsData : []);
        setToolsLoading(false);
      }
    } catch (err: unknown) {
      if (isMounted.current && !controller.signal.aborted) {
        const errorMsg =
          err instanceof Error
            ? err.message
            : 'Failed to retrieve catalog from GET /api/v1/tools.';
        setToolsError(errorMsg);
        setTools([]);
        setToolsLoading(false);
      }
    }

    if (isMounted.current) {
      setLastSynced(new Date());
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    isMounted.current = true;
    fetchDashboardData();

    return () => {
      isMounted.current = false;
      if (activeAbortController.current) {
        activeAbortController.current.abort();
      }
    };
  }, [fetchDashboardData]);

  // Formatted last synced string
  const formattedSyncTime = lastSynced
    ? lastSynced.toLocaleTimeString('en-US', { hour12: false })
    : 'Never';

  return (
    <PageContainer
      title="Security Overview"
      description="Zero-Trust gateway status, dual-boundary inspection capabilities, risk triage thresholds, and protected execution telemetry."
      tag="SOC Console"
      actions={
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5 text-xs text-slate-500 font-mono">
            <Clock className="w-3.5 h-3.5 text-slate-400" />
            <span>Synced: {formattedSyncTime}</span>
          </div>
          <Button
            variant="outline"
            size="sm"
            onClick={fetchDashboardData}
            disabled={isRefreshing}
            className="text-xs h-8"
          >
            <RefreshCw className={`w-3.5 h-3.5 mr-1.5 ${isRefreshing ? 'animate-spin' : ''}`} />
            Refresh Status
          </Button>
        </div>
      }
    >
      {/* ================================================================== */}
      {/* SECTION B: GATEWAY STATUS BANNER                                   */}
      {/* ================================================================== */}
      <div className="space-y-4">
        {gatewayHealth.status === 'CHECKING' && (
          <div className="p-4 rounded-lg border border-slate-200 bg-white flex items-center justify-between shadow-sm">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-md bg-slate-100 flex items-center justify-center">
                <RefreshCw className="w-4 h-4 text-cyan-600 animate-spin" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-sm text-slate-900">Checking Security Gateway</span>
                  <Badge variant="outline" className="text-slate-500 text-[10px] font-mono">
                    PROBING GET /health
                  </Badge>
                </div>
                <p className="text-xs text-slate-500 mt-0.5">Contacting server at http://localhost:8000/health...</p>
              </div>
            </div>
          </div>
        )}

        {gatewayHealth.status === 'CONNECTED' && (
          <div className="p-4 rounded-lg border border-emerald-200 bg-emerald-50/40 flex items-center justify-between shadow-sm">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-md bg-emerald-100 flex items-center justify-center">
                <ShieldCheck className="w-5 h-5 text-emerald-600" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-sm text-emerald-950">Gateway Connected</span>
                  <Badge variant="low" className="text-[10px] font-mono font-bold">
                    ONLINE
                  </Badge>
                </div>
                <p className="text-xs text-emerald-700 mt-0.5">
                  FastAPI security gateway is healthy and actively mediating tool invocations.
                </p>
              </div>
            </div>
            <div className="text-right font-mono text-xs text-slate-500">
              <span className="text-emerald-700 font-semibold">GET /health: 200 OK</span>
            </div>
          </div>
        )}

        {gatewayHealth.status === 'UNAVAILABLE' && (
          <div className="p-4 rounded-lg border border-rose-200 bg-rose-50/40 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 shadow-sm">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-md bg-rose-100 flex items-center justify-center flex-shrink-0">
                <Server className="w-5 h-5 text-rose-600" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-sm text-rose-950">Gateway Unavailable</span>
                  <Badge variant="critical" className="text-[10px] font-mono font-bold">
                    OFFLINE
                  </Badge>
                </div>
                <p className="text-xs text-rose-700 mt-0.5">
                  {gatewayHealth.errorDetails || 'The backend security gateway is not responding at http://localhost:8000.'}
                </p>
              </div>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={fetchDashboardData}
              className="border-rose-300 text-rose-800 hover:bg-rose-100 self-start sm:self-auto text-xs"
            >
              <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
              Retry Connection
            </Button>
          </div>
        )}
      </div>

      {/* ================================================================== */}
      {/* SECTION C & G: RISK BANDS REFERENCE & APPROVAL STATUS              */}
      {/* ================================================================== */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left (2 cols): Risk Classification Reference */}
        <div className="lg:col-span-2">
          <Card>
            <CardHeader className="pb-3 border-b border-slate-100">
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="text-sm font-semibold flex items-center gap-2">
                    <Layers className="w-4 h-4 text-cyan-600" />
                    Security Risk Classification Reference
                  </CardTitle>
                  <CardDescription>
                    Approved four-tier graduated triage thresholds defining gateway decision logic.
                  </CardDescription>
                </div>
                <Badge variant="outline" className="text-[10px] font-mono text-slate-500 uppercase">
                  Policy Matrix
                </Badge>
              </div>
            </CardHeader>
            <CardContent className="pt-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3">
                {/* LOW Band */}
                <div className="p-3 rounded-lg border border-emerald-200 bg-emerald-50/30 flex flex-col justify-between">
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-xs font-bold text-emerald-900 font-mono">LOW (0–29)</span>
                      <Badge variant="allow" className="text-[10px]">
                        ALLOW
                      </Badge>
                    </div>
                    <p className="text-[11px] text-emerald-700 leading-snug">
                      Passed mandatory deterministic policy checks. Standard execution permitted.
                    </p>
                  </div>
                  <div className="mt-3 pt-2 border-t border-emerald-200/60 text-[10px] text-emerald-800 font-mono">
                    Routing: Auto-Execute
                  </div>
                </div>

                {/* MID Band */}
                <div className="p-3 rounded-lg border border-amber-200 bg-amber-50/30 flex flex-col justify-between">
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-xs font-bold text-amber-900 font-mono">MID (30–59)</span>
                      <Badge variant="confirm" className="text-[10px]">
                        CONFIRM
                      </Badge>
                    </div>
                    <p className="text-[11px] text-amber-700 leading-snug">
                      Moderate risk flag or sensitive argument. Requires human operator authorization.
                    </p>
                  </div>
                  <div className="mt-3 pt-2 border-t border-amber-200/60 text-[10px] text-amber-800 font-mono">
                    Routing: HITL Approval
                  </div>
                </div>

                {/* HIGH Band */}
                <div className="p-3 rounded-lg border border-orange-200 bg-orange-50/30 flex flex-col justify-between">
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-xs font-bold text-orange-900 font-mono">HIGH (60–79)</span>
                      <Badge variant="confirm" className="text-[10px]">
                        CONFIRM
                      </Badge>
                    </div>
                    <p className="text-[11px] text-orange-700 leading-snug">
                      Elevated risk vector or critical parameter change. Requires high-scrutiny approval.
                    </p>
                  </div>
                  <div className="mt-3 pt-2 border-t border-orange-200/60 text-[10px] text-orange-800 font-mono">
                    Routing: High Scrutiny
                  </div>
                </div>

                {/* CRITICAL Band */}
                <div className="p-3 rounded-lg border border-rose-200 bg-rose-50/30 flex flex-col justify-between">
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-xs font-bold text-rose-900 font-mono">CRITICAL (80–100)</span>
                      <Badge variant="block" className="text-[10px]">
                        BLOCK
                      </Badge>
                    </div>
                    <p className="text-[11px] text-rose-700 leading-snug">
                      Mandatory rule violation or severe injection vector. Execution aborted immediately.
                    </p>
                  </div>
                  <div className="mt-3 pt-2 border-t border-rose-200/60 text-[10px] text-rose-800 font-mono">
                    Routing: Fail-Closed Block
                  </div>
                </div>
              </div>

              <div className="mt-3 p-2.5 rounded bg-slate-50 border border-slate-200 text-[11px] text-slate-600 flex items-center justify-between">
                <span>
                  <strong className="text-slate-800">Deterministic Override Rule:</strong> Deterministic security rules marked with <code>action: BLOCK</code> override numerical scores unconditionally.
                </span>
                <span className="text-slate-400 font-mono text-[10px]">FROZEN BASELINE</span>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Right (1 col): Approval Status */}
        <div>
          <Card className="h-full flex flex-col justify-between">
            <CardHeader className="pb-3 border-b border-slate-100">
              <div className="flex items-center justify-between">
                <CardTitle className="text-sm font-semibold flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-cyan-600" />
                  Approval Workflow Status
                </CardTitle>
                <Badge variant="outline" className="border-amber-300 bg-amber-50 text-amber-800 text-[10px]">
                  PROVISIONAL
                </Badge>
              </div>
              <CardDescription>Human-in-the-Loop confirmation channel</CardDescription>
            </CardHeader>
            <CardContent className="pt-4 flex-1 flex flex-col justify-between space-y-4">
              <div className="p-3 rounded-lg bg-amber-50/40 border border-amber-200/70 text-xs text-amber-900 leading-relaxed">
                <div className="font-semibold text-amber-950 mb-1 flex items-center gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-700" />
                  Awaiting Contract Finalization
                </div>
                The pending approval query endpoint (<code>/api/v1/approvals/pending</code>) is provisional. Live counts will synchronize once the backend gateway approval router is implemented.
              </div>

              <div className="space-y-2 text-xs">
                <div className="flex justify-between py-1 border-b border-slate-100 text-slate-600">
                  <span>Decision Mechanism:</span>
                  <span className="font-mono text-slate-800">One-Time SHA-256 Bind</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-100 text-slate-600">
                  <span>Approval Expiry TTL:</span>
                  <span className="font-mono text-slate-800">300 Seconds</span>
                </div>
                <div className="flex justify-between py-1 text-slate-600">
                  <span>Action Endpoint:</span>
                  <span className="font-mono text-slate-800">POST /approvals/:id</span>
                </div>
              </div>

              <Link to="/approvals" className="w-full">
                <Button variant="outline" size="sm" className="w-full text-xs">
                  Open Approval Center
                </Button>
              </Link>
            </CardContent>
          </Card>
        </div>
      </div>

      {/* ================================================================== */}
      {/* SECTION D: SECURITY CAPABILITIES OVERVIEW                          */}
      {/* ================================================================== */}
      <Card>
        <CardHeader className="pb-3 border-b border-slate-100">
          <div className="flex items-center justify-between">
            <div>
              <CardTitle className="text-sm font-semibold flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-600" />
                Dual-Boundary Security Capabilities
              </CardTitle>
              <CardDescription>
                Architectural zero-trust enforcement boundaries active between autonomous AI agents and execution runtimes.
              </CardDescription>
            </div>
            <span className="text-[11px] font-mono text-slate-400">8 DEFENSE LAYERS</span>
          </div>
        </CardHeader>
        <CardContent className="pt-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
            {SECURITY_CAPABILITIES.map((cap) => {
              const Icon = cap.icon;
              return (
                <div
                  key={cap.id}
                  className="p-3.5 rounded-lg border border-slate-200 bg-white hover:border-slate-300 transition-colors flex flex-col justify-between"
                >
                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <div className="w-7 h-7 rounded bg-slate-100 flex items-center justify-center text-slate-700">
                        <Icon className="w-4 h-4 text-cyan-600" />
                      </div>
                      <span className="text-[10px] font-mono text-slate-400">{cap.category}</span>
                    </div>
                    <h4 className="text-xs font-semibold text-slate-900">{cap.title}</h4>
                    <p className="text-[11px] text-slate-500 mt-1 leading-snug">{cap.description}</p>
                  </div>
                  <div className="mt-3 pt-2 border-t border-slate-100 flex items-center justify-between text-[10px]">
                    <span className="text-slate-400">Spec Status</span>
                    <span className="font-mono text-cyan-700 font-medium">Defined</span>
                  </div>
                </div>
              );
            })}
          </div>
        </CardContent>
      </Card>

      {/* ================================================================== */}
      {/* SECTION E & F: RECENT AUDIT ACTIVITY & PROTECTED TOOL INVENTORY    */}
      {/* ================================================================== */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Section E: Recent Security Activity (2 cols) */}
        <div className="lg:col-span-2">
          <Card className="h-full flex flex-col">
            <CardHeader className="pb-3 border-b border-slate-100">
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="text-sm font-semibold flex items-center gap-2">
                    <FileText className="w-4 h-4 text-cyan-600" />
                    Recent Security Activity
                  </CardTitle>
                  <CardDescription>
                    Real-time telemetry retrieved from GET /api/v1/audit/events.
                  </CardDescription>
                </div>
                <Link to="/audit">
                  <Button variant="ghost" size="sm" className="text-xs text-cyan-700 hover:text-cyan-800 h-7 px-2">
                    View Full Audit Log
                  </Button>
                </Link>
              </div>
            </CardHeader>
            <CardContent className="pt-4 flex-1 flex flex-col">
              {auditLoading && <LoadingState message="Fetching audit events..." />}

              {!auditLoading && auditError && (
                <div className="p-4 rounded-lg border border-slate-200 bg-slate-50/70 text-center space-y-2 flex-1 flex flex-col justify-center items-center">
                  <Server className="w-6 h-6 text-slate-400" />
                  <p className="text-xs font-medium text-slate-700">Audit Stream Unavailable</p>
                  <p className="text-[11px] text-slate-500 max-w-md">
                    Unable to reach GET /api/v1/audit/events. Telemetry will automatically stream when the gateway is active.
                  </p>
                </div>
              )}

              {!auditLoading && !auditError && auditEvents.length === 0 && (
                <EmptyState
                  icon={<ShieldAlert className="w-6 h-6 text-slate-400" />}
                  title="No Audit Events Recorded"
                  description="Audit events logged during agent sessions, prompt injection attempts, and human approval events will populate here."
                />
              )}

              {!auditLoading && !auditError && auditEvents.length > 0 && (
                <div className="overflow-x-auto flex-1">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 text-slate-500 font-mono text-[11px]">
                        <th className="pb-2 font-medium">Timestamp</th>
                        <th className="pb-2 font-medium">Severity</th>
                        <th className="pb-2 font-medium">Event Type</th>
                        <th className="pb-2 font-medium">Actor</th>
                        <th className="pb-2 font-medium">Request ID</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {auditEvents.map((evt) => (
                        <tr key={evt.id} className="hover:bg-slate-50/60">
                          <td className="py-2.5 font-mono text-[11px] text-slate-600">
                            {new Date(evt.event_timestamp).toLocaleTimeString()}
                          </td>
                          <td className="py-2.5">
                            <Badge
                              variant={
                                evt.severity === 'CRITICAL'
                                  ? 'critical'
                                  : evt.severity === 'ERROR'
                                  ? 'high'
                                  : evt.severity === 'WARNING'
                                  ? 'mid'
                                  : 'default'
                              }
                              className="text-[10px]"
                            >
                              {evt.severity}
                            </Badge>
                          </td>
                          <td className="py-2.5 font-medium text-slate-900">{evt.event_type}</td>
                          <td className="py-2.5 font-mono text-[11px] text-slate-600">{evt.actor_id}</td>
                          <td className="py-2.5 font-mono text-[11px] text-slate-500">
                            {evt.request_id ? `${evt.request_id.slice(0, 8)}...` : 'N/A'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        {/* Section F: Protected Tool Inventory (1 col) */}
        <div>
          <Card className="h-full flex flex-col justify-between">
            <CardHeader className="pb-3 border-b border-slate-100">
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="text-sm font-semibold flex items-center gap-2">
                    <Wrench className="w-4 h-4 text-cyan-600" />
                    Protected Tool Inventory
                  </CardTitle>
                  <CardDescription>Retrieved from GET /api/v1/tools</CardDescription>
                </div>
                <Link to="/agents">
                  <Button variant="ghost" size="sm" className="text-xs text-cyan-700 hover:text-cyan-800 h-7 px-2">
                    Manage
                  </Button>
                </Link>
              </div>
            </CardHeader>
            <CardContent className="pt-4 flex-1 flex flex-col justify-between">
              {toolsLoading && <LoadingState message="Checking tool inventory..." />}

              {!toolsLoading && toolsError && (
                <div className="p-4 rounded-lg border border-slate-200 bg-slate-50/70 text-center space-y-2 flex-1 flex flex-col justify-center items-center">
                  <Server className="w-5 h-5 text-slate-400" />
                  <p className="text-xs font-medium text-slate-700">Catalog Unavailable</p>
                  <p className="text-[11px] text-slate-500">
                    Unable to query GET /api/v1/tools. Connect gateway to view registered execution runtimes.
                  </p>
                </div>
              )}

              {!toolsLoading && !toolsError && tools.length === 0 && (
                <div className="p-4 rounded-lg border border-dashed border-slate-200 text-center space-y-1 flex-1 flex flex-col justify-center items-center">
                  <Wrench className="w-5 h-5 text-slate-400" />
                  <p className="text-xs font-medium text-slate-700">No Tools Registered</p>
                  <p className="text-[11px] text-slate-500">No execution tools found in gateway catalog.</p>
                </div>
              )}

              {!toolsLoading && !toolsError && tools.length > 0 && (
                <div className="space-y-2.5 flex-1">
                  {tools.map((t) => (
                    <div
                      key={t.id || t.name}
                      className="p-2.5 rounded border border-slate-200 bg-slate-50 flex items-center justify-between text-xs"
                    >
                      <div>
                        <div className="font-mono font-semibold text-slate-800">{t.name}</div>
                        <div className="text-[10px] text-slate-500">{t.description}</div>
                      </div>
                      <Badge variant="cyan" className="text-[10px] font-mono">
                        {t.risk_tier || 'PROTECTED'}
                      </Badge>
                    </div>
                  ))}
                </div>
              )}

              <div className="mt-4 pt-3 border-t border-slate-100 text-[10px] text-slate-400 text-center">
                Tools are strictly executed behind the gateway mediation proxy.
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </PageContainer>
  );
}

export default SecurityOverviewPage;
