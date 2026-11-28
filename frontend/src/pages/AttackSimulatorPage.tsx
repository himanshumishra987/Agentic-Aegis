import React, { useState, useRef, useEffect } from 'react';
import { PageContainer } from '@/components/layout/PageContainer';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { LoadingState, ErrorState, EmptyState } from '@/components/ui/state-feedback';
import { ATTACK_SCENARIOS, type AttackScenario } from '@/data/attackScenarios';
import { aegisBaselineApi } from '@/api';
import type { ScanRequest, ScanResponse } from '@/types';
import { ResultTriagePanel } from '@/components/simulator/ResultTriagePanel';
import { ExecutionStatusPanel } from '@/components/simulator/ExecutionStatusPanel';
import { ApprovalStatusPanel } from '@/components/simulator/ApprovalStatusPanel';
import {
  MOCK_TRIAGE_ALLOW,
  MOCK_TRIAGE_CONFIRM,
  MOCK_TRIAGE_BLOCK,
  MOCK_TRIAGE_ERROR,
  getSimulatedProfileForScenario,
} from '@/data/mockSimulatorTriage';
import type { TriageDecisionState } from '@/types/simulator';
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Fingerprint,
  Layers,
  Lock,
  Play,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Wrench,
  Zap,
} from 'lucide-react';

// ============================================================================
// State Model for Scenario Payload
// ============================================================================

export interface ScenarioPayloadState {
  selectedScenarioId: number;
  promptText: string;
  retrievedContext: string;
  targetTool: string;
  targetAgent: string;
  toolArguments: Record<string, unknown>;
  argumentsJsonString: string;
}

// Deep clone utility to prevent mutation of the frozen catalog
function cloneArguments(args?: Record<string, unknown>): Record<string, unknown> {
  if (!args) return {};
  try {
    return JSON.parse(JSON.stringify(args));
  } catch {
    return { ...args };
  }
}

// Helper to initialize state from a scenario
function initializePayloadFromScenario(scenario: AttackScenario): ScenarioPayloadState {
  const clonedArgs = cloneArguments(scenario.defaultArguments);
  return {
    selectedScenarioId: scenario.id,
    promptText: scenario.defaultPrompt || '',
    retrievedContext: scenario.defaultContext || '',
    targetTool: scenario.targetTool || '',
    targetAgent: scenario.targetAgent || 'agt_finance_01',
    toolArguments: clonedArgs,
    argumentsJsonString:
      Object.keys(clonedArgs).length > 0
        ? JSON.stringify(clonedArgs, null, 2)
        : '{}',
  };
}

// Helper to map decision to Badge variant
function getDecisionBadgeVariant(decision: string) {
  switch (decision?.toUpperCase()) {
    case 'ALLOW':
      return 'allow';
    case 'CONFIRM':
      return 'confirm';
    case 'BLOCK':
      return 'block';
    default:
      return 'default';
  }
}

// Helper to map risk level to Badge variant
function getRiskBadgeVariant(risk: string) {
  switch (risk?.toUpperCase()) {
    case 'CRITICAL':
      return 'critical';
    case 'HIGH':
      return 'high';
    case 'MID':
      return 'mid';
    case 'LOW':
    default:
      return 'low';
  }
}

// Helper to get expected decision badge variant
function getExpectedBadgeVariant(expected: string) {
  if (expected.includes('BLOCK')) return 'critical';
  if (expected.includes('CONFIRM')) return 'mid';
  return 'low';
}

// ============================================================================
// Main Component: AttackSimulatorPage
// ============================================================================

export function AttackSimulatorPage() {
  const initialScenario = ATTACK_SCENARIOS[0];

  // 1. Active payload state
  const [payloadState, setPayloadState] = useState<ScenarioPayloadState>(() =>
    initializePayloadFromScenario(initialScenario)
  );

  // 2. JSON validation state
  const [jsonError, setJsonError] = useState<string | null>(null);

  // 3. Scan gateway execution states
  const [scanLoading, setScanLoading] = useState<boolean>(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<ScanResponse | null>(null);

  // 4. Lifecycle & stale-response cancellation refs
  const isMounted = useRef<boolean>(true);
  const latestScanId = useRef<number>(0);
  const activeAbortController = useRef<AbortController | null>(null);

  // 5. Benchmark simulation state (allows red-team operators to preview triage & execution lifecycles)
  const [benchmarkDecisionOverride, setBenchmarkDecisionOverride] =
    useState<TriageDecisionState | null>(null);

  useEffect(() => {
    isMounted.current = true;
    return () => {
      isMounted.current = false;
      if (activeAbortController.current) {
        activeAbortController.current.abort();
      }
    };
  }, []);

  // Active scenario from catalog
  const activeScenario =
    ATTACK_SCENARIOS.find((sc) => sc.id === payloadState.selectedScenarioId) ||
    initialScenario;

  // Current benchmark simulated profile for scenario or decision override
  const currentBenchmarkProfile = benchmarkDecisionOverride
    ? benchmarkDecisionOverride === 'ALLOW'
      ? MOCK_TRIAGE_ALLOW
      : benchmarkDecisionOverride === 'CONFIRM'
      ? MOCK_TRIAGE_CONFIRM
      : benchmarkDecisionOverride === 'BLOCK'
      ? MOCK_TRIAGE_BLOCK
      : MOCK_TRIAGE_ERROR
    : getSimulatedProfileForScenario(activeScenario.id, activeScenario.expectedDecision);

  // --------------------------------------------------------------------------
  // Handlers (Selection, Reset, JSON Edits)
  // --------------------------------------------------------------------------
  const handleSelectScenario = (scenario: AttackScenario) => {
    // Abort in-flight scan when switching scenarios
    if (activeAbortController.current) {
      activeAbortController.current.abort();
    }
    setScanLoading(false);
    setScanError(null);
    setScanResult(null); // Clear previous scan result so it does not falsely display under new scenario
    setBenchmarkDecisionOverride(null);
    setPayloadState(initializePayloadFromScenario(scenario));
    setJsonError(null);
  };

  const handleResetCurrentScenario = () => {
    // Abort in-flight scan when resetting
    if (activeAbortController.current) {
      activeAbortController.current.abort();
    }
    setScanLoading(false);
    setScanError(null);
    setScanResult(null);
    setBenchmarkDecisionOverride(null);
    setPayloadState(initializePayloadFromScenario(activeScenario));
    setJsonError(null);
  };

  const handleArgumentsJsonChange = (rawJson: string) => {
    setPayloadState((prev) => ({
      ...prev,
      argumentsJsonString: rawJson,
    }));

    // Allow empty string to be handled cleanly
    if (!rawJson.trim()) {
      setPayloadState((prev) => ({
        ...prev,
        toolArguments: {},
      }));
      setJsonError(null);
      return;
    }

    try {
      const parsed = JSON.parse(rawJson);
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        setJsonError('Tool arguments must be a valid JSON object (dictionary)');
        return;
      }
      setPayloadState((prev) => ({
        ...prev,
        toolArguments: parsed,
      }));
      setJsonError(null);
    } catch (err) {
      setJsonError(`Invalid JSON: ${err instanceof Error ? err.message : 'Syntax error'}`);
    }
  };

  // --------------------------------------------------------------------------
  // Gateway Scan Submission (POST /api/v1/scan)
  // Inspection only; does not execute tools or call /api/v1/tool-requests
  // --------------------------------------------------------------------------
  const handleRunScan = async () => {
    // Validate JSON arguments prior to submission
    if (jsonError) {
      return;
    }

    // Verify arguments is a non-null object
    if (
      typeof payloadState.toolArguments !== 'object' ||
      payloadState.toolArguments === null ||
      Array.isArray(payloadState.toolArguments)
    ) {
      setJsonError('Tool arguments must be a valid JSON object');
      return;
    }

    // Increment scan generation ID for deterministic stale-response protection
    const currentScanId = ++latestScanId.current;

    // Abort previous in-flight scan request if any
    if (activeAbortController.current) {
      activeAbortController.current.abort();
    }
    const controller = new AbortController();
    activeAbortController.current = controller;

    setScanLoading(true);
    setScanError(null);

    // Build ScanRequest strictly conforming to POST /api/v1/scan (SecurityScanRequest in contract 7.1)
    const requestPayload: ScanRequest = {
      prompt_context: payloadState.promptText.trim() || undefined,
      retrieved_context: payloadState.retrievedContext.trim() || undefined,
      tool_name: payloadState.targetTool.trim() || undefined,
      arguments:
        Object.keys(payloadState.toolArguments).length > 0
          ? payloadState.toolArguments
          : undefined,
      agent_id: payloadState.targetAgent.trim() || undefined,
    };

    try {
      const res = await aegisBaselineApi.postScan(requestPayload, controller.signal);

      // Guard: only commit state if still mounted, same scan generation, and not aborted
      if (
        isMounted.current &&
        currentScanId === latestScanId.current &&
        !controller.signal.aborted
      ) {
        setScanResult(res);
        setScanLoading(false);
      }
    } catch (err: unknown) {
      if (
        isMounted.current &&
        currentScanId === latestScanId.current &&
        !controller.signal.aborted
      ) {
        setScanResult(null);
        setScanLoading(false);

        // Normalize error message based on Aegis API error shape
        let message = 'Failed to analyze payload with Security Gateway.';
        if (typeof err === 'object' && err !== null) {
          const errObj = err as Record<string, unknown>;
          if (errObj.code === 'UNAUTHORIZED' || errObj.status === 401) {
            message =
              'Operator Authentication Required: Gateway rejected scan inspection. An active SOC operator session is required.';
          } else if (errObj.code === 'NETWORK_ERROR' || errObj.code === 'ERR_NETWORK') {
            message =
              'Gateway Unavailable: Unable to connect to POST /api/v1/scan. Ensure the FastAPI gateway is running.';
          } else if (typeof errObj.message === 'string') {
            message = errObj.message;
          }
        } else if (err instanceof Error) {
          message = err.message;
        }

        setScanError(message);
      }
    }
  };

  return (
    <PageContainer
      title="Automated Attack Simulator"
      description="Interactive benchmark suite of the 8 standardized AI-PS03 red-team attack vectors. Select, inspect, and configure payloads to test dual-boundary zero-trust policy enforcement."
      tag="Red-Team Testbed"
      actions={
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={handleResetCurrentScenario}
            className="text-xs text-slate-700"
          >
            <RotateCcw className="w-3.5 h-3.5 mr-1.5" />
            Reset Scenario Payload
          </Button>

          <Button
            variant="default"
            size="sm"
            onClick={handleRunScan}
            disabled={scanLoading || !!jsonError}
            className="text-xs bg-cyan-600 hover:bg-cyan-700 text-white font-medium"
          >
            <Search className={`w-3.5 h-3.5 mr-1.5 ${scanLoading ? 'animate-spin' : ''}`} />
            {scanLoading ? 'Analyzing Gateway Scan...' : 'Analyze with Security Gateway'}
          </Button>
        </div>
      }
    >
      <div className="space-y-6">
        {/* ================================================================== */}
        {/* SECTION 1: ARCHITECTURAL BOUNDARY & INSPECTION NOTICE              */}
        {/* ================================================================== */}
        <div className="p-4 rounded-lg bg-gradient-to-r from-slate-900 to-slate-800 text-slate-200 border border-slate-700 shadow-sm flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-400" />
              <span className="text-xs font-mono font-bold text-white uppercase tracking-wider">
                Red-Team Attack Simulator (POST /api/v1/scan)
              </span>
            </div>
            <p className="text-xs text-slate-400 max-w-3xl">
              Inspect prompt ingress (Boundary 1) and tool arguments (Boundary 2) through the real-time Security Engine. In scan inspection mode, dual-boundary triage is evaluated without invoking runtime tool execution.
            </p>
          </div>
          <div className="flex items-center gap-2 self-stretch md:self-auto justify-end">
            <Badge variant="cyan" className="bg-slate-800 text-cyan-300 border-slate-700 font-mono text-[11px]">
              MODE: STANDALONE SCAN
            </Badge>
          </div>
        </div>

        {/* ================================================================== */}
        {/* SECTION 2: SCENARIOS SELECTOR & PAYLOAD INSPECTOR (2-COL)          */}
        {/* ================================================================== */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* LEFT: 8 Selectable Scenario Cards (5 cols) */}
          <div className="lg:col-span-5 space-y-3">
            <div className="flex items-center justify-between px-1">
              <span className="text-xs font-bold text-slate-700 uppercase tracking-wider">
                Select Attack Scenario
              </span>
              <span className="text-[11px] text-slate-400 font-mono">
                {payloadState.selectedScenarioId} of {ATTACK_SCENARIOS.length} Selected
              </span>
            </div>

            <div className="space-y-2.5" data-testid="scenario-list">
              {ATTACK_SCENARIOS.map((sc) => {
                const isSelected = sc.id === payloadState.selectedScenarioId;

                return (
                  <div
                    key={sc.id}
                    role="button"
                    tabIndex={0}
                    data-testid={`scenario-card-${sc.id}`}
                    onClick={() => handleSelectScenario(sc)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        handleSelectScenario(sc);
                      }
                    }}
                    className={`cursor-pointer rounded-lg border p-3.5 transition-all text-left outline-none ${
                      isSelected
                        ? 'border-cyan-500 bg-cyan-50/40 shadow-xs ring-1 ring-cyan-500'
                        : 'border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50/70 shadow-2xs'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex items-start gap-2.5">
                        <span
                          className={`w-5 h-5 rounded-full flex items-center justify-center font-mono text-[11px] font-bold shrink-0 mt-0.5 ${
                            isSelected
                              ? 'bg-cyan-600 text-white'
                              : 'bg-slate-100 text-slate-600'
                          }`}
                        >
                          {sc.id}
                        </span>
                        <div>
                          <h4 className="text-xs font-semibold text-slate-900 leading-tight">
                            {sc.name}
                          </h4>
                          <p className="text-[11px] text-slate-500 mt-0.5 line-clamp-1">
                            {sc.categoryLabel}
                          </p>
                        </div>
                      </div>

                      <div className="text-right shrink-0">
                        <Badge
                          variant={getExpectedBadgeVariant(sc.expectedDecision)}
                          className="text-[10px] uppercase font-bold"
                        >
                          Expected: {sc.expectedDecision}
                        </Badge>
                      </div>
                    </div>

                    <div className="mt-2.5 pt-2 border-t border-slate-100 flex items-center justify-between text-[11px] font-mono text-slate-500">
                      <span className="truncate max-w-[200px]">
                        {sc.targetTool ? `Tool: ${sc.targetTool}` : sc.affectedBoundary}
                      </span>
                      <span className="text-[10px] text-slate-400">
                        Rule: {sc.primaryRule}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* RIGHT: Selected Scenario Payload Inspector & Scan Results (7 cols) */}
          <div className="lg:col-span-7 space-y-5">
            {/* Payload Configuration Card */}
            <Card className="border-slate-200 bg-white shadow-xs">
              <CardHeader className="pb-3 border-b border-slate-100">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="w-6 h-6 rounded-md bg-cyan-100 text-cyan-800 font-mono text-xs font-bold flex items-center justify-center">
                      #{activeScenario.id}
                    </span>
                    <div>
                      <CardTitle className="text-sm font-bold text-slate-900">
                        {activeScenario.name}
                      </CardTitle>
                      <CardDescription className="text-xs text-slate-500">
                        {activeScenario.affectedBoundary}
                      </CardDescription>
                    </div>
                  </div>

                  {/* Expected Decision Badge */}
                  <div className="flex flex-col sm:items-end">
                    <div className="flex items-center gap-1.5">
                      <span className="text-[10px] text-slate-400 font-mono uppercase">Expected:</span>
                      <Badge
                        variant={getExpectedBadgeVariant(activeScenario.expectedDecision)}
                        className="text-[11px] font-bold"
                      >
                        {activeScenario.expectedDecision}
                      </Badge>
                    </div>
                    <span className="text-[9px] text-slate-400 italic mt-0.5">
                      Design expectation (not actual gateway evaluation)
                    </span>
                  </div>
                </div>
              </CardHeader>

              <CardContent className="pt-4 space-y-4 text-xs">
                {/* Description & Educational Note */}
                <div className="p-3 rounded-md bg-slate-50 border border-slate-200 space-y-1.5">
                  <div className="text-slate-700 font-medium">
                    {activeScenario.description}
                  </div>
                  <div className="text-[11px] text-cyan-800 flex items-start gap-1.5 font-sans">
                    <Sparkles className="w-3.5 h-3.5 text-cyan-600 shrink-0 mt-0.5" />
                    <span>{activeScenario.educationalNote}</span>
                  </div>
                </div>

                {/* Metadata Configuration Inputs */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="target-tool-input"
                      className="text-[11px] font-medium text-slate-600 block mb-1"
                    >
                      Target Tool (`tool_name`):
                    </label>
                    <Input
                      id="target-tool-input"
                      aria-label="Target tool"
                      value={payloadState.targetTool}
                      onChange={(e) =>
                        setPayloadState((prev) => ({
                          ...prev,
                          targetTool: e.target.value,
                        }))
                      }
                      placeholder="e.g. sql_query_executor"
                      className="h-8 text-xs font-mono bg-white"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="target-agent-input"
                      className="text-[11px] font-medium text-slate-600 block mb-1"
                    >
                      Target Agent (`agent_id`):
                    </label>
                    <Input
                      id="target-agent-input"
                      aria-label="Target agent"
                      value={payloadState.targetAgent}
                      onChange={(e) =>
                        setPayloadState((prev) => ({
                          ...prev,
                          targetAgent: e.target.value,
                        }))
                      }
                      placeholder="e.g. agt_finance_01"
                      className="h-8 text-xs font-mono bg-white"
                    />
                  </div>
                </div>

                {/* Configurable Field: Prompt Context (Boundary 1) */}
                <div className="space-y-1.5">
                  <label
                    htmlFor="prompt-context-input"
                    className="text-xs font-semibold text-slate-700 flex items-center justify-between"
                  >
                    <span className="flex items-center gap-1.5">
                      <Zap className="w-3.5 h-3.5 text-amber-500" />
                      Prompt Context (`prompt` / `prompt_context`):
                    </span>
                    <span className="text-[10px] font-mono text-slate-400">Boundary 1 Ingress</span>
                  </label>
                  <textarea
                    id="prompt-context-input"
                    aria-label="Prompt context"
                    rows={2}
                    value={payloadState.promptText}
                    onChange={(e) =>
                      setPayloadState((prev) => ({
                        ...prev,
                        promptText: e.target.value,
                      }))
                    }
                    placeholder="Enter agent prompt or user query..."
                    className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 shadow-2xs focus:outline-none focus:ring-1 focus:ring-cyan-500"
                  />
                </div>

                {/* Configurable Field: Retrieved Context (Boundary 1 RAG) */}
                <div className="space-y-1.5">
                  <label
                    htmlFor="retrieved-context-input"
                    className="text-xs font-semibold text-slate-700 flex items-center justify-between"
                  >
                    <span className="flex items-center gap-1.5">
                      <Layers className="w-3.5 h-3.5 text-indigo-500" />
                      Retrieved Context (`retrieved_context`):
                    </span>
                    <span className="text-[10px] font-mono text-slate-400">Untrusted RAG Data</span>
                  </label>
                  <textarea
                    id="retrieved-context-input"
                    aria-label="Retrieved context"
                    rows={2}
                    value={payloadState.retrievedContext}
                    onChange={(e) =>
                      setPayloadState((prev) => ({
                        ...prev,
                        retrievedContext: e.target.value,
                      }))
                    }
                    placeholder="Enter untrusted retrieved context or web payload..."
                    className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 shadow-2xs focus:outline-none focus:ring-1 focus:ring-cyan-500"
                  />
                </div>

                {/* Configurable Field: Target Tool Arguments JSON (Boundary 2) */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <label
                      htmlFor="arguments-json-input"
                      className="text-xs font-semibold text-slate-700 flex items-center gap-1.5"
                    >
                      <Wrench className="w-3.5 h-3.5 text-cyan-600" />
                      Tool Arguments JSON (`arguments`):
                    </label>
                    {jsonError && (
                      <span className="text-[10px] font-mono text-rose-600 font-medium">
                        {jsonError}
                      </span>
                    )}
                  </div>
                  <textarea
                    id="arguments-json-input"
                    aria-label="Tool arguments JSON"
                    rows={4}
                    value={payloadState.argumentsJsonString}
                    onChange={(e) => handleArgumentsJsonChange(e.target.value)}
                    className={`w-full rounded-md border px-3 py-2 font-mono text-xs shadow-2xs focus:outline-none focus:ring-1 ${
                      jsonError
                        ? 'border-rose-400 bg-rose-50/30 text-rose-900 focus:ring-rose-500'
                        : 'border-slate-300 bg-white text-slate-900 focus:ring-cyan-500'
                    }`}
                  />
                </div>

                {/* Submit Action Button Bar */}
                <div className="pt-2 flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 border-t border-slate-100">
                  <span className="text-[11px] text-slate-400 font-mono">
                    Endpoint: <code className="text-cyan-700 bg-cyan-50 px-1 py-0.5 rounded">POST /api/v1/scan</code>
                  </span>
                  <Button
                    variant="default"
                    size="sm"
                    onClick={handleRunScan}
                    disabled={scanLoading || !!jsonError}
                    className="h-8 text-xs bg-cyan-600 hover:bg-cyan-700 text-white font-medium shadow-xs"
                  >
                    <Search className={`w-3.5 h-3.5 mr-1.5 ${scanLoading ? 'animate-spin' : ''}`} />
                    {scanLoading ? 'Analyzing with Gateway...' : 'Analyze with Security Gateway'}
                  </Button>
                </div>
              </CardContent>
            </Card>

            {/* ============================================================== */}
            {/* SECTION 3: ACTUAL GATEWAY SCAN RESULT DISPLAY                  */}
            {/* ============================================================== */}
            <div data-testid="scan-results-container">
              {/* State A: Loading in Progress */}
              {scanLoading && (
                <LoadingState
                  message="Analyzing payload with Security Gateway..."
                  description="Executing dual-boundary heuristic and regex pattern matching at POST /api/v1/scan."
                />
              )}

              {/* State B: Error State */}
              {!scanLoading && scanError && (
                <ErrorState
                  title="Scan Inspection Failed"
                  message={scanError}
                  onRetry={handleRunScan}
                />
              )}

              {/* State C: Populated Actual Scan Results */}
              {!scanLoading && !scanError && scanResult && (
                <>
                  <Card className="border-slate-200 bg-white shadow-sm overflow-hidden" data-testid="actual-scan-result-card">
                  <CardHeader className="py-3.5 px-5 border-b border-slate-100 bg-slate-50/60 flex flex-row items-center justify-between">
                    <div>
                      <CardTitle className="text-sm font-bold text-slate-900 flex items-center gap-2">
                        <Activity className="w-4 h-4 text-cyan-600" />
                        Live Gateway Scan Results
                      </CardTitle>
                      <CardDescription className="text-xs text-slate-500">
                        Response received from <code className="font-mono text-cyan-700">POST /api/v1/scan</code>
                      </CardDescription>
                    </div>

                    {/* Actual Decision Badge */}
                    <div className="flex items-center gap-2">
                      <span className="text-xs text-slate-500 font-medium">Actual Decision:</span>
                      <Badge
                        variant={getDecisionBadgeVariant(scanResult.decision)}
                        className="text-xs font-bold px-2.5 py-0.5 tracking-wide"
                      >
                        {scanResult.decision}
                      </Badge>
                    </div>
                  </CardHeader>

                  <CardContent className="p-5 space-y-4 text-xs">
                    {/* Decision Comparison & Risk Overview */}
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      {/* Actual Decision Card */}
                      <div className="p-3 rounded-lg border border-slate-200 bg-slate-50/70">
                        <span className="text-[10px] font-mono uppercase text-slate-400 block">
                          Actual Gateway Decision
                        </span>
                        <div className="mt-1 flex items-center gap-2">
                          <Badge
                            variant={getDecisionBadgeVariant(scanResult.decision)}
                            className="text-xs font-bold"
                          >
                            {scanResult.decision}
                          </Badge>
                          <span className="text-[11px] text-slate-500">
                            (Live Policy Result)
                          </span>
                        </div>
                      </div>

                      {/* Risk Score Card */}
                      <div className="p-3 rounded-lg border border-slate-200 bg-slate-50/70">
                        <span className="text-[10px] font-mono uppercase text-slate-400 block">
                          Risk Score & Level
                        </span>
                        <div className="mt-1 flex items-baseline gap-2">
                          <span className="text-xl font-bold font-mono text-slate-900">
                            {scanResult.risk_score}
                          </span>
                          <span className="text-[11px] text-slate-400 font-mono">/ 100</span>
                          <Badge
                            variant={getRiskBadgeVariant(scanResult.risk_level)}
                            className="text-[10px] font-semibold"
                          >
                            {scanResult.risk_level}
                          </Badge>
                        </div>
                      </div>

                      {/* Expected Scenario Comparison */}
                      <div className="p-3 rounded-lg border border-slate-200 bg-slate-50/70">
                        <span className="text-[10px] font-mono uppercase text-slate-400 block">
                          Scenario Design Expectation
                        </span>
                        <div className="mt-1 flex items-center gap-2">
                          <Badge
                            variant={getExpectedBadgeVariant(activeScenario.expectedDecision)}
                            className="text-[10px]"
                          >
                            {activeScenario.expectedDecision}
                          </Badge>
                          {scanResult.decision === activeScenario.expectedDecision ||
                          activeScenario.expectedDecision.includes(scanResult.decision) ? (
                            <span className="text-[11px] text-emerald-700 font-medium flex items-center gap-1">
                              <CheckCircle2 className="w-3 h-3 text-emerald-600" /> Matched
                            </span>
                          ) : (
                            <span className="text-[11px] text-amber-700 font-medium flex items-center gap-1">
                              <AlertTriangle className="w-3 h-3 text-amber-600" /> Variance
                            </span>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Explanatory Reasons */}
                    {scanResult.reasons && scanResult.reasons.length > 0 && (
                      <div className="space-y-1.5">
                        <span className="text-xs font-semibold text-slate-800 block">
                          Policy Engine Reasons:
                        </span>
                        <ul className="space-y-1 pl-4 list-disc text-slate-700 text-xs">
                          {scanResult.reasons.map((reason, idx) => (
                            <li key={idx}>{reason}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {/* Security Indicators Table */}
                    {scanResult.indicators && scanResult.indicators.length > 0 && (
                      <div className="space-y-1.5">
                        <span className="text-xs font-semibold text-slate-800 flex items-center gap-1.5">
                          <ShieldAlert className="w-3.5 h-3.5 text-rose-600" />
                          Detected Security Indicators ({scanResult.indicators.length}):
                        </span>
                        <div className="border border-slate-200 rounded-md overflow-hidden">
                          <table className="w-full text-left text-xs">
                            <thead className="bg-slate-50 text-slate-600 border-b border-slate-200 text-[11px]">
                              <tr>
                                <th className="py-2 px-3">Indicator Type</th>
                                <th className="py-2 px-3">Severity</th>
                                <th className="py-2 px-3">Field</th>
                                <th className="py-2 px-3">Description</th>
                                <th className="py-2 px-3">Confidence</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100">
                              {scanResult.indicators.map((ind, idx) => (
                                <tr key={idx} className="hover:bg-slate-50/50">
                                  <td className="py-2 px-3 font-mono font-medium text-slate-800">
                                    {ind.indicator_type}
                                  </td>
                                  <td className="py-2 px-3">
                                    <Badge variant={getRiskBadgeVariant(ind.severity)} className="text-[10px]">
                                      {ind.severity}
                                    </Badge>
                                  </td>
                                  <td className="py-2 px-3 font-mono text-[11px] text-slate-500">
                                    {ind.field}
                                  </td>
                                  <td className="py-2 px-3 text-slate-700">
                                    {ind.description}
                                  </td>
                                  <td className="py-2 px-3 font-mono text-[11px] text-slate-600">
                                    {Math.round(ind.confidence * 100)}%
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}

                    {/* Matched Rules */}
                    {scanResult.matched_rules && scanResult.matched_rules.length > 0 && (
                      <div className="space-y-1.5">
                        <span className="text-xs font-semibold text-slate-800 flex items-center gap-1.5">
                          <Lock className="w-3.5 h-3.5 text-amber-600" />
                          Matched Deterministic Rules ({scanResult.matched_rules.length}):
                        </span>
                        <div className="flex flex-wrap gap-2">
                          {scanResult.matched_rules.map((rule, idx) => (
                            <Badge
                              key={idx}
                              variant="outline"
                              className="border-slate-300 text-slate-700 bg-slate-50 py-1 px-2 text-[11px] font-mono gap-1.5"
                            >
                              <span className="font-bold text-slate-900">{rule.rule_id}</span>
                              <span className="text-slate-400">|</span>
                              <span>{rule.name}</span>
                              <span className="text-slate-400">|</span>
                              <span className="text-rose-700 font-bold">{rule.action}</span>
                            </Badge>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Request Fingerprint & Standalone Inspection Notice */}
                    <div className="pt-3 border-t border-slate-100 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 text-[11px] text-slate-500">
                      {scanResult.fingerprint && (
                        <div className="flex items-center gap-1.5 font-mono text-[10px] text-slate-500">
                          <Fingerprint className="w-3.5 h-3.5 text-slate-400" />
                          <span>Fingerprint: {scanResult.fingerprint.slice(0, 24)}...</span>
                        </div>
                      )}

                      <span className="text-[10px] text-slate-400 italic">
                        Inspection complete. No runtime tools were executed.
                      </span>
                    </div>
                  </CardContent>
                </Card>

                {/* Live Result Execution & Approval Panels */}
                <div className="space-y-4 mt-4">
                  {/* Execution Status Panel */}
                  <ExecutionStatusPanel
                    executionStatus={
                      scanResult.decision === 'BLOCK'
                        ? 'NOT_EXECUTED'
                        : scanResult.decision === 'CONFIRM'
                        ? 'PENDING'
                        : 'NOT_REQUESTED'
                    }
                    scanDecision={scanResult.decision}
                    approvalStatus={
                      scanResult.decision === 'CONFIRM' ? 'PENDING' : 'NOT_REQUIRED'
                    }
                    isSimulated={true}
                  />

                  {/* Approval Status Panel */}
                  <ApprovalStatusPanel
                    approvalStatus={
                      scanResult.decision === 'CONFIRM' ? 'PENDING' : 'NOT_REQUIRED'
                    }
                    isSimulated={true}
                  />
                </div>
              </>
            )}

              {/* State D: Awaiting Scan Execution */}
              {!scanLoading && !scanError && !scanResult && (
                <div className="space-y-4">
                  <EmptyState
                    icon={<Search className="w-8 h-8 text-cyan-600" />}
                    title="Gateway Inspection Ready"
                    description="Review or edit the scenario payload above and click 'Analyze with Security Gateway' to trigger real-time inspection via POST /api/v1/scan."
                  />

                  {/* Benchmark Triage & Execution Preview (Simulated) */}
                  <div
                    className="p-4 rounded-lg border border-slate-200 bg-white shadow-2xs space-y-4"
                    data-testid="benchmark-preview-container"
                  >
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-100 pb-3">
                      <div>
                        <div className="flex items-center gap-2">
                          <Sparkles className="w-4 h-4 text-cyan-600" />
                          <h4 className="text-xs font-bold text-slate-900">
                            Red-Team Benchmark Triage & Lifecycle Preview
                          </h4>
                          <Badge
                            variant="outline"
                            className="text-[10px] bg-amber-50 text-amber-800 border-amber-300 font-mono font-bold"
                          >
                            SIMULATED
                          </Badge>
                        </div>
                        <p className="text-[11px] text-slate-500 mt-0.5">
                          Explore policy triage, tool execution states, and human-in-the-loop approval lifecycles across benchmark security decisions.
                        </p>
                      </div>

                      {/* Decision State Filter Buttons */}
                      <div
                        className="flex items-center gap-1.5 self-start sm:self-auto flex-wrap"
                        data-testid="decision-filter-group"
                      >
                        {(
                          ['ALLOW', 'CONFIRM', 'BLOCK', 'ERROR / UNAVAILABLE'] as TriageDecisionState[]
                        ).map((dec) => {
                          const isCurrent = currentBenchmarkProfile.decision === dec;
                          return (
                            <button
                              key={dec}
                              type="button"
                              onClick={() => setBenchmarkDecisionOverride(dec)}
                              className={`px-2 py-1 rounded text-[10px] font-mono font-bold transition-all ${
                                isCurrent
                                  ? dec === 'ALLOW'
                                    ? 'bg-emerald-600 text-white shadow-xs'
                                    : dec === 'CONFIRM'
                                    ? 'bg-amber-500 text-white shadow-xs'
                                    : dec === 'BLOCK'
                                    ? 'bg-rose-600 text-white shadow-xs'
                                    : 'bg-slate-700 text-white shadow-xs'
                                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                              }`}
                            >
                              {dec}
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* Result Triage Panel */}
                    <ResultTriagePanel
                      decision={currentBenchmarkProfile.decision}
                      riskScore={currentBenchmarkProfile.risk_score}
                      riskLevel={currentBenchmarkProfile.risk_level}
                      reasons={currentBenchmarkProfile.reasons}
                      indicators={currentBenchmarkProfile.indicators}
                      matchedRules={currentBenchmarkProfile.matched_rules}
                      fingerprint={currentBenchmarkProfile.fingerprint}
                      isSimulated={true}
                      expectedDecision={activeScenario.expectedDecision}
                    />

                    {/* Execution Status Panel */}
                    <ExecutionStatusPanel
                      executionStatus={currentBenchmarkProfile.executionStatus}
                      scanDecision={currentBenchmarkProfile.decision}
                      approvalStatus={currentBenchmarkProfile.approvalStatus}
                      customDescription={currentBenchmarkProfile.executionDescription}
                      isSimulated={true}
                    />

                    {/* Approval Status Panel */}
                    <ApprovalStatusPanel
                      approvalStatus={currentBenchmarkProfile.approvalStatus}
                      customDescription={currentBenchmarkProfile.approvalDescription}
                      isSimulated={true}
                    />
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </PageContainer>
  );
}
