// ============================================================================
// AGENTIC AEGIS — EXECUTION STATUS PANEL
// Displays execution lifecycle states: NOT_REQUESTED, PENDING, EXECUTED,
// NOT_EXECUTED, FAILED, UNKNOWN.
//
// ZERO-TRUST INVARIANTS ENFORCED:
// 1. A scan returning ALLOW does NOT prove that a tool was executed.
// 2. A BLOCK result must NEVER be presented as an executed operation.
// 3. Clear simulated/read-only labelling. No tool executions are triggered.
// ============================================================================

import React from 'react';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import {
  Terminal,
  ShieldAlert,
  AlertCircle,
  Clock,
  CheckCircle2,
  XCircle,
  HelpCircle,
  AlertTriangle,
  Info,
} from 'lucide-react';
import type {
  ExecutionLifecycleState,
  TriageDecisionState,
  ApprovalLifecycleState,
} from '@/types/simulator';
import { EXECUTION_STATE_EXPLANATIONS } from '@/data/mockSimulatorTriage';

export interface ExecutionStatusPanelProps {
  executionStatus: ExecutionLifecycleState;
  scanDecision: TriageDecisionState;
  approvalStatus: ApprovalLifecycleState;
  customDescription?: string;
  isSimulated?: boolean;
}

export function ExecutionStatusPanel({
  executionStatus,
  scanDecision,
  approvalStatus,
  customDescription,
  isSimulated = true,
}: ExecutionStatusPanelProps) {
  // Badge variant and color styling for execution lifecycle state
  const getExecutionBadge = () => {
    switch (executionStatus) {
      case 'EXECUTED':
        return (
          <Badge
            variant="default"
            className="bg-emerald-600 hover:bg-emerald-700 text-white font-mono font-bold text-xs"
          >
            <CheckCircle2 className="w-3.5 h-3.5 mr-1 inline" />
            EXECUTED
          </Badge>
        );
      case 'PENDING':
        return (
          <Badge
            variant="default"
            className="bg-amber-500 hover:bg-amber-600 text-white font-mono font-bold text-xs"
          >
            <Clock className="w-3.5 h-3.5 mr-1 inline" />
            PENDING
          </Badge>
        );
      case 'NOT_EXECUTED':
        return (
          <Badge
            variant="default"
            className="bg-rose-600 hover:bg-rose-700 text-white font-mono font-bold text-xs"
          >
            <XCircle className="w-3.5 h-3.5 mr-1 inline" />
            NOT_EXECUTED
          </Badge>
        );
      case 'FAILED':
        return (
          <Badge
            variant="default"
            className="bg-rose-700 hover:bg-rose-800 text-white font-mono font-bold text-xs"
          >
            <AlertCircle className="w-3.5 h-3.5 mr-1 inline" />
            FAILED
          </Badge>
        );
      case 'NOT_REQUESTED':
        return (
          <Badge
            variant="outline"
            className="border-slate-300 text-slate-700 bg-slate-100 font-mono font-bold text-xs"
          >
            <Info className="w-3.5 h-3.5 mr-1 inline text-slate-500" />
            NOT_REQUESTED
          </Badge>
        );
      case 'UNKNOWN':
      default:
        return (
          <Badge
            variant="outline"
            className="border-slate-300 text-slate-500 bg-slate-50 font-mono font-bold text-xs"
          >
            <HelpCircle className="w-3.5 h-3.5 mr-1 inline text-slate-400" />
            UNKNOWN
          </Badge>
        );
    }
  };

  const descriptionText =
    customDescription || EXECUTION_STATE_EXPLANATIONS[executionStatus];

  return (
    <Card className="border-slate-200 bg-white shadow-xs" data-testid="execution-status-panel">
      <CardHeader className="py-3 px-5 border-b border-slate-100 bg-slate-50/70 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Terminal className="w-4 h-4 text-cyan-700" />
          <CardTitle className="text-sm font-bold text-slate-900">
            Tool Execution Status
          </CardTitle>
          <Badge
            variant="outline"
            className="text-[10px] bg-slate-100 text-slate-600 border-slate-300 font-mono"
          >
            SIMULATED LIFECYCLE (READ-ONLY)
          </Badge>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-500 font-medium">Lifecycle State:</span>
          {getExecutionBadge()}
        </div>
      </CardHeader>

      <CardContent className="p-5 space-y-4 text-xs">
        {/* Core Triad Distinction: Scan Decision | Approval Status | Actual Execution Status */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          {/* 1. Scan Decision */}
          <div className="p-3 rounded-lg border border-slate-200 bg-slate-50/60 space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400 block">
              1. Scan Decision
            </span>
            <div className="flex items-center gap-1.5">
              <span className="font-bold text-slate-900 font-mono text-xs">
                {scanDecision}
              </span>
            </div>
            <p className="text-[10px] text-slate-500">
              Evaluated at Boundary 1 & Boundary 2
            </p>
          </div>

          {/* 2. Approval Status */}
          <div className="p-3 rounded-lg border border-slate-200 bg-slate-50/60 space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400 block">
              2. Approval Status
            </span>
            <div className="flex items-center gap-1.5">
              <span className="font-bold text-slate-900 font-mono text-xs">
                {approvalStatus}
              </span>
            </div>
            <p className="text-[10px] text-slate-500">
              SOC Human-in-the-Loop gate
            </p>
          </div>

          {/* 3. Actual Execution Status */}
          <div className="p-3 rounded-lg border border-slate-200 bg-slate-50/60 space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400 block">
              3. Actual Execution Status
            </span>
            <div className="flex items-center gap-1.5">
              {getExecutionBadge()}
            </div>
            <p className="text-[10px] text-slate-500">
              Downstream tool process state
            </p>
          </div>
        </div>

        {/* Invariant Warnings & Explanations */}
        {scanDecision === 'ALLOW' && (
          <div className="p-3 rounded-md bg-cyan-50/70 border border-cyan-200 text-cyan-900 flex items-start gap-2">
            <Info className="w-4 h-4 text-cyan-600 shrink-0 mt-0.5" />
            <div>
              <span className="font-bold block text-cyan-950">
                Pre-Flight Allow Notice:
              </span>
              <span>
                A scan returning <code className="font-mono font-bold">ALLOW</code> verifies policy compliance during inspection. It does <strong>not</strong> prove that a tool was executed. Tool execution is handled exclusively through POST /api/v1/tool-requests.
              </span>
            </div>
          </div>
        )}

        {scanDecision === 'BLOCK' && (
          <div className="p-3 rounded-md bg-rose-50/70 border border-rose-200 text-rose-900 flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
            <div>
              <span className="font-bold block text-rose-950">
                Zero-Trust Blocking Invariant:
              </span>
              <span>
                A <code className="font-mono font-bold">BLOCK</code> decision is permanently non-executable. Zero tool processes, database modifications, or external network sockets are created.
              </span>
            </div>
          </div>
        )}

        {/* State Description */}
        <div className="p-3 rounded-md bg-slate-50 border border-slate-200 space-y-1">
          <span className="text-[11px] font-bold text-slate-700 block">
            Execution Lifecycle Detail:
          </span>
          <p className="text-slate-600 text-xs leading-relaxed">
            {descriptionText}
          </p>
        </div>

        <div className="pt-2 border-t border-slate-100 flex items-center justify-between text-[10px] text-slate-400 italic">
          <span>Simulation Mode: Read-only visual representation.</span>
          <span>Zero calls made to /api/v1/tool-requests.</span>
        </div>
      </CardContent>
    </Card>
  );
}
