// ============================================================================
// AGENTIC AEGIS — APPROVAL STATUS PANEL (READ-ONLY)
// Displays human-in-the-loop approval status:
// NOT_REQUIRED, PENDING, APPROVED, REJECTED, EXPIRED.
//
// ZERO-TRUST INVARIANTS:
// 1. Strictly read-only representation.
// 2. Zero approval submission or API calls.
// 3. No clickable controls that imply authorization.
// ============================================================================

import React from 'react';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import {
  UserCheck,
  Clock,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Info,
  ShieldAlert,
  HelpCircle,
} from 'lucide-react';
import type { ApprovalLifecycleState } from '@/types/simulator';
import { APPROVAL_STATE_EXPLANATIONS } from '@/data/mockSimulatorTriage';

export interface ApprovalStatusPanelProps {
  approvalStatus: ApprovalLifecycleState;
  customDescription?: string;
  isSimulated?: boolean;
}

export function ApprovalStatusPanel({
  approvalStatus,
  customDescription,
  isSimulated = true,
}: ApprovalStatusPanelProps) {
  const getApprovalBadge = () => {
    switch (approvalStatus) {
      case 'APPROVED':
        return (
          <Badge
            variant="default"
            className="bg-emerald-600 hover:bg-emerald-700 text-white font-mono font-bold text-xs"
          >
            <CheckCircle2 className="w-3.5 h-3.5 mr-1 inline" />
            APPROVED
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
      case 'REJECTED':
        return (
          <Badge
            variant="default"
            className="bg-rose-600 hover:bg-rose-700 text-white font-mono font-bold text-xs"
          >
            <XCircle className="w-3.5 h-3.5 mr-1 inline" />
            REJECTED
          </Badge>
        );
      case 'EXPIRED':
        return (
          <Badge
            variant="outline"
            className="border-slate-400 text-slate-700 bg-slate-100 font-mono font-bold text-xs"
          >
            <AlertTriangle className="w-3.5 h-3.5 mr-1 inline text-amber-600" />
            EXPIRED
          </Badge>
        );
      case 'UNKNOWN':
        return (
          <Badge
            variant="outline"
            className="border-slate-300 text-slate-500 bg-slate-50 font-mono font-bold text-xs"
          >
            <HelpCircle className="w-3.5 h-3.5 mr-1 inline text-slate-400" />
            UNKNOWN
          </Badge>
        );
      case 'NOT_REQUIRED':
      default:
        return (
          <Badge
            variant="outline"
            className="border-slate-300 text-slate-700 bg-slate-100 font-mono font-bold text-xs"
          >
            <Info className="w-3.5 h-3.5 mr-1 inline text-slate-500" />
            NOT_REQUIRED
          </Badge>
        );
    }
  };

  const explanation =
    customDescription || APPROVAL_STATE_EXPLANATIONS[approvalStatus];

  return (
    <Card className="border-slate-200 bg-white shadow-xs" data-testid="approval-status-panel">
      <CardHeader className="py-3 px-5 border-b border-slate-100 bg-slate-50/70 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <UserCheck className="w-4 h-4 text-cyan-700" />
          <CardTitle className="text-sm font-bold text-slate-900">
            Human-in-the-Loop Approval Status
          </CardTitle>
          <Badge
            variant="outline"
            className="text-[10px] bg-slate-100 text-slate-600 border-slate-300 font-mono"
          >
            READ-ONLY PREVIEW
          </Badge>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-500 font-medium">Status:</span>
          {getApprovalBadge()}
        </div>
      </CardHeader>

      <CardContent className="p-5 space-y-4 text-xs">
        {/* Status Callout Banner */}
        <div className="p-3.5 rounded-lg border border-slate-200 bg-slate-50/80 space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-bold text-slate-900 flex items-center gap-1.5">
              Current Approval Requirement:
            </span>
            {getApprovalBadge()}
          </div>
          <p className="text-slate-600 text-xs leading-relaxed">
            {explanation}
          </p>
        </div>

        {/* State Definitions Reference Matrix */}
        <div className="space-y-2">
          <span className="text-[11px] font-bold text-slate-700 block">
            Approval Lifecycle State Meanings:
          </span>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px]">
            <div className="p-2 rounded border border-slate-200 bg-white space-y-0.5">
              <span className="font-mono font-bold text-slate-800">NOT_REQUIRED:</span>
              <p className="text-slate-500">Autonomous execution permitted or blocked permanently by rule.</p>
            </div>
            <div className="p-2 rounded border border-amber-200 bg-amber-50/30 space-y-0.5">
              <span className="font-mono font-bold text-amber-800">PENDING:</span>
              <p className="text-slate-500">Awaiting cryptographic authorization by a SOC operator.</p>
            </div>
            <div className="p-2 rounded border border-emerald-200 bg-emerald-50/30 space-y-0.5">
              <span className="font-mono font-bold text-emerald-800">APPROVED:</span>
              <p className="text-slate-500">Operator verified request parameters and permitted tool run.</p>
            </div>
            <div className="p-2 rounded border border-rose-200 bg-rose-50/30 space-y-0.5">
              <span className="font-mono font-bold text-rose-800">REJECTED:</span>
              <p className="text-slate-500">Operator denied the request; downstream execution halted.</p>
            </div>
            <div className="p-2 rounded border border-slate-200 bg-slate-50/30 space-y-0.5 sm:col-span-2">
              <span className="font-mono font-bold text-slate-800">EXPIRED:</span>
              <p className="text-slate-500">Approval window (5 minutes) elapsed with no action; request canceled.</p>
            </div>
          </div>
        </div>

        {/* Operational Security Notice */}
        <div className="p-3 rounded-md bg-slate-100/80 border border-slate-200 text-slate-600 flex items-start gap-2">
          <Info className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
          <p className="text-[11px] leading-tight">
            <strong>Security Boundary Notice:</strong> The Attack Simulator is strictly an evaluation console. Real authorization decisions must be submitted through the dedicated <em>SOC Human-in-the-Loop Approval Center</em> via <code>POST /api/v1/approvals/&#123;request_id&#125;</code>.
          </p>
        </div>
      </CardContent>
    </Card>
  );
}
