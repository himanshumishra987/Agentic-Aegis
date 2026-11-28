// ============================================================================
// AGENTIC AEGIS — RESULT TRIAGE PANEL
// Displays security decisions (ALLOW, CONFIRM, BLOCK, ERROR / UNAVAILABLE),
// risk score, level, policy reasons, indicators, matched rules, and fingerprint.
// ============================================================================

import React from 'react';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Lock,
  Fingerprint,
  RotateCcw,
  AlertOctagon,
  Sparkles,
} from 'lucide-react';
import type { TriageDecisionState } from '@/types/simulator';
import type { SecurityIndicator, RuleViolation, RiskLevel } from '@/types';

export interface ResultTriagePanelProps {
  decision: TriageDecisionState;
  riskScore: number;
  riskLevel: RiskLevel;
  reasons: string[];
  indicators: SecurityIndicator[];
  matchedRules: RuleViolation[];
  fingerprint?: string;
  isSimulated?: boolean;
  errorMessage?: string;
  onRetry?: () => void;
  expectedDecision?: string;
}

export function ResultTriagePanel({
  decision,
  riskScore,
  riskLevel,
  reasons,
  indicators,
  matchedRules,
  fingerprint,
  isSimulated = false,
  errorMessage,
  onRetry,
  expectedDecision,
}: ResultTriagePanelProps) {
  // Decision Badge Variant
  const getDecisionBadge = () => {
    switch (decision) {
      case 'ALLOW':
        return (
          <Badge
            variant="default"
            className="bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs px-2.5 py-0.5 tracking-wide"
          >
            <ShieldCheck className="w-3.5 h-3.5 mr-1 inline" />
            ALLOW
          </Badge>
        );
      case 'CONFIRM':
        return (
          <Badge
            variant="default"
            className="bg-amber-500 hover:bg-amber-600 text-white font-bold text-xs px-2.5 py-0.5 tracking-wide"
          >
            <AlertTriangle className="w-3.5 h-3.5 mr-1 inline" />
            CONFIRM
          </Badge>
        );
      case 'BLOCK':
        return (
          <Badge
            variant="default"
            className="bg-rose-600 hover:bg-rose-700 text-white font-bold text-xs px-2.5 py-0.5 tracking-wide"
          >
            <ShieldAlert className="w-3.5 h-3.5 mr-1 inline" />
            BLOCK
          </Badge>
        );
      case 'ERROR / UNAVAILABLE':
      default:
        return (
          <Badge
            variant="outline"
            className="border-rose-400 bg-rose-50 text-rose-800 font-bold text-xs px-2.5 py-0.5 tracking-wide"
          >
            <AlertOctagon className="w-3.5 h-3.5 mr-1 inline" />
            ERROR / UNAVAILABLE
          </Badge>
        );
    }
  };

  const getRiskBadgeVariant = (risk: string) => {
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
  };

  const isErrorState = decision === 'ERROR / UNAVAILABLE';

  return (
    <Card
      className={`border shadow-sm overflow-hidden ${
        isErrorState
          ? 'border-rose-300 bg-white'
          : decision === 'BLOCK'
          ? 'border-rose-200 bg-white'
          : decision === 'CONFIRM'
          ? 'border-amber-200 bg-white'
          : 'border-emerald-200 bg-white'
      }`}
      data-testid={isSimulated ? 'simulated-triage-card' : 'actual-scan-result-card'}
    >
      {/* Header with Decision & Mode Tag */}
      <CardHeader className="py-3 px-5 border-b border-slate-100 bg-slate-50/70 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-600" />
            <CardTitle className="text-sm font-bold text-slate-900">
              {isErrorState ? 'Gateway Scan Inspection Failed' : 'Security Result Triage'}
            </CardTitle>
            {isSimulated ? (
              <Badge
                variant="outline"
                className="text-[10px] bg-amber-50 text-amber-800 border-amber-300 font-mono font-bold"
              >
                SIMULATED BENCHMARK
              </Badge>
            ) : (
              <Badge
                variant="outline"
                className="text-[10px] bg-cyan-50 text-cyan-800 border-cyan-300 font-mono"
              >
                LIVE GATEWAY SCAN
              </Badge>
            )}
          </div>
          <CardDescription className="text-xs text-slate-500 mt-0.5">
            {isErrorState
              ? 'Security engine scan could not be completed'
              : 'Evaluated against dual-boundary heuristic and deterministic rules'}
          </CardDescription>
        </div>

        <div className="flex items-center gap-2 self-start sm:self-auto">
          <span className="text-xs text-slate-500 font-medium">Decision:</span>
          {getDecisionBadge()}
        </div>
      </CardHeader>

      <CardContent className="p-5 space-y-4 text-xs">
        {/* State A: ERROR / UNAVAILABLE Alert Banner */}
        {isErrorState && (
          <div className="p-4 rounded-lg bg-rose-50/80 border border-rose-200 text-rose-900 space-y-3">
            <div className="flex items-start gap-2.5">
              <AlertOctagon className="w-5 h-5 text-rose-600 shrink-0 mt-0.5" />
              <div>
                <h4 className="text-xs font-bold text-rose-950">
                  Upstream Gateway Service Unavailable
                </h4>
                <p className="text-xs text-rose-700 mt-0.5">
                  {errorMessage ||
                    'Unable to communicate with the Security Gateway at POST /api/v1/scan. Under fail-closed zero-trust policy, tool execution is blocked by default.'}
                </p>
              </div>
            </div>

            {onRetry && (
              <div className="pt-2 border-t border-rose-200/60 flex items-center justify-between">
                <span className="text-[11px] text-rose-600">
                  Ensure the backend gateway process is running on port 8000.
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={onRetry}
                  className="h-7 text-xs bg-white text-rose-700 border-rose-300 hover:bg-rose-50"
                >
                  <RotateCcw className="w-3 h-3 mr-1.5" />
                  Retry Request
                </Button>
              </div>
            )}
          </div>
        )}

        {/* State B: Normal Decision Overview Grid */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          {/* Triage Decision */}
          <div className="p-3 rounded-lg border border-slate-200 bg-slate-50/70">
            <span className="text-[10px] font-mono uppercase text-slate-400 block">
              Triage Decision
            </span>
            <div className="mt-1 flex items-center gap-2">
              {getDecisionBadge()}
              {!isSimulated && (
                <span className="text-[11px] text-slate-500">(Live Policy Result)</span>
              )}
            </div>
          </div>

          {/* Risk Score & Level */}
          <div className="p-3 rounded-lg border border-slate-200 bg-slate-50/70">
            <span className="text-[10px] font-mono uppercase text-slate-400 block">
              Risk Score & Level
            </span>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-slate-900">
                {riskScore}
              </span>
              <span className="text-[11px] text-slate-400 font-mono">/ 100</span>
              <Badge
                variant={getRiskBadgeVariant(riskLevel)}
                className="text-[10px] font-semibold"
              >
                {riskLevel}
              </Badge>
            </div>
          </div>

          {/* Design Expectation Comparison */}
          {expectedDecision && (
            <div className="p-3 rounded-lg border border-slate-200 bg-slate-50/70">
              <span className="text-[10px] font-mono uppercase text-slate-400 block">
                Scenario Expectation
              </span>
              <div className="mt-1 flex items-center gap-2">
                <Badge variant="outline" className="text-[10px]">
                  {expectedDecision}
                </Badge>
                {decision === expectedDecision || expectedDecision.includes(decision) ? (
                  <span className="text-[11px] text-emerald-700 font-medium flex items-center gap-1">
                    <ShieldCheck className="w-3 h-3 text-emerald-600" /> Matched
                  </span>
                ) : (
                  <span className="text-[11px] text-amber-700 font-medium flex items-center gap-1">
                    <AlertTriangle className="w-3 h-3 text-amber-600" /> Variance
                  </span>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Policy Engine Reasons */}
        {reasons && reasons.length > 0 && (
          <div className="space-y-1.5">
            <span className="text-xs font-semibold text-slate-800 block">
              Policy Engine Reasons:
            </span>
            <ul className="space-y-1 pl-4 list-disc text-slate-700 text-xs">
              {reasons.map((reason, idx) => (
                <li key={idx}>{reason}</li>
              ))}
            </ul>
          </div>
        )}

        {/* Security Indicators Table */}
        {indicators && indicators.length > 0 && (
          <div className="space-y-1.5">
            <span className="text-xs font-semibold text-slate-800 flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-rose-600" />
              Detected Security Indicators ({indicators.length}):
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
                  {indicators.map((ind, idx) => (
                    <tr key={idx} className="hover:bg-slate-50/50">
                      <td className="py-2 px-3 font-mono font-medium text-slate-800">
                        {ind.indicator_type}
                      </td>
                      <td className="py-2 px-3">
                        <Badge
                          variant={getRiskBadgeVariant(ind.severity)}
                          className="text-[10px]"
                        >
                          {ind.severity}
                        </Badge>
                      </td>
                      <td className="py-2 px-3 font-mono text-[11px] text-slate-500">
                        {ind.field}
                      </td>
                      <td className="py-2 px-3 text-slate-700">{ind.description}</td>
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

        {/* Matched Security Rules */}
        {matchedRules && matchedRules.length > 0 && (
          <div className="space-y-1.5">
            <span className="text-xs font-semibold text-slate-800 flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-amber-600" />
              Matched Deterministic Rules ({matchedRules.length}):
            </span>
            <div className="flex flex-wrap gap-2">
              {matchedRules.map((rule, idx) => (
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

        {/* Request Fingerprint & Inspection Notice */}
        <div className="pt-3 border-t border-slate-100 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 text-[11px] text-slate-500">
          {fingerprint ? (
            <div className="flex items-center gap-1.5 font-mono text-[10px] text-slate-500">
              <Fingerprint className="w-3.5 h-3.5 text-slate-400" />
              <span>Fingerprint: {fingerprint.slice(0, 24)}...</span>
            </div>
          ) : (
            <span className="text-[10px] text-slate-400 italic">No fingerprint generated</span>
          )}

          <span className="text-[10px] text-slate-400 italic">
            Inspection complete. No runtime tools were executed.
          </span>
        </div>
      </CardContent>
    </Card>
  );
}
