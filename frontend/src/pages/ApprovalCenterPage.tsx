// ============================================================================
// AGENTIC AEGIS — SOC APPROVAL CENTER (FRONTEND-ONLY)
// Human-in-the-Loop review console for AI agent requests requiring approval.
// READ-ONLY SIMULATION: Strictly zero authorization actions or mutations.
// ============================================================================

import React, { useState, useMemo } from 'react';
import { PageContainer } from '@/components/layout/PageContainer';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import {
  CheckSquare,
  Shield,
  Clock,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Search,
  Filter,
  Terminal,
  UserCheck,
  Lock,
  Fingerprint,
  Sparkles,
  AlertOctagon,
  Info,
  ShieldAlert,
  Bot,
  Calendar,
} from 'lucide-react';
import {
  MOCK_APPROVAL_REQUESTS,
  MOCK_APPROVAL_OVERVIEW_COUNTS,
} from '@/data/mockApprovalData';
import type { MockApprovalRequest, ApprovalRequestStatus } from '@/types/approval';

export function ApprovalCenterPage() {
  // 1. Filter states
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedStatus, setSelectedStatus] = useState<string>('ALL');
  const [selectedRiskLevel, setSelectedRiskLevel] = useState<string>('ALL');
  const [selectedAgent, setSelectedAgent] = useState<string>('ALL');
  const [selectedTool, setSelectedTool] = useState<string>('ALL');

  // 2. Active selection state (defaults to first request)
  const [selectedRequestId, setSelectedRequestId] = useState<string>(
    MOCK_APPROVAL_REQUESTS[0].approval_id
  );

  // 3. Derived unique agent and tool options for filter dropdowns
  const uniqueAgents = useMemo(() => {
    return Array.from(new Set(MOCK_APPROVAL_REQUESTS.map((r) => r.agent_id)));
  }, []);

  const uniqueTools = useMemo(() => {
    return Array.from(new Set(MOCK_APPROVAL_REQUESTS.map((r) => r.tool_name)));
  }, []);

  // 4. Filtered requests
  const filteredRequests = useMemo(() => {
    return MOCK_APPROVAL_REQUESTS.filter((req) => {
      // Search matching (request_id, approval_id, agent_name, agent_id, tool_name)
      if (searchQuery.trim()) {
        const query = searchQuery.toLowerCase();
        const matchesQuery =
          req.approval_id.toLowerCase().includes(query) ||
          req.request_id.toLowerCase().includes(query) ||
          req.agent_id.toLowerCase().includes(query) ||
          req.agent_name.toLowerCase().includes(query) ||
          req.tool_name.toLowerCase().includes(query);
        if (!matchesQuery) return false;
      }

      // Status filter
      if (selectedStatus !== 'ALL' && req.status !== selectedStatus) {
        return false;
      }

      // Risk level filter
      if (selectedRiskLevel !== 'ALL' && req.risk_level !== selectedRiskLevel) {
        return false;
      }

      // Agent filter
      if (selectedAgent !== 'ALL' && req.agent_id !== selectedAgent) {
        return false;
      }

      // Tool filter
      if (selectedTool !== 'ALL' && req.tool_name !== selectedTool) {
        return false;
      }

      return true;
    });
  }, [searchQuery, selectedStatus, selectedRiskLevel, selectedAgent, selectedTool]);

  // 5. Currently active request for detail panel
  const activeRequest = useMemo(() => {
    return (
      MOCK_APPROVAL_REQUESTS.find((r) => r.approval_id === selectedRequestId) ||
      filteredRequests[0] ||
      MOCK_APPROVAL_REQUESTS[0]
    );
  }, [selectedRequestId, filteredRequests]);

  // Helper for status badge styling
  const getStatusBadge = (status: ApprovalRequestStatus) => {
    switch (status) {
      case 'PENDING':
        return (
          <Badge
            variant="default"
            className="bg-amber-500 hover:bg-amber-600 text-white font-mono font-bold text-[11px]"
          >
            <Clock className="w-3 h-3 mr-1 inline" />
            PENDING
          </Badge>
        );
      case 'APPROVED':
        return (
          <Badge
            variant="default"
            className="bg-emerald-600 hover:bg-emerald-700 text-white font-mono font-bold text-[11px]"
          >
            <CheckCircle2 className="w-3 h-3 mr-1 inline" />
            APPROVED
          </Badge>
        );
      case 'REJECTED':
        return (
          <Badge
            variant="default"
            className="bg-rose-600 hover:bg-rose-700 text-white font-mono font-bold text-[11px]"
          >
            <XCircle className="w-3 h-3 mr-1 inline" />
            REJECTED
          </Badge>
        );
      case 'EXPIRED':
      default:
        return (
          <Badge
            variant="outline"
            className="border-slate-300 text-slate-700 bg-slate-100 font-mono font-bold text-[11px]"
          >
            <AlertTriangle className="w-3 h-3 mr-1 inline text-amber-600" />
            EXPIRED
          </Badge>
        );
    }
  };

  // Helper for risk badge styling
  const getRiskBadge = (riskLevel: string) => {
    switch (riskLevel) {
      case 'CRITICAL':
        return <Badge variant="critical">CRITICAL</Badge>;
      case 'HIGH':
        return <Badge variant="high">HIGH</Badge>;
      case 'MID':
        return <Badge variant="mid">MID</Badge>;
      case 'LOW':
      default:
        return <Badge variant="low">LOW</Badge>;
    }
  };

  return (
    <PageContainer
      title="SOC Human-in-the-Loop Approval Center"
      description="Inspect and review AI agent tool invocations requiring human authorization. Requests in the MID and HIGH risk bands require cryptographic sign-off before gateway execution."
      tag="HITL Governance"
      actions={
        <div className="flex items-center gap-2">
          <Badge
            variant="outline"
            className="border-amber-400 bg-amber-50 text-amber-800 font-mono text-xs font-bold"
          >
            {MOCK_APPROVAL_OVERVIEW_COUNTS.pending} PENDING REVIEWS
          </Badge>
        </div>
      }
    >
      <div className="space-y-6">
        {/* ================================================================== */}
        {/* STRICT READ-ONLY SECURITY NOTICE BANNER                            */}
        {/* ================================================================== */}
        <div
          className="p-4 rounded-lg bg-gradient-to-r from-slate-900 to-slate-800 text-slate-200 border border-slate-700 shadow-sm flex flex-col md:flex-row items-start md:items-center justify-between gap-4"
          data-testid="simulated-approval-notice"
        >
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-400" />
              <span className="text-xs font-mono font-bold text-white uppercase tracking-wider">
                SIMULATED APPROVAL DATA — READ-ONLY
              </span>
            </div>
            <p className="text-xs text-slate-400 max-w-3xl">
              This console operates in simulation inspection mode. No real authorization, state changes, or database mutations occur. Real cryptographic approvals will connect to <code className="text-cyan-300 font-mono">POST /api/v1/approvals/&#123;request_id&#125;</code> once the backend workflow is deployed.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <Badge variant="cyan" className="bg-slate-800 text-cyan-300 border-slate-700 font-mono text-[11px]">
              MODE: READ-ONLY PREVIEW
            </Badge>
          </div>
        </div>

        {/* ================================================================== */}
        {/* SECTION A: APPROVAL OVERVIEW SUMMARY CARDS                         */}
        {/* ================================================================== */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4" data-testid="approval-overview-cards">
          {/* Card 1: Pending */}
          <Card className="border-amber-200 bg-white shadow-2xs">
            <CardContent className="p-4 flex items-center justify-between">
              <div>
                <span className="text-[11px] font-mono uppercase text-slate-500 font-medium">
                  Pending Approvals
                </span>
                <div className="mt-1 flex items-baseline gap-2">
                  <span className="text-2xl font-bold font-mono text-slate-900">
                    {MOCK_APPROVAL_OVERVIEW_COUNTS.pending}
                  </span>
                  <span className="text-[11px] text-amber-700 font-medium">Awaiting Action</span>
                </div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-amber-50 border border-amber-200 flex items-center justify-center">
                <Clock className="w-5 h-5 text-amber-600" />
              </div>
            </CardContent>
          </Card>

          {/* Card 2: Approved */}
          <Card className="border-emerald-200 bg-white shadow-2xs">
            <CardContent className="p-4 flex items-center justify-between">
              <div>
                <span className="text-[11px] font-mono uppercase text-slate-500 font-medium">
                  Approved Requests
                </span>
                <div className="mt-1 flex items-baseline gap-2">
                  <span className="text-2xl font-bold font-mono text-slate-900">
                    {MOCK_APPROVAL_OVERVIEW_COUNTS.approved}
                  </span>
                  <span className="text-[11px] text-emerald-700 font-medium">Signed by Operator</span>
                </div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-emerald-50 border border-emerald-200 flex items-center justify-center">
                <CheckCircle2 className="w-5 h-5 text-emerald-600" />
              </div>
            </CardContent>
          </Card>

          {/* Card 3: Rejected */}
          <Card className="border-rose-200 bg-white shadow-2xs">
            <CardContent className="p-4 flex items-center justify-between">
              <div>
                <span className="text-[11px] font-mono uppercase text-slate-500 font-medium">
                  Rejected Requests
                </span>
                <div className="mt-1 flex items-baseline gap-2">
                  <span className="text-2xl font-bold font-mono text-slate-900">
                    {MOCK_APPROVAL_OVERVIEW_COUNTS.rejected}
                  </span>
                  <span className="text-[11px] text-rose-700 font-medium">Blocked by Policy</span>
                </div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-rose-50 border border-rose-200 flex items-center justify-center">
                <XCircle className="w-5 h-5 text-rose-600" />
              </div>
            </CardContent>
          </Card>

          {/* Card 4: Expired */}
          <Card className="border-slate-200 bg-white shadow-2xs">
            <CardContent className="p-4 flex items-center justify-between">
              <div>
                <span className="text-[11px] font-mono uppercase text-slate-500 font-medium">
                  Expired Requests
                </span>
                <div className="mt-1 flex items-baseline gap-2">
                  <span className="text-2xl font-bold font-mono text-slate-900">
                    {MOCK_APPROVAL_OVERVIEW_COUNTS.expired}
                  </span>
                  <span className="text-[11px] text-slate-500 font-medium">TTL Lapsed</span>
                </div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-center">
                <AlertTriangle className="w-5 h-5 text-slate-600" />
              </div>
            </CardContent>
          </Card>
        </div>

        {/* ================================================================== */}
        {/* MAIN 2-COL WORKSPACE: QUEUE (LEFT) + DETAIL PANEL (RIGHT)          */}
        {/* ================================================================== */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* ================================================================ */}
          {/* SECTION B: PENDING APPROVAL QUEUE & FILTERS (5 cols)             */}
          {/* ================================================================ */}
          <div className="lg:col-span-5 space-y-4">
            <Card className="border-slate-200 bg-white shadow-xs">
              <CardHeader className="pb-3 border-b border-slate-100">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <CheckSquare className="w-4 h-4 text-cyan-600" />
                    <CardTitle className="text-sm font-bold text-slate-900">
                      Authorization Queue
                    </CardTitle>
                  </div>
                  <span className="text-[11px] text-slate-500 font-mono">
                    {filteredRequests.length} of {MOCK_APPROVAL_REQUESTS.length} Shown
                  </span>
                </div>
                <CardDescription className="text-xs text-slate-500">
                  Select a request to inspect payload arguments and risk factors.
                </CardDescription>
              </CardHeader>

              <CardContent className="pt-4 space-y-3">
                {/* Search Input */}
                <div className="relative">
                  <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
                  <Input
                    placeholder="Search by Request ID, Agent, or Tool..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-8 text-xs h-8"
                    aria-label="Search approval requests"
                  />
                  {searchQuery && (
                    <button
                      type="button"
                      onClick={() => setSearchQuery('')}
                      className="text-[10px] text-slate-400 hover:text-slate-600 absolute right-2.5 top-1/2 -translate-y-1/2"
                    >
                      Clear
                    </button>
                  )}
                </div>

                {/* Filter Controls Bar */}
                <div className="grid grid-cols-2 gap-2 text-xs">
                  {/* Status Filter */}
                  <div>
                    <label className="text-[10px] font-medium text-slate-500 block mb-1">
                      Status:
                    </label>
                    <select
                      value={selectedStatus}
                      onChange={(e) => setSelectedStatus(e.target.value)}
                      aria-label="Filter by status"
                      className="w-full text-xs h-7 rounded border border-slate-200 bg-white px-2 text-slate-700"
                    >
                      <option value="ALL">All Statuses</option>
                      <option value="PENDING">PENDING</option>
                      <option value="APPROVED">APPROVED</option>
                      <option value="REJECTED">REJECTED</option>
                      <option value="EXPIRED">EXPIRED</option>
                    </select>
                  </div>

                  {/* Risk Level Filter */}
                  <div>
                    <label className="text-[10px] font-medium text-slate-500 block mb-1">
                      Risk Level:
                    </label>
                    <select
                      value={selectedRiskLevel}
                      onChange={(e) => setSelectedRiskLevel(e.target.value)}
                      aria-label="Filter by risk level"
                      className="w-full text-xs h-7 rounded border border-slate-200 bg-white px-2 text-slate-700"
                    >
                      <option value="ALL">All Risk Levels</option>
                      <option value="CRITICAL">CRITICAL</option>
                      <option value="HIGH">HIGH</option>
                      <option value="MID">MID</option>
                      <option value="LOW">LOW</option>
                    </select>
                  </div>

                  {/* Agent Filter */}
                  <div>
                    <label className="text-[10px] font-medium text-slate-500 block mb-1">
                      Target Agent:
                    </label>
                    <select
                      value={selectedAgent}
                      onChange={(e) => setSelectedAgent(e.target.value)}
                      aria-label="Filter by agent"
                      className="w-full text-xs h-7 rounded border border-slate-200 bg-white px-2 text-slate-700"
                    >
                      <option value="ALL">All Agents</option>
                      {uniqueAgents.map((agt) => (
                        <option key={agt} value={agt}>
                          {agt}
                        </option>
                      ))}
                    </select>
                  </div>

                  {/* Tool Filter */}
                  <div>
                    <label className="text-[10px] font-medium text-slate-500 block mb-1">
                      Requested Tool:
                    </label>
                    <select
                      value={selectedTool}
                      onChange={(e) => setSelectedTool(e.target.value)}
                      aria-label="Filter by tool"
                      className="w-full text-xs h-7 rounded border border-slate-200 bg-white px-2 text-slate-700"
                    >
                      <option value="ALL">All Tools</option>
                      {uniqueTools.map((tool) => (
                        <option key={tool} value={tool}>
                          {tool}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                {/* Queue Request List */}
                <div className="space-y-2 pt-2 border-t border-slate-100 max-h-[580px] overflow-y-auto" data-testid="approval-queue-list">
                  {filteredRequests.length === 0 ? (
                    <div className="text-center py-8 text-slate-400 text-xs">
                      No approval requests match the current filters.
                    </div>
                  ) : (
                    filteredRequests.map((req) => {
                      const isSelected = req.approval_id === activeRequest.approval_id;
                      return (
                        <div
                          key={req.approval_id}
                          role="button"
                          tabIndex={0}
                          data-testid={`approval-item-${req.approval_id}`}
                          onClick={() => setSelectedRequestId(req.approval_id)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              setSelectedRequestId(req.approval_id);
                            }
                          }}
                          className={`cursor-pointer rounded-lg border p-3 transition-all text-left outline-none ${
                            isSelected
                              ? 'border-cyan-500 bg-cyan-50/40 shadow-xs ring-1 ring-cyan-500'
                              : 'border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50/70 shadow-2xs'
                          }`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div>
                              <div className="flex items-center gap-1.5">
                                <span className="font-mono text-xs font-bold text-slate-900">
                                  {req.approval_id}
                                </span>
                                <span className="text-[10px] text-slate-400 font-mono">
                                  ({req.request_id.slice(0, 12)}...)
                                </span>
                              </div>
                              <p className="text-[11px] text-slate-600 mt-0.5 font-medium">
                                {req.agent_name}
                              </p>
                            </div>
                            <div className="text-right shrink-0">
                              {getStatusBadge(req.status)}
                            </div>
                          </div>

                          <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500 pt-2 border-t border-slate-100">
                            <span className="font-mono truncate max-w-[180px] text-slate-700">
                              Tool: {req.tool_name}
                            </span>
                            <div className="flex items-center gap-1.5 shrink-0">
                              <span className="font-mono font-bold text-slate-900 text-[11px]">
                                {req.risk_score}
                              </span>
                              {getRiskBadge(req.risk_level)}
                            </div>
                          </div>

                          <p className="text-[11px] text-slate-500 mt-1 line-clamp-1">
                            {req.reasons[0]}
                          </p>
                        </div>
                      );
                    })
                  )}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* ================================================================ */}
          {/* SECTION C: REQUEST DETAIL PANEL (7 cols)                         */}
          {/* ================================================================ */}
          <div className="lg:col-span-7 space-y-4" data-testid="approval-detail-panel">
            <Card className="border-slate-200 bg-white shadow-xs">
              <CardHeader className="pb-3 border-b border-slate-100 bg-slate-50/60">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <Shield className="w-4 h-4 text-cyan-600" />
                      <CardTitle className="text-sm font-bold text-slate-900">
                        Request Authorization Inspection
                      </CardTitle>
                      <Badge
                        variant="outline"
                        className="text-[10px] bg-slate-100 text-slate-600 border-slate-300 font-mono font-bold"
                      >
                        SIMULATED DETAIL
                      </Badge>
                    </div>
                    <CardDescription className="text-xs text-slate-500 mt-0.5">
                      Review payload arguments, affected boundary context, and policy rules.
                    </CardDescription>
                  </div>

                  <div className="flex items-center gap-2 self-start sm:self-auto">
                    <span className="text-xs text-slate-500 font-medium">Status:</span>
                    {getStatusBadge(activeRequest.status)}
                  </div>
                </div>
              </CardHeader>

              <CardContent className="p-5 space-y-4 text-xs">
                {/* Identification Grid */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-3.5 rounded-lg bg-slate-50/70 border border-slate-200">
                  <div>
                    <span className="text-[10px] font-mono uppercase text-slate-400 block">
                      Approval & Request IDs
                    </span>
                    <span className="font-mono text-xs font-bold text-slate-900 block mt-0.5">
                      {activeRequest.approval_id}
                    </span>
                    <span className="font-mono text-[10px] text-slate-500 truncate block">
                      {activeRequest.request_id}
                    </span>
                  </div>

                  <div>
                    <span className="text-[10px] font-mono uppercase text-slate-400 block">
                      Target Agent & Identity
                    </span>
                    <span className="text-xs font-semibold text-slate-900 block mt-0.5">
                      {activeRequest.agent_name}
                    </span>
                    <span className="font-mono text-[11px] text-cyan-800">
                      ID: {activeRequest.agent_id}
                    </span>
                  </div>

                  <div>
                    <span className="text-[10px] font-mono uppercase text-slate-400 block">
                      Requested Tool Execution
                    </span>
                    <span className="font-mono text-xs font-bold text-slate-900 block mt-0.5">
                      {activeRequest.tool_name}
                    </span>
                  </div>

                  <div>
                    <span className="text-[10px] font-mono uppercase text-slate-400 block">
                      Risk Assessment
                    </span>
                    <div className="flex items-center gap-2 mt-0.5">
                      <span className="text-base font-bold font-mono text-slate-900">
                        {activeRequest.risk_score}
                      </span>
                      <span className="text-[11px] text-slate-400 font-mono">/ 100</span>
                      {getRiskBadge(activeRequest.risk_level)}
                    </div>
                  </div>
                </div>

                {/* Reasons for Requiring Approval */}
                <div className="space-y-1.5">
                  <span className="text-xs font-semibold text-slate-800 block">
                    Security Policy Reasons for Requiring Approval:
                  </span>
                  <ul className="space-y-1 pl-4 list-disc text-slate-700 text-xs">
                    {activeRequest.reasons.map((reason, idx) => (
                      <li key={idx}>{reason}</li>
                    ))}
                  </ul>
                </div>

                {/* Tool Arguments (Synthetic Payload) */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-800 flex items-center gap-1.5">
                      <Terminal className="w-3.5 h-3.5 text-slate-500" />
                      Requested Tool Arguments:
                    </span>
                    <Badge variant="outline" className="text-[9px] font-mono text-slate-400">
                      SYNTHETIC MOCK DATA
                    </Badge>
                  </div>
                  <pre className="p-3 rounded-md bg-slate-900 text-slate-100 font-mono text-[11px] overflow-x-auto border border-slate-800">
                    {JSON.stringify(activeRequest.arguments, null, 2)}
                  </pre>
                </div>

                {/* Prompt Context & Retrieved Context */}
                {(activeRequest.prompt_context || activeRequest.retrieved_context) && (
                  <div className="space-y-2 p-3 rounded-md bg-slate-50 border border-slate-200">
                    {activeRequest.prompt_context && (
                      <div>
                        <span className="text-[10px] font-mono uppercase text-slate-500 font-bold block mb-0.5">
                          Boundary 1 Prompt Context:
                        </span>
                        <p className="text-xs text-slate-700 font-mono bg-white p-2 rounded border border-slate-200">
                          {activeRequest.prompt_context}
                        </p>
                      </div>
                    )}

                    {activeRequest.retrieved_context && (
                      <div className="pt-2 border-t border-slate-200">
                        <span className="text-[10px] font-mono uppercase text-slate-500 font-bold block mb-0.5">
                          Retrieved Context (RAG Ingress):
                        </span>
                        <p className="text-xs text-rose-800 font-mono bg-rose-50/40 p-2 rounded border border-rose-200">
                          {activeRequest.retrieved_context}
                        </p>
                      </div>
                    )}
                  </div>
                )}

                {/* Detected Security Indicators */}
                {activeRequest.indicators && activeRequest.indicators.length > 0 && (
                  <div className="space-y-1.5">
                    <span className="text-xs font-semibold text-slate-800 flex items-center gap-1.5">
                      <ShieldAlert className="w-3.5 h-3.5 text-rose-600" />
                      Detected Security Indicators ({activeRequest.indicators.length}):
                    </span>
                    <div className="border border-slate-200 rounded-md overflow-hidden">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-slate-50 text-slate-600 border-b border-slate-200 text-[11px]">
                          <tr>
                            <th className="py-2 px-3">Type</th>
                            <th className="py-2 px-3">Severity</th>
                            <th className="py-2 px-3">Field</th>
                            <th className="py-2 px-3">Description</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                          {activeRequest.indicators.map((ind, idx) => (
                            <tr key={idx} className="hover:bg-slate-50/50">
                              <td className="py-2 px-3 font-mono font-medium text-slate-800">
                                {ind.indicator_type}
                              </td>
                              <td className="py-2 px-3">
                                {getRiskBadge(ind.severity)}
                              </td>
                              <td className="py-2 px-3 font-mono text-[11px] text-slate-500">
                                {ind.field}
                              </td>
                              <td className="py-2 px-3 text-slate-700">
                                {ind.description}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* Matched Rules */}
                {activeRequest.matched_rules && activeRequest.matched_rules.length > 0 && (
                  <div className="space-y-1.5">
                    <span className="text-xs font-semibold text-slate-800 flex items-center gap-1.5">
                      <Lock className="w-3.5 h-3.5 text-amber-600" />
                      Matched Deterministic Policy Rules:
                    </span>
                    <div className="flex flex-wrap gap-2">
                      {activeRequest.matched_rules.map((rule, idx) => (
                        <Badge
                          key={idx}
                          variant="outline"
                          className="border-slate-300 text-slate-700 bg-slate-50 py-1 px-2 text-[11px] font-mono gap-1.5"
                        >
                          <span className="font-bold text-slate-900">{rule.rule_id}</span>
                          <span className="text-slate-400">|</span>
                          <span>{rule.name}</span>
                          <span className="text-slate-400">|</span>
                          <span className="text-amber-700 font-bold">{rule.action}</span>
                        </Badge>
                      ))}
                    </div>
                  </div>
                )}

                {/* Fingerprint & Timestamps */}
                <div className="pt-3 border-t border-slate-100 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 text-[11px] text-slate-500">
                  <div className="flex items-center gap-1.5 font-mono text-[10px] text-slate-500">
                    <Fingerprint className="w-3.5 h-3.5 text-slate-400" />
                    <span>Fingerprint: {activeRequest.fingerprint.slice(0, 24)}...</span>
                  </div>
                  <span className="text-[10px] text-slate-400">
                    Created: {new Date(activeRequest.created_at).toLocaleTimeString()}
                  </span>
                </div>

                {/* STRICT READ-ONLY OPERATIONAL BOUNDARY NOTICE */}
                <div className="p-3.5 rounded-md bg-amber-50/80 border border-amber-200 text-amber-900 space-y-1">
                  <div className="flex items-center gap-1.5 font-bold text-xs">
                    <Info className="w-4 h-4 text-amber-700" />
                    <span>Read-Only SOC Review Boundary:</span>
                  </div>
                  <p className="text-[11px] leading-relaxed text-amber-800">
                    This interface is strictly designed for inspection and understanding. Authorization actions (APPROVE / REJECT) are disabled in this frontend-only phase. Real cryptographic signing will be submitted via <code>POST /api/v1/approvals/&#123;request_id&#125;</code> once the backend workflow is finalized.
                  </p>
                </div>
              </CardContent>
            </Card>
          </div>
        </div>

        {/* ================================================================== */}
        {/* SECTION D: APPROVAL LIFECYCLE HISTORY TABLE                        */}
        {/* ================================================================== */}
        <Card className="border-slate-200 bg-white shadow-xs" data-testid="approval-history-section">
          <CardHeader className="py-3 px-5 border-b border-slate-100 bg-slate-50/70 flex flex-row items-center justify-between">
            <div>
              <CardTitle className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <Clock className="w-4 h-4 text-cyan-600" />
                Approval Lifecycle History
              </CardTitle>
              <CardDescription className="text-xs text-slate-500">
                Examples of completed human-in-the-loop lifecycle states (APPROVED, REJECTED, EXPIRED).
              </CardDescription>
            </div>
            <Badge
              variant="outline"
              className="text-[10px] bg-slate-100 text-slate-600 border-slate-300 font-mono"
            >
              HISTORICAL SIMULATED RECORDS
            </Badge>
          </CardHeader>

          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-slate-600 border-b border-slate-200 text-[11px]">
                  <tr>
                    <th className="py-2.5 px-4">Approval ID</th>
                    <th className="py-2.5 px-4">Agent</th>
                    <th className="py-2.5 px-4">Requested Tool</th>
                    <th className="py-2.5 px-4">Final Status</th>
                    <th className="py-2.5 px-4">Decided By</th>
                    <th className="py-2.5 px-4">Decision Reason</th>
                    <th className="py-2.5 px-4">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {MOCK_APPROVAL_REQUESTS.filter((r) => r.status !== 'PENDING').map((r) => (
                    <tr key={r.approval_id} className="hover:bg-slate-50/50">
                      <td className="py-2.5 px-4 font-mono font-medium text-slate-900">
                        {r.approval_id}
                      </td>
                      <td className="py-2.5 px-4 text-slate-700">
                        {r.agent_name}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-slate-600">
                        {r.tool_name}
                      </td>
                      <td className="py-2.5 px-4">
                        {getStatusBadge(r.status)}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-slate-600">
                        {r.decided_by || 'System Auto-Timeout'}
                      </td>
                      <td className="py-2.5 px-4 text-slate-600 max-w-xs truncate" title={r.decision_reason}>
                        {r.decision_reason || 'N/A'}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[10px] text-slate-400">
                        {r.decided_at ? new Date(r.decided_at).toLocaleTimeString() : 'N/A'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      </div>
    </PageContainer>
  );
}
