import React, { useState, useEffect, useCallback, useRef } from 'react';
import { PageContainer } from '@/components/layout/PageContainer';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
  DialogClose,
} from '@/components/ui/dialog';
import { EmptyState, LoadingState, ErrorState } from '@/components/ui/state-feedback';
import { aegisBaselineApi } from '@/api';
import type { AuditEvent } from '@/types';
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Clock,
  Filter,
  Info,
  Radio,
  RefreshCw,
  RotateCcw,
  Server,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';

// ============================================================================
// Types
// ============================================================================

type GatewayStatus = 'CHECKING' | 'CONNECTED' | 'UNAVAILABLE';

interface SeverityCounts {
  critical: number;
  error: number;
  warning: number;
  info: number;
}

const PAGE_SIZE = 10;

// Safe date formatter
function formatTimestamp(isoString: string): string {
  try {
    const d = new Date(isoString);
    if (isNaN(d.getTime())) return isoString || 'N/A';
    return d.toLocaleString('en-US', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  } catch {
    return isoString || 'N/A';
  }
}

// Severity badge mapper
function getSeverityBadgeVariant(severity: string) {
  switch (severity?.toUpperCase()) {
    case 'CRITICAL':
      return 'critical';
    case 'ERROR':
      return 'high';
    case 'WARNING':
      return 'mid';
    case 'INFO':
    default:
      return 'default';
  }
}

// ============================================================================
// Main Component
// ============================================================================

export function LiveMonitorPage() {
  // 1. Gateway Status
  const [gatewayStatus, setGatewayStatus] = useState<GatewayStatus>('CHECKING');

  // 2. Audit Stream State
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [totalEvents, setTotalEvents] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [lastSynced, setLastSynced] = useState<Date | null>(null);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);

  // 3. Filter Controls State (form inputs)
  const [selectedSeverity, setSelectedSeverity] = useState<string>('ALL');
  const [eventTypeInput, setEventTypeInput] = useState<string>('');

  // 4. Active Applied Filter State (what is currently sent to API)
  const [appliedSeverity, setAppliedSeverity] = useState<string>('');
  const [appliedEventType, setAppliedEventType] = useState<string>('');

  // 5. Pagination State
  const [offset, setOffset] = useState<number>(0);

  // 6. Manual Refresh / Retry Trigger (Incremented to force refetch without filter/offset change)
  const [fetchTrigger, setFetchTrigger] = useState<number>(0);

  // 7. Selected Event for Details Modal
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);

  // 8. Refs for lifecycle management, request generations, and aborting in-flight requests
  const isMounted = useRef<boolean>(true);
  const activeAbortController = useRef<AbortController | null>(null);
  const latestRequestId = useRef<number>(0);

  // --------------------------------------------------------------------------
  // Lifecycle: Mount / Unmount tracking
  // --------------------------------------------------------------------------
  useEffect(() => {
    isMounted.current = true;
    return () => {
      isMounted.current = false;
      if (activeAbortController.current) {
        activeAbortController.current.abort();
      }
    };
  }, []);

  // --------------------------------------------------------------------------
  // Single-Source Data Fetching Effect
  // Responds to filter state changes, pagination offset, or manual trigger
  // --------------------------------------------------------------------------
  useEffect(() => {
    // Increment generation ID to prevent stale asynchronous response overwrites
    const currentRequestId = ++latestRequestId.current;

    // Abort previous in-flight request if any
    if (activeAbortController.current) {
      activeAbortController.current.abort();
    }
    const controller = new AbortController();
    activeAbortController.current = controller;

    setLoading(true);
    setError(null);
    setIsRefreshing(true);

    const executeFetch = async () => {
      // 1. Probing Gateway Health
      try {
        await aegisBaselineApi.getHealth(controller.signal);
        if (isMounted.current && currentRequestId === latestRequestId.current) {
          setGatewayStatus('CONNECTED');
        }
      } catch (err: unknown) {
        if (
          isMounted.current &&
          currentRequestId === latestRequestId.current &&
          !controller.signal.aborted
        ) {
          setGatewayStatus('UNAVAILABLE');
        }
      }

      // 2. Fetching Audit Events
      try {
        const params: {
          limit: number;
          offset: number;
          severity?: string;
          event_type?: string;
        } = {
          limit: PAGE_SIZE,
          offset,
        };

        if (appliedSeverity && appliedSeverity !== 'ALL') {
          params.severity = appliedSeverity;
        }
        if (appliedEventType.trim()) {
          params.event_type = appliedEventType.trim();
        }

        const res = await aegisBaselineApi.getAuditEvents(params, controller.signal);

        // Strict guard: verify mounted, current request generation, and not aborted
        if (
          isMounted.current &&
          currentRequestId === latestRequestId.current &&
          !controller.signal.aborted
        ) {
          setEvents(res?.items || []);
          setTotalEvents(typeof res?.total === 'number' ? res.total : 0);
          setLastSynced(new Date());
          setLoading(false);
          setIsRefreshing(false);
        }
      } catch (err: unknown) {
        // Only update error if this remains the active request generation
        if (
          isMounted.current &&
          currentRequestId === latestRequestId.current &&
          !controller.signal.aborted
        ) {
          const errorMsg =
            err instanceof Error
              ? err.message
              : 'Failed to retrieve telemetry from GET /api/v1/audit/events.';
          setError(errorMsg);
          setEvents([]);
          setTotalEvents(0);
          setLoading(false);
          setIsRefreshing(false);
        }
      }
    };

    executeFetch();

    return () => {
      controller.abort();
    };
  }, [appliedSeverity, appliedEventType, offset, fetchTrigger]);

  // --------------------------------------------------------------------------
  // Handlers (Update state only; useEffect is the single source for fetching)
  // --------------------------------------------------------------------------
  const handleApplyFilter = () => {
    const nextSeverity = selectedSeverity === 'ALL' ? '' : selectedSeverity;
    const nextEventType = eventTypeInput.trim();

    if (nextSeverity === appliedSeverity && nextEventType === appliedEventType && offset === 0) {
      // Re-trigger fetch if filter parameters are unchanged
      setFetchTrigger((prev) => prev + 1);
    } else {
      setAppliedSeverity(nextSeverity);
      setAppliedEventType(nextEventType);
      setOffset(0);
    }
  };

  const handleResetFilter = () => {
    setSelectedSeverity('ALL');
    setEventTypeInput('');

    if (appliedSeverity === '' && appliedEventType === '' && offset === 0) {
      setFetchTrigger((prev) => prev + 1);
    } else {
      setAppliedSeverity('');
      setAppliedEventType('');
      setOffset(0);
    }
  };

  const handlePageChange = (newOffset: number) => {
    setOffset(newOffset);
  };

  const handleRefresh = () => {
    setFetchTrigger((prev) => prev + 1);
  };

  // --------------------------------------------------------------------------
  // Computed Severity Breakdown (Derived STRICTLY from current loaded items)
  // --------------------------------------------------------------------------
  const severityCounts: SeverityCounts = events.reduce(
    (acc, evt) => {
      const sev = evt.severity?.toUpperCase();
      if (sev === 'CRITICAL') acc.critical++;
      else if (sev === 'ERROR') acc.error++;
      else if (sev === 'WARNING') acc.warning++;
      else if (sev === 'INFO') acc.info++;
      return acc;
    },
    { critical: 0, error: 0, warning: 0, info: 0 }
  );

  const formattedSyncTime = lastSynced
    ? lastSynced.toLocaleTimeString('en-US', { hour12: false })
    : 'Never';

  // Pagination bounds
  const startItemIndex = totalEvents > 0 ? offset + 1 : 0;
  const endItemIndex = Math.min(offset + PAGE_SIZE, totalEvents);
  const isFirstPage = offset === 0;
  const isLastPage = offset + PAGE_SIZE >= totalEvents || events.length === 0;

  return (
    <PageContainer
      title="Live Security Monitor"
      description="Continuous telemetry stream of agent-to-tool invocations, dual-boundary interceptions, and risk triage scores."
      tag="Live SOC Stream"
      actions={
        <div className="flex items-center gap-3">
          {/* Gateway Status Badge */}
          <div className="flex items-center gap-2">
            {gatewayStatus === 'CHECKING' && (
              <Badge variant="outline" className="text-slate-600 bg-slate-50 border-slate-200 gap-1.5 py-1">
                <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
                <span>Checking Gateway</span>
              </Badge>
            )}
            {gatewayStatus === 'CONNECTED' && (
              <Badge variant="cyan" className="bg-emerald-50 text-emerald-700 border-emerald-200 gap-1.5 py-1">
                <span className="w-2 h-2 rounded-full bg-emerald-500" />
                <span>Gateway Connected</span>
              </Badge>
            )}
            {gatewayStatus === 'UNAVAILABLE' && (
              <Badge variant="critical" className="gap-1.5 py-1">
                <span className="w-2 h-2 rounded-full bg-rose-500 animate-ping" />
                <span>Gateway Unavailable</span>
              </Badge>
            )}
          </div>

          {/* Last Synced */}
          <div className="hidden sm:flex items-center gap-1.5 text-xs text-slate-500 font-mono">
            <Clock className="w-3.5 h-3.5 text-slate-400" />
            <span>Synced: {formattedSyncTime}</span>
          </div>

          {/* Manual Refresh */}
          <Button
            variant="outline"
            size="sm"
            onClick={handleRefresh}
            disabled={isRefreshing}
            className="text-xs"
          >
            <RefreshCw className={`w-3.5 h-3.5 mr-1.5 ${isRefreshing ? 'animate-spin' : ''}`} />
            Refresh Stream
          </Button>
        </div>
      }
    >
      <div className="space-y-6">
        {/* ================================================================== */}
        {/* SECTION 1: MONITORING SUMMARY CARDS (Strictly derived metrics)     */}
        {/* ================================================================== */}
        <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
          {/* Card 1: Total Events Recorded */}
          <Card className="col-span-1 md:col-span-1 bg-white border-slate-200 shadow-xs">
            <CardContent className="p-3.5">
              <div className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">
                Total Events
              </div>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="text-xl font-bold font-mono text-slate-900">{totalEvents}</span>
                <Activity className="w-4 h-4 text-cyan-600" />
              </div>
              <div className="text-[10px] text-slate-400 mt-0.5">Recorded in audit log</div>
            </CardContent>
          </Card>

          {/* Card 2: Loaded in View */}
          <Card className="col-span-1 md:col-span-1 bg-white border-slate-200 shadow-xs">
            <CardContent className="p-3.5">
              <div className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">
                Current View
              </div>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="text-xl font-bold font-mono text-slate-900">{events.length}</span>
                <Radio className="w-4 h-4 text-slate-400" />
              </div>
              <div className="text-[10px] text-slate-400 mt-0.5">Events on this page</div>
            </CardContent>
          </Card>

          {/* Card 3: CRITICAL (In Current View) */}
          <Card className="col-span-1 md:col-span-1 bg-white border-slate-200 shadow-xs">
            <CardContent className="p-3.5">
              <div className="text-[11px] font-medium text-rose-600 uppercase tracking-wider flex items-center gap-1">
                <AlertOctagon className="w-3 h-3 text-rose-500" />
                Critical
              </div>
              <div className="mt-1">
                <span className="text-xl font-bold font-mono text-rose-700">{severityCounts.critical}</span>
              </div>
              <div className="text-[10px] text-slate-400 mt-0.5">In current page</div>
            </CardContent>
          </Card>

          {/* Card 4: ERROR (In Current View) */}
          <Card className="col-span-1 md:col-span-1 bg-white border-slate-200 shadow-xs">
            <CardContent className="p-3.5">
              <div className="text-[11px] font-medium text-orange-600 uppercase tracking-wider flex items-center gap-1">
                <AlertTriangle className="w-3 h-3 text-orange-500" />
                Error
              </div>
              <div className="mt-1">
                <span className="text-xl font-bold font-mono text-orange-700">{severityCounts.error}</span>
              </div>
              <div className="text-[10px] text-slate-400 mt-0.5">In current page</div>
            </CardContent>
          </Card>

          {/* Card 5: WARNING (In Current View) */}
          <Card className="col-span-1 md:col-span-1 bg-white border-slate-200 shadow-xs">
            <CardContent className="p-3.5">
              <div className="text-[11px] font-medium text-amber-600 uppercase tracking-wider flex items-center gap-1">
                <AlertTriangle className="w-3 h-3 text-amber-500" />
                Warning
              </div>
              <div className="mt-1">
                <span className="text-xl font-bold font-mono text-amber-700">{severityCounts.warning}</span>
              </div>
              <div className="text-[10px] text-slate-400 mt-0.5">In current page</div>
            </CardContent>
          </Card>

          {/* Card 6: INFO (In Current View) */}
          <Card className="col-span-1 md:col-span-1 bg-white border-slate-200 shadow-xs">
            <CardContent className="p-3.5">
              <div className="text-[11px] font-medium text-slate-600 uppercase tracking-wider flex items-center gap-1">
                <Info className="w-3 h-3 text-cyan-600" />
                Info
              </div>
              <div className="mt-1">
                <span className="text-xl font-bold font-mono text-slate-700">{severityCounts.info}</span>
              </div>
              <div className="text-[10px] text-slate-400 mt-0.5">In current page</div>
            </CardContent>
          </Card>
        </div>

        {/* ================================================================== */}
        {/* SECTION 2: FILTERS BAR                                             */}
        {/* ================================================================== */}
        <Card className="bg-slate-50/70 border-slate-200">
          <CardContent className="p-4">
            <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-3">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-700">
                  <Filter className="w-3.5 h-3.5 text-cyan-600" />
                  <span>Filter Telemetry:</span>
                </div>

                {/* Severity Dropdown */}
                <div className="flex items-center gap-1.5">
                  <label htmlFor="severity-filter" className="text-xs text-slate-600 font-medium">
                    Severity:
                  </label>
                  <select
                    id="severity-filter"
                    aria-label="Filter by severity"
                    value={selectedSeverity}
                    onChange={(e) => setSelectedSeverity(e.target.value)}
                    className="h-8 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-800 shadow-xs focus:outline-none focus:ring-1 focus:ring-cyan-500"
                  >
                    <option value="ALL">ALL SEVERITIES</option>
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="ERROR">ERROR</option>
                    <option value="WARNING">WARNING</option>
                    <option value="INFO">INFO</option>
                  </select>
                </div>

                {/* Event Type Filter */}
                <div className="flex items-center gap-1.5">
                  <label htmlFor="event-type-filter" className="text-xs text-slate-600 font-medium">
                    Event Type:
                  </label>
                  <Input
                    id="event-type-filter"
                    aria-label="Filter by event type"
                    placeholder="e.g. TOOL_CALL, POLICY_VIOLATION"
                    value={eventTypeInput}
                    onChange={(e) => setEventTypeInput(e.target.value)}
                    className="h-8 w-44 sm:w-56 text-xs bg-white"
                  />
                </div>
              </div>

              {/* Action Buttons */}
              <div className="flex items-center gap-2">
                <Button
                  variant="default"
                  size="sm"
                  onClick={handleApplyFilter}
                  className="h-8 text-xs font-medium"
                >
                  <Filter className="w-3.5 h-3.5 mr-1.5" />
                  Apply Filter
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={handleResetFilter}
                  className="h-8 text-xs text-slate-600 hover:text-slate-800"
                >
                  <RotateCcw className="w-3.5 h-3.5 mr-1.5" />
                  Reset
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* ================================================================== */}
        {/* SECTION 3: AUDIT EVENTS TABLE & STATES                             */}
        {/* ================================================================== */}
        <Card className="border-slate-200">
          <CardHeader className="py-4 border-b border-slate-100 flex flex-row items-center justify-between">
            <div>
              <CardTitle className="text-sm font-semibold flex items-center gap-2">
                <Radio className="w-4 h-4 text-cyan-600 animate-pulse" />
                Audit Event Telemetry Stream
              </CardTitle>
              <CardDescription className="text-xs">
                Querying <code className="font-mono text-cyan-700 bg-cyan-50 px-1 py-0.5 rounded">GET /api/v1/audit/events</code> with pagination and parameter filters.
              </CardDescription>
            </div>
            <div className="text-xs text-slate-500 font-mono">
              Limit: {PAGE_SIZE} | Offset: {offset}
            </div>
          </CardHeader>

          <CardContent className="p-0">
            {/* Loading State */}
            {loading && (
              <div className="p-12">
                <LoadingState
                  message="Loading audit telemetry..."
                  description="Synchronizing real-time event log with security gateway."
                />
              </div>
            )}

            {/* Error State */}
            {!loading && error && (
              <div className="p-6">
                <ErrorState
                  title="Audit Stream Unavailable"
                  message={error}
                  onRetry={() => setFetchTrigger((prev) => prev + 1)}
                />
              </div>
            )}

            {/* Empty State */}
            {!loading && !error && events.length === 0 && (
              <div className="p-12">
                <EmptyState
                  icon={<Activity className="w-8 h-8 text-cyan-600" />}
                  title="No Audit Events Found"
                  description={
                    appliedSeverity || appliedEventType
                      ? "No events match the selected filter criteria. Try adjusting or resetting your filter parameters."
                      : "The security gateway audit log is currently empty. Telemetry will appear as agents initiate tool executions."
                  }
                  actionText={appliedSeverity || appliedEventType ? "Reset Filters" : undefined}
                  onAction={appliedSeverity || appliedEventType ? handleResetFilter : undefined}
                />
              </div>
            )}

            {/* Populated Table */}
            {!loading && !error && events.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50/75 text-slate-700">
                      <th className="py-2.5 px-4 font-semibold">Timestamp</th>
                      <th className="py-2.5 px-4 font-semibold">Severity</th>
                      <th className="py-2.5 px-4 font-semibold">Event Type</th>
                      <th className="py-2.5 px-4 font-semibold">Actor</th>
                      <th className="py-2.5 px-4 font-semibold">Target / Request ID</th>
                      <th className="py-2.5 px-4 font-semibold text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {events.map((evt) => {
                      const toolName = evt.details && typeof evt.details === 'object' && 'tool_name' in evt.details
                        ? String(evt.details.tool_name)
                        : null;

                      return (
                        <tr key={evt.id} className="hover:bg-slate-50/70 transition-colors">
                          {/* Timestamp */}
                          <td className="py-3 px-4 font-mono text-[11px] text-slate-600 whitespace-nowrap">
                            {formatTimestamp(evt.event_timestamp)}
                          </td>

                          {/* Severity Badge */}
                          <td className="py-3 px-4 whitespace-nowrap">
                            <Badge
                              variant={getSeverityBadgeVariant(evt.severity)}
                              className="text-[10px] font-bold"
                            >
                              {evt.severity || 'UNKNOWN'}
                            </Badge>
                          </td>

                          {/* Event Type */}
                          <td className="py-3 px-4 font-mono text-[11px] font-medium text-slate-900 whitespace-nowrap">
                            {evt.event_type}
                          </td>

                          {/* Actor */}
                          <td className="py-3 px-4 text-slate-700 whitespace-nowrap">
                            <span className="font-semibold text-slate-800">{evt.actor_type || 'SYSTEM'}</span>
                            <span className="text-slate-400 mx-1">:</span>
                            <span className="font-mono text-[11px] text-slate-600">{evt.actor_id || 'anonymous'}</span>
                          </td>

                          {/* Target Tool / Request ID */}
                          <td className="py-3 px-4 font-mono text-[11px] text-slate-600 whitespace-nowrap">
                            {toolName ? (
                              <span className="text-cyan-700 font-semibold">{toolName}</span>
                            ) : evt.request_id ? (
                              <span className="text-slate-500" title={evt.request_id}>
                                {evt.request_id.slice(0, 8)}...
                              </span>
                            ) : (
                              <span className="text-slate-400">N/A</span>
                            )}
                          </td>

                          {/* Action Button */}
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => setSelectedEvent(evt)}
                              className="h-7 px-2.5 text-[11px] text-cyan-700 border-cyan-200 hover:bg-cyan-50"
                            >
                              View Details
                            </Button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>

          {/* ================================================================ */}
          {/* SECTION 4: PAGINATION CONTROLS                                   */}
          {/* ================================================================ */}
          {!loading && !error && totalEvents > 0 && (
            <div className="py-3 px-4 border-t border-slate-100 flex flex-col sm:flex-row items-center justify-between gap-3 bg-slate-50/50">
              <div className="text-xs text-slate-600" data-testid="pagination-summary">
                Showing {startItemIndex} to {endItemIndex} of {totalEvents} events
              </div>

              <div className="flex items-center gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => handlePageChange(Math.max(0, offset - PAGE_SIZE))}
                  disabled={isFirstPage}
                  className="h-8 text-xs text-slate-700"
                >
                  <ChevronLeft className="w-3.5 h-3.5 mr-1" />
                  Previous
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => handlePageChange(offset + PAGE_SIZE)}
                  disabled={isLastPage}
                  className="h-8 text-xs text-slate-700"
                >
                  Next
                  <ChevronRight className="w-3.5 h-3.5 ml-1" />
                </Button>
              </div>
            </div>
          )}
        </Card>
      </div>

      {/* ==================================================================== */}
      {/* SECTION 5: EVENT DETAILS MODAL DIALOG                                */}
      {/* ==================================================================== */}
      <Dialog open={!!selectedEvent} onOpenChange={(open) => !open && setSelectedEvent(null)}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <div className="flex items-center justify-between pr-4">
              <DialogTitle className="flex items-center gap-2 text-base font-bold text-slate-900">
                <Shield className="w-4 h-4 text-cyan-600" />
                Audit Record Details
              </DialogTitle>
            </div>
            <DialogDescription className="text-xs text-slate-500">
              Immutable telemetry record captured at the security gateway boundary.
            </DialogDescription>
          </DialogHeader>

          {selectedEvent && (
            <div className="space-y-4 py-2 text-xs">
              {/* Record Summary Grid */}
              <div className="grid grid-cols-2 gap-3 p-3 rounded-lg bg-slate-50 border border-slate-200">
                <div>
                  <span className="text-[11px] font-medium text-slate-500 block">Event ID:</span>
                  <span className="font-mono text-slate-800 break-all select-all font-semibold">
                    {selectedEvent.id}
                  </span>
                </div>
                <div>
                  <span className="text-[11px] font-medium text-slate-500 block">Event Timestamp:</span>
                  <span className="font-mono text-slate-800">
                    {formatTimestamp(selectedEvent.event_timestamp)}
                  </span>
                </div>
                <div>
                  <span className="text-[11px] font-medium text-slate-500 block">Event Type:</span>
                  <span className="font-mono font-bold text-cyan-800">{selectedEvent.event_type}</span>
                </div>
                <div>
                  <span className="text-[11px] font-medium text-slate-500 block">Severity:</span>
                  <Badge variant={getSeverityBadgeVariant(selectedEvent.severity)} className="mt-0.5 text-[10px]">
                    {selectedEvent.severity}
                  </Badge>
                </div>
                <div>
                  <span className="text-[11px] font-medium text-slate-500 block">Actor Identity:</span>
                  <span className="font-mono text-slate-800">
                    {selectedEvent.actor_type}: {selectedEvent.actor_id}
                  </span>
                </div>
                <div>
                  <span className="text-[11px] font-medium text-slate-500 block">Request ID:</span>
                  <span className="font-mono text-slate-800 break-all">
                    {selectedEvent.request_id || 'N/A'}
                  </span>
                </div>
                <div>
                  <span className="text-[11px] font-medium text-slate-500 block">Client IP:</span>
                  <span className="font-mono text-slate-800">
                    {selectedEvent.client_ip || 'N/A'}
                  </span>
                </div>
              </div>

              {/* Details JSON Inspection */}
              <div>
                <span className="text-xs font-semibold text-slate-800 block mb-1.5">
                  Payload & Context Details (`details`):
                </span>
                <div className="rounded-lg bg-slate-900 text-slate-100 p-3 font-mono text-[11px] overflow-auto max-h-56 border border-slate-800">
                  {selectedEvent.details && Object.keys(selectedEvent.details).length > 0 ? (
                    <pre className="whitespace-pre-wrap break-all">
                      {JSON.stringify(selectedEvent.details, null, 2)}
                    </pre>
                  ) : (
                    <span className="text-slate-500 italic">No additional details recorded for this event.</span>
                  )}
                </div>
              </div>
            </div>
          )}

          <DialogFooter>
            <DialogClose asChild>
              <Button variant="outline" size="sm" onClick={() => setSelectedEvent(null)}>
                Close Record
              </Button>
            </DialogClose>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </PageContainer>
  );
}
