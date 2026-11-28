import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { LiveMonitorPage } from '@/pages/LiveMonitorPage';
import { aegisBaselineApi } from '@/api';
import type { AuditEvent } from '@/types';

const mockAuditEvents: AuditEvent[] = [
  {
    id: 'evt_crit_001',
    event_timestamp: '2026-11-28T18:45:10Z',
    event_type: 'TOOL_INSPECTION_FAILED',
    severity: 'CRITICAL',
    actor_type: 'AGENT',
    actor_id: 'agt_finance_01',
    request_id: 'req_8f7b3a2c-1122-3344-5566-778899aabbcc',
    details: {
      tool_name: 'database_exec_sql',
      violation: 'SQL_INJECTION',
      risk_score: 95,
      query: 'DROP TABLE accounts;--',
    },
    client_ip: '10.0.4.12',
  },
  {
    id: 'evt_warn_002',
    event_timestamp: '2026-11-28T18:44:02Z',
    event_type: 'RATE_LIMIT_WARNING',
    severity: 'WARNING',
    actor_type: 'AGENT',
    actor_id: 'agt_support_02',
    request_id: 'req_3a1d9e5f-aabb-ccdd-eeff-001122334455',
    details: {
      tool_name: 'zendesk_search',
      current_rpm: 88,
      threshold: 80,
    },
    client_ip: '10.0.4.15',
  },
  {
    id: 'evt_info_003',
    event_timestamp: '2026-11-28T18:43:15Z',
    event_type: 'TOOL_CALL_EXECUTED',
    severity: 'INFO',
    actor_type: 'USER',
    actor_id: 'soc_admin_01',
    request_id: 'req_99887766-0011-2233-4455-66778899aabb',
    details: {
      tool_name: 'system_status',
    },
    client_ip: '127.0.0.1',
  },
  {
    id: 'evt_err_004',
    event_timestamp: '2026-11-28T18:42:00Z',
    event_type: 'EGRESS_VIOLATION',
    severity: 'ERROR',
    actor_type: 'AGENT',
    actor_id: 'agt_scraper_09',
    request_id: 'req_12345678-aaaa-bbbb-cccc-ddddeeeeffff',
    details: {
      target_host: 'untrusted-sink.xyz',
    },
    client_ip: '10.0.4.19',
  },
];

describe('LiveMonitorPage Component', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  // --------------------------------------------------------------------------
  // TEST 1: Initial Loading State
  // --------------------------------------------------------------------------
  it('renders initial loading state and probing indicator', () => {
    // Keep requests pending
    vi.spyOn(aegisBaselineApi, 'getHealth').mockImplementation(() => new Promise(() => {}));
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockImplementation(() => new Promise(() => {}));

    render(
      <MemoryRouter>
        <LiveMonitorPage />
      </MemoryRouter>
    );

    expect(screen.getByText('Loading audit telemetry...')).toBeInTheDocument();
    expect(screen.getByText('Checking Gateway')).toBeInTheDocument();
    expect(screen.getByText('Live Security Monitor')).toBeInTheDocument();
  });

  // --------------------------------------------------------------------------
  // TEST 2: Successful Event List Renders
  // --------------------------------------------------------------------------
  it('renders successful event list with correct table headers and event data', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({
      items: mockAuditEvents,
      total: 4,
    });

    render(
      <MemoryRouter>
        <LiveMonitorPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      // Gateway status
      expect(screen.getByText('Gateway Connected')).toBeInTheDocument();

      // Summary counts derived from items and total
      expect(screen.getByText('Total Events')).toBeInTheDocument();
      expect(screen.getAllByText('4').length).toBeGreaterThanOrEqual(2);
      expect(screen.getByText('Current View')).toBeInTheDocument();

      // Severity counts in view: 1 Critical, 1 Error, 1 Warning, 1 Info
      expect(screen.getByText('Critical')).toBeInTheDocument();
      expect(screen.getByText('Error')).toBeInTheDocument();
      expect(screen.getByText('Warning')).toBeInTheDocument();
      expect(screen.getByText('Info')).toBeInTheDocument();

      // Table headers
      expect(screen.getByText('Timestamp')).toBeInTheDocument();
      expect(screen.getByText('Severity')).toBeInTheDocument();
      expect(screen.getByText('Event Type')).toBeInTheDocument();
      expect(screen.getByText('Actor')).toBeInTheDocument();
      expect(screen.getByText('Target / Request ID')).toBeInTheDocument();
      expect(screen.getByText('Actions')).toBeInTheDocument();

      // Event rows
      expect(screen.getByText('TOOL_INSPECTION_FAILED')).toBeInTheDocument();
      expect(screen.getByText('RATE_LIMIT_WARNING')).toBeInTheDocument();
      expect(screen.getByText('TOOL_CALL_EXECUTED')).toBeInTheDocument();
      expect(screen.getByText('EGRESS_VIOLATION')).toBeInTheDocument();

      // Actor & tools
      expect(screen.getByText('agt_finance_01')).toBeInTheDocument();
      expect(screen.getByText('database_exec_sql')).toBeInTheDocument();
      expect(screen.getByText('zendesk_search')).toBeInTheDocument();
    });
  });

  // --------------------------------------------------------------------------
  // TEST 3: Empty Event List Renders Empty State
  // --------------------------------------------------------------------------
  it('renders appropriate empty state when event list is empty', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({
      items: [],
      total: 0,
    });

    render(
      <MemoryRouter>
        <LiveMonitorPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('No Audit Events Found')).toBeInTheDocument();
      expect(
        screen.getByText(/The security gateway audit log is currently empty/i)
      ).toBeInTheDocument();
      expect(screen.queryByRole('table')).not.toBeInTheDocument();
    });
  });

  // --------------------------------------------------------------------------
  // TEST 4: API Failure Renders Error Banner and Retry Button
  // --------------------------------------------------------------------------
  it('renders error banner and retry button on API failure', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockRejectedValue(
      new Error('Internal Gateway Error (500)')
    );

    render(
      <MemoryRouter>
        <LiveMonitorPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('Audit Stream Unavailable')).toBeInTheDocument();
      expect(screen.getByText('Internal Gateway Error (500)')).toBeInTheDocument();
      expect(screen.getByText('Retry Request')).toBeInTheDocument();
    });
  });

  // --------------------------------------------------------------------------
  // TEST 5: Severity Filter Triggers API Call With Parameter
  // --------------------------------------------------------------------------
  it('triggers API call with severity parameter when severity filter is applied', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    const auditSpy = vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({
      items: [mockAuditEvents[0]],
      total: 1,
    });

    render(
      <MemoryRouter>
        <LiveMonitorPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('Live Security Monitor')).toBeInTheDocument();
    });

    // Change severity selector to CRITICAL
    const severitySelect = screen.getByLabelText('Filter by severity');
    fireEvent.change(severitySelect, { target: { value: 'CRITICAL' } });

    // Click Apply Filter
    const applyButton = screen.getByText('Apply Filter');
    fireEvent.click(applyButton);

    await waitFor(() => {
      expect(auditSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          severity: 'CRITICAL',
          offset: 0,
          limit: 10,
        }),
        expect.any(AbortSignal)
      );
    });
  });

  // --------------------------------------------------------------------------
  // TEST 6: Event Type Filter Triggers API Call With Parameter
  // --------------------------------------------------------------------------
  it('triggers API call with event_type parameter when event type filter is applied', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    const auditSpy = vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({
      items: [mockAuditEvents[0]],
      total: 1,
    });

    render(
      <MemoryRouter>
        <LiveMonitorPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('Live Security Monitor')).toBeInTheDocument();
    });

    // Enter event type
    const eventTypeInput = screen.getByLabelText('Filter by event type');
    fireEvent.change(eventTypeInput, { target: { value: 'TOOL_INSPECTION_FAILED' } });

    // Click Apply Filter
    fireEvent.click(screen.getByText('Apply Filter'));

    await waitFor(() => {
      expect(auditSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          event_type: 'TOOL_INSPECTION_FAILED',
          offset: 0,
          limit: 10,
        }),
        expect.any(AbortSignal)
      );
    });
  });

  // --------------------------------------------------------------------------
  // TEST 7: Pagination Next Button Triggers API Call With Updated Offset
  // --------------------------------------------------------------------------
  it('triggers API call with updated offset when clicking next page', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    const tenEvents = Array.from({ length: 10 }, (_, i) => ({
      ...mockAuditEvents[0],
      id: `evt_mock_${i}`,
    }));

    const auditSpy = vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({
      items: tenEvents,
      total: 25,
    });

    render(
      <MemoryRouter>
        <LiveMonitorPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('Showing 1 to 10 of 25 events')).toBeInTheDocument();
    });

    // Next button should be enabled
    const nextBtn = screen.getByText('Next');
    expect(nextBtn).toBeEnabled();

    // Click Next
    fireEvent.click(nextBtn);

    await waitFor(() => {
      expect(auditSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          offset: 10,
          limit: 10,
        }),
        expect.any(AbortSignal)
      );
    });
  });

  // --------------------------------------------------------------------------
  // TEST 8: Retry Button Re-Fetches Data After Failure
  // --------------------------------------------------------------------------
  it('re-fetches data when clicking retry button after failure', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    const auditSpy = vi
      .spyOn(aegisBaselineApi, 'getAuditEvents')
      .mockRejectedValueOnce(new Error('Network timeout'))
      .mockResolvedValueOnce({
        items: [mockAuditEvents[0]],
        total: 1,
      });

    render(
      <MemoryRouter>
        <LiveMonitorPage />
      </MemoryRouter>
    );

    // Verify error state
    await waitFor(() => {
      expect(screen.getByText('Audit Stream Unavailable')).toBeInTheDocument();
      expect(screen.getByText('Network timeout')).toBeInTheDocument();
    });

    expect(auditSpy).toHaveBeenCalledTimes(1);

    // Click Retry Request
    fireEvent.click(screen.getByText('Retry Request'));

    // Verify recovery
    await waitFor(() => {
      expect(screen.getByText('TOOL_INSPECTION_FAILED')).toBeInTheDocument();
    });

    expect(auditSpy).toHaveBeenCalledTimes(2);
  });

  // --------------------------------------------------------------------------
  // TEST 9: Component Unmount Aborts In-Flight Requests
  // --------------------------------------------------------------------------
  it('aborts in-flight request when component unmounts', async () => {
    let capturedSignal: AbortSignal | undefined;

    vi.spyOn(aegisBaselineApi, 'getHealth').mockImplementation((signal) => {
      capturedSignal = signal;
      return new Promise(() => {}); // never resolves
    });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockImplementation((_, signal) => {
      capturedSignal = signal;
      return new Promise(() => {});
    });

    const { unmount } = render(
      <MemoryRouter>
        <LiveMonitorPage />
      </MemoryRouter>
    );

    expect(capturedSignal).toBeDefined();
    expect(capturedSignal?.aborted).toBe(false);

    // Unmount
    unmount();

    expect(capturedSignal?.aborted).toBe(true);
  });

  // --------------------------------------------------------------------------
  // TEST 10: Does NOT Display Fabricated Statistics
  // --------------------------------------------------------------------------
  it('does NOT display fabricated statistics or unverified operational metrics', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({
      items: mockAuditEvents,
      total: 4,
    });

    render(
      <MemoryRouter>
        <LiveMonitorPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('TOOL_INSPECTION_FAILED')).toBeInTheDocument();
    });

    // Check for absence of fabricated statistics
    expect(screen.queryByText(/Total attacks blocked/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Average latency/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Active agents count/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Requests per second/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/99\.9% uptime/i)).not.toBeInTheDocument();
    expect(screen.queryByText('146 Blocked')).not.toBeInTheDocument();
  });

  // --------------------------------------------------------------------------
  // BONUS TEST: Event Details Dialog
  // --------------------------------------------------------------------------
  it('opens and closes event details modal showing full event telemetry', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({
      items: [mockAuditEvents[0]],
      total: 1,
    });

    render(
      <MemoryRouter>
        <LiveMonitorPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('TOOL_INSPECTION_FAILED')).toBeInTheDocument();
    });

    // Click "View Details"
    const viewDetailsButtons = screen.getAllByText('View Details');
    fireEvent.click(viewDetailsButtons[0]);

    // Dialog should open
    await waitFor(() => {
      expect(screen.getByText('Audit Record Details')).toBeInTheDocument();
      expect(screen.getByText('evt_crit_001')).toBeInTheDocument();
      expect(screen.getByText('10.0.4.12')).toBeInTheDocument();
      expect(screen.getByText(/SQL_INJECTION/)).toBeInTheDocument();
    });

    // Close Dialog
    fireEvent.click(screen.getByText('Close Record'));

    await waitFor(() => {
      expect(screen.queryByText('Audit Record Details')).not.toBeInTheDocument();
    });
  });

  // --------------------------------------------------------------------------
  // TEST 12: Stale Response Concurrency Protection (Out-of-order resolution)
  // --------------------------------------------------------------------------
  it('prevents stale out-of-order responses from overwriting newer state', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });

    const eventA: AuditEvent = {
      id: 'evt_request_a_stale',
      event_timestamp: '2026-11-28T18:00:00Z',
      event_type: 'STALE_EVENT_FROM_A',
      severity: 'WARNING',
      actor_type: 'AGENT',
      actor_id: 'agt_stale',
      details: { info: 'Should not appear in final UI' },
    };

    const eventB: AuditEvent = {
      id: 'evt_request_b_fresh',
      event_timestamp: '2026-11-28T18:05:00Z',
      event_type: 'FRESH_EVENT_FROM_B',
      severity: 'CRITICAL',
      actor_type: 'AGENT',
      actor_id: 'agt_fresh',
      details: { info: 'Must remain displayed in UI' },
    };

    let resolveRequestA!: (value: { items: AuditEvent[]; total: number }) => void;
    let resolveRequestB!: (value: { items: AuditEvent[]; total: number }) => void;

    const promiseA = new Promise<{ items: AuditEvent[]; total: number }>((resolve) => {
      resolveRequestA = resolve;
    });
    const promiseB = new Promise<{ items: AuditEvent[]; total: number }>((resolve) => {
      resolveRequestB = resolve;
    });

    let callIndex = 0;
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockImplementation(() => {
      callIndex++;
      if (callIndex === 1) {
        return promiseA; // Request A (initial filter/page state)
      }
      return promiseB; // Request B (triggered by subsequent filter/page state change)
    });

    render(
      <MemoryRouter>
        <LiveMonitorPage />
      </MemoryRouter>
    );

    // Initial loading indicator is visible while Request A is pending
    expect(screen.getByText('Loading audit telemetry...')).toBeInTheDocument();
    await waitFor(() => expect(callIndex).toBe(1));

    // Before Request A resolves, change filter to trigger Request B
    const severitySelect = screen.getByLabelText('Filter by severity');
    fireEvent.change(severitySelect, { target: { value: 'CRITICAL' } });
    fireEvent.click(screen.getByText('Apply Filter'));

    // Wait until Request B has dispatched getAuditEvents
    await waitFor(() => expect(callIndex).toBe(2));

    // Resolve Request B FIRST with fresh event
    resolveRequestB({ items: [eventB], total: 1 });

    // Verify UI reflects Request B's fresh result
    await waitFor(() => {
      expect(screen.getByText('FRESH_EVENT_FROM_B')).toBeInTheDocument();
      expect(screen.getByText('agt_fresh')).toBeInTheDocument();
    });

    // Resolve Request A AFTERWARD (stale response)
    resolveRequestA({ items: [eventA], total: 1 });

    // Verify UI continues displaying Request B and does NOT get overwritten by Request A
    await waitFor(() => {
      expect(screen.getByText('FRESH_EVENT_FROM_B')).toBeInTheDocument();
      expect(screen.queryByText('STALE_EVENT_FROM_A')).not.toBeInTheDocument();
      expect(screen.queryByText('agt_stale')).not.toBeInTheDocument();
    });
  });
});
