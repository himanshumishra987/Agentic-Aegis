import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { SecurityOverviewPage } from '@/pages/SecurityOverviewPage';
import { aegisBaselineApi } from '@/api';
import type { AuditEvent } from '@/types';

describe('SecurityOverviewPage Component', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders gateway checking/loading state initially', () => {
    // Keep promises pending to observe initial loading state
    vi.spyOn(aegisBaselineApi, 'getHealth').mockImplementation(() => new Promise(() => {}));
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockImplementation(() => new Promise(() => {}));
    vi.spyOn(aegisBaselineApi, 'getTools').mockImplementation(() => new Promise(() => {}));

    render(
      <MemoryRouter>
        <SecurityOverviewPage />
      </MemoryRouter>
    );

    expect(screen.getByText('Checking Security Gateway')).toBeInTheDocument();
    expect(screen.getByText('PROBING GET /health')).toBeInTheDocument();
  });

  it('renders Gateway Connected when GET /health responds successfully', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({ items: [], total: 0 });
    vi.spyOn(aegisBaselineApi, 'getTools').mockResolvedValue([]);

    render(
      <MemoryRouter>
        <SecurityOverviewPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('Gateway Connected')).toBeInTheDocument();
      expect(screen.getByText('ONLINE')).toBeInTheDocument();
      expect(screen.getByText('GET /health: 200 OK')).toBeInTheDocument();
    });
  });

  it('renders Gateway Unavailable with retry option when GET /health fails', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockRejectedValue(new Error('Connection refused'));
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({ items: [], total: 0 });
    vi.spyOn(aegisBaselineApi, 'getTools').mockResolvedValue([]);

    render(
      <MemoryRouter>
        <SecurityOverviewPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('Gateway Unavailable')).toBeInTheDocument();
      expect(screen.getByText('OFFLINE')).toBeInTheDocument();
      expect(screen.getByText('Connection refused')).toBeInTheDocument();
      expect(screen.getByText('Retry Connection')).toBeInTheDocument();
    });
  });

  it('handles Retry Connection by re-requesting GET /health and transitioning to connected', async () => {
    const healthSpy = vi
      .spyOn(aegisBaselineApi, 'getHealth')
      .mockRejectedValueOnce(new Error('Connection refused'))
      .mockResolvedValueOnce({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({ items: [], total: 0 });
    vi.spyOn(aegisBaselineApi, 'getTools').mockResolvedValue([]);

    render(
      <MemoryRouter>
        <SecurityOverviewPage />
      </MemoryRouter>
    );

    // Initial failed state
    await waitFor(() => {
      expect(screen.getByText('Gateway Unavailable')).toBeInTheDocument();
      expect(screen.getByText('OFFLINE')).toBeInTheDocument();
      expect(screen.getByText('Retry Connection')).toBeInTheDocument();
    });

    expect(healthSpy).toHaveBeenCalledTimes(1);

    // Click Retry Connection
    fireEvent.click(screen.getByText('Retry Connection'));

    // Transitions to connected
    await waitFor(() => {
      expect(screen.getByText('Gateway Connected')).toBeInTheDocument();
      expect(screen.getByText('ONLINE')).toBeInTheDocument();
      expect(screen.getByText('GET /health: 200 OK')).toBeInTheDocument();
    });

    expect(healthSpy).toHaveBeenCalledTimes(2);
  });

  it('renders audit empty state when audit events returns empty items', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({ items: [], total: 0 });
    vi.spyOn(aegisBaselineApi, 'getTools').mockResolvedValue([]);

    render(
      <MemoryRouter>
        <SecurityOverviewPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('No Audit Events Recorded')).toBeInTheDocument();
    });
  });

  it('displays Audit Stream Unavailable when audit events API rejects while gateway remains online', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockRejectedValue(new Error('Audit DB unreachable'));
    vi.spyOn(aegisBaselineApi, 'getTools').mockResolvedValue([
      {
        id: 'tool_1',
        name: 'sql_query_executor',
        description: 'SQLite sandbox',
        argument_schema: {},
        risk_tier: 'HIGH',
        is_active: true,
      },
    ]);

    render(
      <MemoryRouter>
        <SecurityOverviewPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      // Audit stream shows failure
      expect(screen.getByText('Audit Stream Unavailable')).toBeInTheDocument();
      expect(
        screen.getByText(
          'Unable to reach GET /api/v1/audit/events. Telemetry will automatically stream when the gateway is active.'
        )
      ).toBeInTheDocument();

      // Gateway health remains connected and unaffected
      expect(screen.getByText('Gateway Connected')).toBeInTheDocument();
      expect(screen.getByText('ONLINE')).toBeInTheDocument();

      // Tools remain independently functional
      expect(screen.getByText('sql_query_executor')).toBeInTheDocument();

      // Risk matrix remains rendered
      expect(screen.getByText('Security Risk Classification Reference')).toBeInTheDocument();
    });
  });

  it('renders populated audit events in a structured table without fabricated rows', async () => {
    const mockAuditEvents: AuditEvent[] = [
      {
        id: 'evt_01jk9a',
        event_timestamp: '2026-11-28T21:00:00.000Z',
        event_type: 'SECURITY_POLICY_VIOLATION',
        severity: 'CRITICAL',
        actor_type: 'AGENT',
        actor_id: 'agt_finance_01',
        request_id: 'req_8f7b2c9a1d4e',
        details: { reason: 'SQL Injection detected' },
        client_ip: '127.0.0.1',
      },
      {
        id: 'evt_01jk9b',
        event_timestamp: '2026-11-28T21:05:00.000Z',
        event_type: 'GATEWAY_REQUEST_INGESTED',
        severity: 'INFO',
        actor_type: 'AGENT',
        actor_id: 'agt_support_02',
        request_id: 'req_3a1d9c2e4f8b',
        details: { tool: 'email_sender' },
        client_ip: '127.0.0.1',
      },
    ];

    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({
      items: mockAuditEvents,
      total: 2,
    });
    vi.spyOn(aegisBaselineApi, 'getTools').mockResolvedValue([]);

    render(
      <MemoryRouter>
        <SecurityOverviewPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      // Table headers
      expect(screen.getByText('Timestamp')).toBeInTheDocument();
      expect(screen.getByText('Severity')).toBeInTheDocument();
      expect(screen.getByText('Event Type')).toBeInTheDocument();
      expect(screen.getByText('Actor')).toBeInTheDocument();
      expect(screen.getByText('Request ID')).toBeInTheDocument();

      // Event 1 verification
      expect(screen.getByText('SECURITY_POLICY_VIOLATION')).toBeInTheDocument();
      expect(screen.getByText('CRITICAL')).toBeInTheDocument();
      expect(screen.getByText('agt_finance_01')).toBeInTheDocument();
      expect(screen.getByText('req_8f7b...')).toBeInTheDocument();

      // Event 2 verification
      expect(screen.getByText('GATEWAY_REQUEST_INGESTED')).toBeInTheDocument();
      expect(screen.getByText('INFO')).toBeInTheDocument();
      expect(screen.getByText('agt_support_02')).toBeInTheDocument();
      expect(screen.getByText('req_3a1d...')).toBeInTheDocument();

      // Empty state is not rendered
      expect(screen.queryByText('No Audit Events Recorded')).not.toBeInTheDocument();
    });
  });

  it('renders tools unavailable state when GET /api/v1/tools fails', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({ items: [], total: 0 });
    vi.spyOn(aegisBaselineApi, 'getTools').mockRejectedValue(new Error('Gateway 503'));

    render(
      <MemoryRouter>
        <SecurityOverviewPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('Catalog Unavailable')).toBeInTheDocument();
      expect(
        screen.getByText('Unable to query GET /api/v1/tools. Connect gateway to view registered execution runtimes.')
      ).toBeInTheDocument();
    });
  });

  it('displays the approved four risk classification bands accurately', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({ items: [], total: 0 });
    vi.spyOn(aegisBaselineApi, 'getTools').mockResolvedValue([]);

    render(
      <MemoryRouter>
        <SecurityOverviewPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText('Security Risk Classification Reference')).toBeInTheDocument();
      expect(screen.getByText('LOW (0–29)')).toBeInTheDocument();
      expect(screen.getByText('MID (30–59)')).toBeInTheDocument();
      expect(screen.getByText('HIGH (60–79)')).toBeInTheDocument();
      expect(screen.getByText('CRITICAL (80–100)')).toBeInTheDocument();

      expect(screen.getByText('ALLOW')).toBeInTheDocument();
      expect(screen.getAllByText('CONFIRM').length).toBe(2);
      expect(screen.getByText('BLOCK')).toBeInTheDocument();
    });
  });

  it('does not display fabricated metrics or pretend attack statistics', async () => {
    vi.spyOn(aegisBaselineApi, 'getHealth').mockResolvedValue({ status: 'healthy' });
    vi.spyOn(aegisBaselineApi, 'getAuditEvents').mockResolvedValue({ items: [], total: 0 });
    vi.spyOn(aegisBaselineApi, 'getTools').mockResolvedValue([]);

    render(
      <MemoryRouter>
        <SecurityOverviewPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      // Verify approval card states awaiting integration, not fake counts
      expect(screen.getByText('Awaiting Contract Finalization')).toBeInTheDocument();
      expect(screen.queryByText('1,420')).not.toBeInTheDocument();
      expect(screen.queryByText('146 Blocked')).not.toBeInTheDocument();
    });
  });
});
