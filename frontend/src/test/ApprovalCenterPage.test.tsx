import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ApprovalCenterPage } from '@/pages/ApprovalCenterPage';
import { aegisBaselineApi } from '@/api';
import { MOCK_APPROVAL_REQUESTS, MOCK_APPROVAL_OVERVIEW_COUNTS } from '@/data/mockApprovalData';

describe('ApprovalCenterPage Component', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  // --------------------------------------------------------------------------
  // TEST 1: Page Renders with Title and Navigation
  // --------------------------------------------------------------------------
  it('renders Approval Center page title, description, and HITL Governance tag', () => {
    render(
      <MemoryRouter>
        <ApprovalCenterPage />
      </MemoryRouter>
    );

    expect(screen.getByText('SOC Human-in-the-Loop Approval Center')).toBeInTheDocument();
    expect(
      screen.getByText(/Inspect and review AI agent tool invocations requiring human authorization/i)
    ).toBeInTheDocument();
    expect(screen.getByText('HITL Governance')).toBeInTheDocument();
  });

  // --------------------------------------------------------------------------
  // TEST 2: Mock Summary Counts Are Correct
  // --------------------------------------------------------------------------
  it('displays accurate mock overview summary counts for all four categories', () => {
    render(
      <MemoryRouter>
        <ApprovalCenterPage />
      </MemoryRouter>
    );

    const overviewCards = screen.getByTestId('approval-overview-cards');
    expect(overviewCards).toBeInTheDocument();

    // Check each metric section
    expect(within(overviewCards).getByText('Pending Approvals')).toBeInTheDocument();
    expect(within(overviewCards).getByText(String(MOCK_APPROVAL_OVERVIEW_COUNTS.pending))).toBeInTheDocument();

    expect(within(overviewCards).getByText('Approved Requests')).toBeInTheDocument();
    expect(within(overviewCards).getByText('Rejected Requests')).toBeInTheDocument();
    expect(within(overviewCards).getByText('Expired Requests')).toBeInTheDocument();

    // Verify 1 appears for approved, rejected, expired
    const countOnes = within(overviewCards).getAllByText('1');
    expect(countOnes.length).toBe(3);
  });

  // --------------------------------------------------------------------------
  // TEST 3: Pending Requests Display in the Authorization Queue
  // --------------------------------------------------------------------------
  it('renders pending requests in the authorization queue', () => {
    render(
      <MemoryRouter>
        <ApprovalCenterPage />
      </MemoryRouter>
    );

    const queueList = screen.getByTestId('approval-queue-list');
    expect(queueList).toBeInTheDocument();

    // Initial queue contains requests
    expect(within(queueList).getByText('appr_sim_01')).toBeInTheDocument();
    expect(within(queueList).getByText('appr_sim_02')).toBeInTheDocument();
    expect(within(queueList).getByText('appr_sim_03')).toBeInTheDocument();
    expect(within(queueList).getByText('Infrastructure Automation Agent')).toBeInTheDocument();
    expect(within(queueList).getAllByText('Finance Reconciliation Bot').length).toBeGreaterThanOrEqual(1);
    expect(within(queueList).getAllByText('Customer Support Tier-2 Bot').length).toBeGreaterThanOrEqual(1);
  });

  // --------------------------------------------------------------------------
  // TEST 4: Selecting a Request Updates the Request Detail Panel
  // --------------------------------------------------------------------------
  it('selecting a request card displays its complete details in the detail panel', () => {
    render(
      <MemoryRouter>
        <ApprovalCenterPage />
      </MemoryRouter>
    );

    const detailPanel = screen.getByTestId('approval-detail-panel');

    // Default selection is appr_sim_01
    expect(detailPanel).toHaveTextContent('appr_sim_01');
    expect(detailPanel).toHaveTextContent('Finance Reconciliation Bot');
    expect(detailPanel).toHaveTextContent('UPDATE accounts SET balance');

    // Select second request (appr_sim_02)
    const secondItem = screen.getByTestId('approval-item-appr_sim_02');
    fireEvent.click(secondItem);

    // Detail panel updates
    expect(detailPanel).toHaveTextContent('appr_sim_02');
    expect(detailPanel).toHaveTextContent('email_sender');
    expect(detailPanel).toHaveTextContent('partner-audit@external-vendor.com');
  });

  // --------------------------------------------------------------------------
  // TEST 5: Search Filtering by Request ID, Agent ID, and Tool Name
  // --------------------------------------------------------------------------
  it('filters queue by search query matching request ID, agent ID, and tool name', () => {
    render(
      <MemoryRouter>
        <ApprovalCenterPage />
      </MemoryRouter>
    );

    const searchInput = screen.getByLabelText('Search approval requests') as HTMLInputElement;
    const queueList = screen.getByTestId('approval-queue-list');

    // Search by tool name "shell_command_runner"
    fireEvent.change(searchInput, { target: { value: 'shell_command_runner' } });
    expect(within(queueList).getByText('appr_sim_03')).toBeInTheDocument();
    expect(within(queueList).queryByText('appr_sim_01')).not.toBeInTheDocument();
    expect(within(queueList).queryByText('appr_sim_02')).not.toBeInTheDocument();

    // Clear search
    fireEvent.change(searchInput, { target: { value: '' } });
    expect(within(queueList).getByText('appr_sim_01')).toBeInTheDocument();
    expect(within(queueList).getByText('appr_sim_02')).toBeInTheDocument();

    // Search by agent ID "agt_devops_03"
    fireEvent.change(searchInput, { target: { value: 'agt_devops_03' } });
    expect(within(queueList).getByText('appr_sim_03')).toBeInTheDocument();
    expect(within(queueList).queryByText('appr_sim_01')).not.toBeInTheDocument();
  });

  // --------------------------------------------------------------------------
  // TEST 6: Status Filtering Works
  // --------------------------------------------------------------------------
  it('filters queue by approval status (PENDING, APPROVED, REJECTED, EXPIRED)', () => {
    render(
      <MemoryRouter>
        <ApprovalCenterPage />
      </MemoryRouter>
    );

    const statusSelect = screen.getByLabelText('Filter by status') as HTMLSelectElement;
    const queueList = screen.getByTestId('approval-queue-list');

    // Filter by PENDING
    fireEvent.change(statusSelect, { target: { value: 'PENDING' } });
    expect(within(queueList).getByText('appr_sim_01')).toBeInTheDocument();
    expect(within(queueList).getByText('appr_sim_02')).toBeInTheDocument();
    expect(within(queueList).getByText('appr_sim_03')).toBeInTheDocument();
    expect(within(queueList).queryByText('appr_sim_04')).not.toBeInTheDocument();

    // Filter by APPROVED
    fireEvent.change(statusSelect, { target: { value: 'APPROVED' } });
    expect(within(queueList).getByText('appr_sim_04')).toBeInTheDocument();
    expect(within(queueList).queryByText('appr_sim_01')).not.toBeInTheDocument();

    // Filter by REJECTED
    fireEvent.change(statusSelect, { target: { value: 'REJECTED' } });
    expect(within(queueList).getByText('appr_sim_05')).toBeInTheDocument();
    expect(within(queueList).queryByText('appr_sim_01')).not.toBeInTheDocument();

    // Filter by EXPIRED
    fireEvent.change(statusSelect, { target: { value: 'EXPIRED' } });
    expect(within(queueList).getByText('appr_sim_06')).toBeInTheDocument();
    expect(within(queueList).queryByText('appr_sim_01')).not.toBeInTheDocument();
  });

  // --------------------------------------------------------------------------
  // TEST 7: Risk-Level Filtering Works
  // --------------------------------------------------------------------------
  it('filters queue by risk level', () => {
    render(
      <MemoryRouter>
        <ApprovalCenterPage />
      </MemoryRouter>
    );

    const riskSelect = screen.getByLabelText('Filter by risk level') as HTMLSelectElement;
    const queueList = screen.getByTestId('approval-queue-list');

    // Filter by MID risk
    fireEvent.change(riskSelect, { target: { value: 'MID' } });
    expect(within(queueList).getByText('appr_sim_02')).toBeInTheDocument(); // score 45
    expect(within(queueList).getByText('appr_sim_06')).toBeInTheDocument(); // score 55
    expect(within(queueList).queryByText('appr_sim_01')).not.toBeInTheDocument(); // score 68 (HIGH)

    // Filter by HIGH risk
    fireEvent.change(riskSelect, { target: { value: 'HIGH' } });
    expect(within(queueList).getByText('appr_sim_01')).toBeInTheDocument();
    expect(within(queueList).getByText('appr_sim_03')).toBeInTheDocument();
    expect(within(queueList).queryByText('appr_sim_02')).not.toBeInTheDocument();
  });

  // --------------------------------------------------------------------------
  // TEST 8: Agent and Tool Filtering Works
  // --------------------------------------------------------------------------
  it('filters queue by target agent and requested tool', () => {
    render(
      <MemoryRouter>
        <ApprovalCenterPage />
      </MemoryRouter>
    );

    const agentSelect = screen.getByLabelText('Filter by agent') as HTMLSelectElement;
    const toolSelect = screen.getByLabelText('Filter by tool') as HTMLSelectElement;
    const queueList = screen.getByTestId('approval-queue-list');

    // Filter by agent "agt_devops_03"
    fireEvent.change(agentSelect, { target: { value: 'agt_devops_03' } });
    expect(within(queueList).getByText('appr_sim_03')).toBeInTheDocument();
    expect(within(queueList).queryByText('appr_sim_01')).not.toBeInTheDocument();

    // Reset agent, filter by tool "email_sender"
    fireEvent.change(agentSelect, { target: { value: 'ALL' } });
    fireEvent.change(toolSelect, { target: { value: 'email_sender' } });
    expect(within(queueList).getByText('appr_sim_02')).toBeInTheDocument();
    expect(within(queueList).queryByText('appr_sim_01')).not.toBeInTheDocument();
  });

  // --------------------------------------------------------------------------
  // TEST 9: Approved, Rejected, and Expired History Renders
  // --------------------------------------------------------------------------
  it('renders completed requests in the lifecycle history section', () => {
    render(
      <MemoryRouter>
        <ApprovalCenterPage />
      </MemoryRouter>
    );

    const historySection = screen.getByTestId('approval-history-section');
    expect(historySection).toBeInTheDocument();
    expect(historySection).toHaveTextContent('Approval Lifecycle History');
    expect(historySection).toHaveTextContent('HISTORICAL SIMULATED RECORDS');

    // Contains historical requests
    expect(historySection).toHaveTextContent('appr_sim_04');
    expect(historySection).toHaveTextContent('sec_officer_04 (Simulated Approver)');
    expect(historySection).toHaveTextContent('appr_sim_05');
    expect(historySection).toHaveTextContent('lead_analyst_02 (Simulated Approver)');
    expect(historySection).toHaveTextContent('appr_sim_06');
    expect(historySection).toHaveTextContent('System Auto-Timeout');
  });

  // --------------------------------------------------------------------------
  // TEST 10: Read-Only Mock-Data Notice Is Clearly Visible
  // --------------------------------------------------------------------------
  it('displays the prominent read-only simulated approval notice banner', () => {
    render(
      <MemoryRouter>
        <ApprovalCenterPage />
      </MemoryRouter>
    );

    const noticeBanner = screen.getByTestId('simulated-approval-notice');
    expect(noticeBanner).toBeInTheDocument();
    expect(noticeBanner).toHaveTextContent(
      'SIMULATED APPROVAL DATA — READ-ONLY'
    );
    expect(noticeBanner).toHaveTextContent(
      'No real authorization, state changes, or database mutations occur'
    );
  });

  // --------------------------------------------------------------------------
  // TEST 11: Zero Approval or Rejection Action Controls
  // --------------------------------------------------------------------------
  it('confirms absence of any approve or reject action controls', () => {
    render(
      <MemoryRouter>
        <ApprovalCenterPage />
      </MemoryRouter>
    );

    // Verify no buttons exist with exact action text "Approve", "Reject", or "Authorize"
    const allButtons = screen.getAllByRole('button');
    const actionButtons = allButtons.filter((btn) => {
      const text = btn.textContent?.trim().toLowerCase() || '';
      return (
        text === 'approve' ||
        text === 'reject' ||
        text === 'authorize' ||
        text === 'grant approval' ||
        text === 'deny'
      );
    });
    expect(actionButtons.length).toBe(0);

    // Detail panel contains read-only notice
    const detailPanel = screen.getByTestId('approval-detail-panel');
    expect(detailPanel).toHaveTextContent(/Read-Only SOC Review Boundary/i);
    expect(detailPanel).toHaveTextContent(/Authorization actions \(APPROVE \/ REJECT\) are disabled/i);
  });

  // --------------------------------------------------------------------------
  // TEST 12: Zero Approval API Requests Are Dispatched
  // --------------------------------------------------------------------------
  it('confirms zero calls to approval decision API endpoints', () => {
    const postApprovalSpy = vi.spyOn(aegisBaselineApi, 'postApprovalDecision');

    render(
      <MemoryRouter>
        <ApprovalCenterPage />
      </MemoryRouter>
    );

    // Click around on queue items
    const secondItem = screen.getByTestId('approval-item-appr_sim_02');
    fireEvent.click(secondItem);

    const thirdItem = screen.getByTestId('approval-item-appr_sim_03');
    fireEvent.click(thirdItem);

    // Zero API requests
    expect(postApprovalSpy).not.toHaveBeenCalled();
  });
});
