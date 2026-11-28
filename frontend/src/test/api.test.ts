import { describe, it, expect } from 'vitest';
import { aegisBaselineApi, provisionalApi, aegisApi } from '@/api';
import { cn } from '@/lib/utils';

describe('API Contract Alignment & Segregation', () => {
  it('exposes all 7 finalized baseline endpoints in aegisBaselineApi', () => {
    expect(typeof aegisBaselineApi.getHealth).toBe('function');
    expect(typeof aegisBaselineApi.postScan).toBe('function');
    expect(typeof aegisBaselineApi.postToolRequest).toBe('function');
    expect(typeof aegisBaselineApi.postApprovalDecision).toBe('function');
    expect(typeof aegisBaselineApi.getAuditEvents).toBe('function');
    expect(typeof aegisBaselineApi.getAgents).toBe('function');
    expect(typeof aegisBaselineApi.getTools).toBe('function');
  });

  it('isolates provisional endpoints in provisionalApi', () => {
    expect(typeof provisionalApi.getDashboardStats).toBe('function');
    expect(typeof provisionalApi.getPendingApprovals).toBe('function');
    expect(typeof provisionalApi.runAttackSuite).toBe('function');
    expect(typeof provisionalApi.testRulePattern).toBe('function');
    expect(typeof provisionalApi.getSystemStatus).toBe('function');
    expect(typeof provisionalApi.setKillSwitch).toBe('function');
    expect(typeof provisionalApi.setOperatingMode).toBe('function');
    expect(typeof provisionalApi.getRules).toBe('function');
  });

  it('consolidates both into aegisApi for consumer components', () => {
    expect(aegisApi.getHealth).toBe(aegisBaselineApi.getHealth);
    expect(aegisApi.postScan).toBe(aegisBaselineApi.postScan);
    expect(aegisApi.getDashboardStats).toBe(provisionalApi.getDashboardStats);
  });
});

describe('shadcn/ui Utilities', () => {
  it('correctly merges conflicting tailwind classes via cn()', () => {
    const result = cn('px-2 py-1', 'px-4', { 'bg-red-500': true, 'bg-blue-500': false });
    expect(result).toBe('py-1 px-4 bg-red-500');
  });
});
