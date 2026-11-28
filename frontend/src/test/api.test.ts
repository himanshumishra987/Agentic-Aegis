import { describe, it, expect } from 'vitest';
import { AxiosError, InternalAxiosRequestConfig } from 'axios';
import { aegisBaselineApi, provisionalApi, aegisApi } from '@/api';
import { normalizeApiError } from '@/api/client';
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

describe('API Error Normalization (Phase 2.4.2 Remediation)', () => {
  const createMockAxiosError = (status?: number, data?: unknown, message = 'Request failed', code?: string): AxiosError => {
    const error = new AxiosError(message, code);
    if (status !== undefined) {
      error.response = {
        status,
        statusText: `Status ${status}`,
        data,
        headers: {},
        config: {} as InternalAxiosRequestConfig,
      };
    }
    return error;
  };

  it('1. normalizes FastAPI 401 string detail preserving status and code', () => {
    const error = createMockAxiosError(401, { detail: 'Invalid authentication credentials' }, 'Unauthorized');
    const normalized = normalizeApiError(error);

    expect(normalized).toEqual({
      status: 401,
      code: 'UNAUTHORIZED',
      message: 'Invalid authentication credentials',
    });
  });

  it('2. normalizes Aegis custom 401 error envelope preserving status and code', () => {
    const error = createMockAxiosError(
      401,
      {
        error: {
          code: 'UNAUTHORIZED',
          message: 'Invalid operator credentials',
          request_id: 'req-12345',
        },
      },
      'Unauthorized'
    );
    const normalized = normalizeApiError(error);

    expect(normalized).toEqual({
      status: 401,
      code: 'UNAUTHORIZED',
      message: 'Invalid operator credentials',
      request_id: 'req-12345',
    });
  });

  it('3. normalizes FastAPI 403 string detail preserving status and code', () => {
    const error = createMockAxiosError(403, { detail: 'Operation forbidden' }, 'Forbidden');
    const normalized = normalizeApiError(error);

    expect(normalized).toEqual({
      status: 403,
      code: 'FORBIDDEN',
      message: 'Operation forbidden',
    });
  });

  it('4. normalizes HTTP 404 string detail preserving status and code', () => {
    const error = createMockAxiosError(404, { detail: 'Scan session not found' }, 'Not Found');
    const normalized = normalizeApiError(error);

    expect(normalized).toEqual({
      status: 404,
      code: 'NOT_FOUND',
      message: 'Scan session not found',
    });
  });

  it('5. normalizes HTTP 409 conflict preserving status and code', () => {
    const error = createMockAxiosError(409, { detail: 'Agent token already active' }, 'Conflict');
    const normalized = normalizeApiError(error);

    expect(normalized).toEqual({
      status: 409,
      code: 'CONFLICT',
      message: 'Agent token already active',
    });
  });

  it('6. normalizes HTTP 422 validation error array and formats field messages', () => {
    const validationErrors = [
      { loc: ['body', 'tool_name'], msg: 'Field required', type: 'missing' },
      { loc: ['body', 'confidence'], msg: 'Input should be greater than 0', type: 'greater_than' },
    ];
    const error = createMockAxiosError(422, { detail: validationErrors }, 'Unprocessable Entity');
    const normalized = normalizeApiError(error);

    expect(normalized.status).toBe(422);
    expect(normalized.code).toBe('UNPROCESSABLE_ENTITY');
    expect(normalized.message).toBe('tool_name: Field required; confidence: Input should be greater than 0');
    expect(normalized.details).toEqual({ validation_errors: validationErrors });
  });

  it('7. normalizes HTTP 500 server error preserving status and code', () => {
    const error = createMockAxiosError(500, { detail: 'Internal security gateway crash' }, 'Internal Server Error');
    const normalized = normalizeApiError(error);

    expect(normalized).toEqual({
      status: 500,
      code: 'INTERNAL_SERVER_ERROR',
      message: 'Internal security gateway crash',
    });
  });

  it('8. normalizes network failure without response keeping NETWORK_ERROR code and undefined status', () => {
    const error = createMockAxiosError(undefined, undefined, 'Network Error', 'ERR_NETWORK');
    const normalized = normalizeApiError(error);

    expect(normalized.status).toBeUndefined();
    expect(normalized.code).toBe('ERR_NETWORK');
    expect(normalized.message).toBe('Network Error');
  });
});
