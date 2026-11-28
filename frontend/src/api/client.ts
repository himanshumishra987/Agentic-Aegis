import axios, { AxiosError, AxiosInstance, AxiosResponse } from 'axios';

// Centralized API Base URL from environment, defaulting to standard v1 gateway path
export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api/v1';

export interface AegisApiError {
  code: string;
  message: string;
  status?: number;
  request_id?: string;
  details?: Record<string, unknown>;
}

/**
 * Maps standard HTTP status codes to conventional Aegis / security error codes.
 */
export function getDefaultErrorCode(status?: number): string {
  switch (status) {
    case 400:
      return 'BAD_REQUEST';
    case 401:
      return 'UNAUTHORIZED';
    case 403:
      return 'FORBIDDEN';
    case 404:
      return 'NOT_FOUND';
    case 409:
      return 'CONFLICT';
    case 422:
      return 'UNPROCESSABLE_ENTITY';
    case 500:
      return 'INTERNAL_SERVER_ERROR';
    case 502:
      return 'BAD_GATEWAY';
    case 503:
      return 'SERVICE_UNAVAILABLE';
    case 504:
      return 'GATEWAY_TIMEOUT';
    default:
      return status ? `HTTP_${status}` : 'NETWORK_ERROR';
  }
}

/**
 * Normalizes an Axios error from either FastAPI or Aegis custom format into a standardized AegisApiError.
 * Preserves HTTP status codes, FastAPI `detail` messages (string, array, or object), and custom Aegis envelopes.
 */
export function normalizeApiError(error: AxiosError<unknown>): AegisApiError {
  if (error.response) {
    const status = error.response.status;
    const data = error.response.data as Record<string, unknown> | undefined;

    // 1. Aegis custom error envelope: { error: { code, message, request_id, details } }
    if (data && typeof data === 'object' && 'error' in data && data.error && typeof data.error === 'object') {
      const err = data.error as Record<string, unknown>;
      return {
        code: typeof err.code === 'string' ? err.code : getDefaultErrorCode(status),
        message: typeof err.message === 'string' ? err.message : (error.message || `Request failed with status ${status}`),
        status,
        ...(typeof err.request_id === 'string' ? { request_id: err.request_id } : {}),
        ...(err.details && typeof err.details === 'object' ? { details: err.details as Record<string, unknown> } : {}),
      };
    }

    // 2. FastAPI standard error format: { detail: string | array | object }
    if (data && typeof data === 'object' && 'detail' in data && data.detail !== undefined) {
      const detail = data.detail;
      if (typeof detail === 'string') {
        return {
          code: getDefaultErrorCode(status),
          message: detail,
          status,
        };
      }

      if (Array.isArray(detail)) {
        // Validation errors (e.g., Pydantic 422)
        const messages = detail
          .map((item) => {
            if (typeof item === 'object' && item !== null && 'msg' in item) {
              const loc = Array.isArray((item as Record<string, unknown>).loc)
                ? (item as { loc: unknown[] }).loc.filter((segment) => segment !== 'body').join('.')
                : '';
              return loc ? `${loc}: ${(item as { msg: unknown }).msg}` : String((item as { msg: unknown }).msg);
            }
            return JSON.stringify(item);
          })
          .filter(Boolean);

        return {
          code: getDefaultErrorCode(status),
          message: messages.length > 0 ? messages.join('; ') : 'Validation error occurred.',
          status,
          details: { validation_errors: detail },
        };
      }

      if (typeof detail === 'object' && detail !== null) {
        return {
          code: getDefaultErrorCode(status),
          message: error.message || `Request failed with status ${status}`,
          status,
          details: detail as Record<string, unknown>,
        };
      }
    }

    // 3. Other HTTP response with status
    return {
      code: getDefaultErrorCode(status),
      message: (data && typeof data.message === 'string' && data.message)
        ? data.message
        : (error.message || `Request failed with status ${status}`),
      status,
    };
  }

  // 4. Network error or request setup error (no response received)
  return {
    code: error.code || 'NETWORK_ERROR',
    message: error.message || 'Unable to connect to Agentic Aegis Security Gateway.',
  };
}

// Create centralized Axios instance
export const apiClient: AxiosInstance = axios.create({
  baseURL: API_BASE_URL,
  timeout: 10000,
  headers: {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  },
});

/**
 * SECURITY GUARDRAIL (Zero-Trust Enforcement):
 * - Dashboard operator authentication is strictly separated from Agent authentication.
 * - Operator JWT session tokens are read exclusively from ephemeral `sessionStorage` (tab-scoped).
 * - AGENT BEARER TOKENS (`aegis_live_...`) MUST NEVER BE STORED IN LOCALSTORAGE OR ACCESSED BY FRONTEND.
 * - No default credentials or fallback tokens are embedded in client source code.
 */
apiClient.interceptors.request.use(
  (config) => {
    // Only operator session tokens are attached to dashboard requests
    const operatorToken = sessionStorage.getItem('aegis_operator_token');
    if (operatorToken && config.headers) {
      config.headers.Authorization = `Bearer ${operatorToken}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response interceptor: structured error normalization matching Aegis & FastAPI error formats
apiClient.interceptors.response.use(
  (response: AxiosResponse) => response,
  (error: AxiosError) => {
    return Promise.reject(normalizeApiError(error));
  }
);
