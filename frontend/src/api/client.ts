import axios, { AxiosError, AxiosInstance, AxiosResponse } from 'axios';

// Centralized API Base URL from environment, defaulting to standard v1 gateway path
export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api/v1';

export interface AegisApiError {
  code: string;
  message: string;
  request_id?: string;
  details?: Record<string, unknown>;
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

// Response interceptor: structured error normalization matching Aegis standard error format
apiClient.interceptors.response.use(
  (response: AxiosResponse) => response,
  (error: AxiosError<{ error?: AegisApiError }>) => {
    const errorPayload = error.response?.data?.error;
    if (errorPayload) {
      return Promise.reject(errorPayload);
    }
    return Promise.reject({
      code: error.code || 'NETWORK_ERROR',
      message: error.message || 'Unable to connect to Agentic Aegis Security Gateway.',
    });
  }
);
