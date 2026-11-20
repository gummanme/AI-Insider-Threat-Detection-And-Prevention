/**
 * Axios API client with JWT auth interceptor.
 * Uses the frontend origin by default so tunneled clients reach the API through
 * the dev-server proxy. Set VITE_API_URL only when the API has a browser-reachable URL.
 */
import axios, { AxiosInstance, InternalAxiosRequestConfig } from 'axios';
import type {
  AlertContext,
  AlertExplanation,
  AlertQuery,
  ModelAnalyticsResponse,
  PaginatedAlertsResponse,
  PaginatedThreatsResponse,
  ThreatQuery,
} from '../types';

const BASE_URL = import.meta.env.VITE_API_URL ?? '';
const API_V1   = `${BASE_URL}/api/v1`;

// ---- Axios instance ----
const apiClient: AxiosInstance = axios.create({
  baseURL: API_V1,
  headers: { 'Content-Type': 'application/json' },
  timeout: 15000,
});

// ---- Auth interceptor: attach JWT if present ----
apiClient.interceptors.request.use(
  (config: InternalAxiosRequestConfig) => {
    const token = localStorage.getItem('access_token');
    if (token && config.headers) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error),
);

// ---- Response interceptor: surface meaningful errors ----
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('access_token');
      localStorage.removeItem('refresh_token');
      window.dispatchEvent(new Event('insidershield:session-expired'));
    }
    return Promise.reject(error);
  },
);

// ============================================================
// Analytics Service
// ============================================================
export const analyticsService = {
  /**
   * Fetch pre-computed AI model analytics from the backend.
   * Endpoint: GET /api/v1/analytics/models
   * Protected by JWT.
   */
  getModelAnalytics: async (): Promise<ModelAnalyticsResponse> => {
    const response = await apiClient.get<ModelAnalyticsResponse>('/analytics/models');
    return response.data;
  },
};

export const threatsService = {
  getThreats: async (params: ThreatQuery = {}): Promise<PaginatedThreatsResponse> => {
    const response = await apiClient.get<PaginatedThreatsResponse>('/threats', { params });
    return response.data;
  },
};

export const alertsService = {
  getAlerts: async (params: AlertQuery = {}): Promise<PaginatedAlertsResponse> => {
    const response = await apiClient.get<PaginatedAlertsResponse>('/alerts', { params });
    return response.data;
  },
  getContext: async (sessionId: string): Promise<AlertContext> => {
    const response = await apiClient.get<AlertContext>(`/alerts/${encodeURIComponent(sessionId)}`);
    return response.data;
  },
  getExplanation: async (sessionId: string): Promise<AlertExplanation> => {
    const response = await apiClient.get<AlertExplanation>(`/alerts/${encodeURIComponent(sessionId)}/explanation`);
    return response.data;
  },
};

// ============================================================
// Auth Service
// ============================================================
export const authService = {
  login: async (email: string, password: string) => {
    const response = await apiClient.post('/auth/login', { email, password });
    return response.data;
  },
  register: async (email: string, password: string) => {
    const response = await apiClient.post('/auth/register', { email, password });
    return response.data;
  },
  /** Whether the server offers self-registration (off unless ALLOW_SELF_REGISTRATION=true). */
  getConfig: async (): Promise<{ self_registration: boolean }> => {
    const response = await apiClient.get('/auth/config');
    return response.data;
  },
  getCurrentUser: async () => {
    const response = await apiClient.get('/auth/me');
    return response.data;
  },
  clearSession: () => {
    localStorage.removeItem('access_token');
    localStorage.removeItem('refresh_token');
  },
};

export default apiClient;
