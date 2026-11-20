/**
 * useModelAnalytics — custom hook for fetching AI model analytics.
 *
 * Fetches from GET /api/v1/analytics/models and manages loading/error state.
 * No business logic here — the hook delegates entirely to the analytics service.
 */
import { useState, useEffect, useCallback } from 'react';
import { analyticsService } from '../services/api';
import type { ModelAnalyticsResponse } from '../types';

interface UseModelAnalyticsResult {
  data: ModelAnalyticsResponse | null;
  loading: boolean;
  error: string | null;
  refetch: () => void;
}

export function useModelAnalytics(): UseModelAnalyticsResult {
  const [data, setData]       = useState<ModelAnalyticsResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError]     = useState<string | null>(null);

  const fetchAnalytics = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await analyticsService.getModelAnalytics();
      setData(result);
    } catch (err: unknown) {
      const message =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ??
        (err as Error)?.message ??
        'Failed to load model analytics. Please check the backend is running.';
      setError(message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAnalytics();
  }, [fetchAnalytics]);

  return { data, loading, error, refetch: fetchAnalytics };
}
