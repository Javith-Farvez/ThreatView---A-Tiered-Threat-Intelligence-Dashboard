import { useState, useEffect } from 'react';
import { getHealth } from '../services/api';
import { HealthResponse } from '../types';

export function useHealth(pollIntervalMs: number = 15000) {
  const [health, setHealth] = useState<HealthResponse>({
    api: 'unknown',
    database: 'unknown',
    scheduler: 'unknown',
    feeds: 'unknown',
    status: 'unknown'
  });
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const checkHealth = async () => {
    try {
      setLoading(true);
      const res = await getHealth();
      setHealth(res);
      const isOk = res.api === 'healthy' && res.database === 'healthy';
      setError(isOk ? null : 'Backend services degraded');
    } catch (err: any) {
      setHealth({
        api: 'failed',
        database: 'failed',
        scheduler: 'failed',
        feeds: 'failed',
        status: 'unhealthy'
      });
      setError(err.message || 'Health check failed');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    checkHealth();
    if (pollIntervalMs > 0) {
      const interval = setInterval(checkHealth, pollIntervalMs);
      return () => clearInterval(interval);
    }
  }, [pollIntervalMs]);

  return { health, loading, error, refetch: checkHealth };
}
