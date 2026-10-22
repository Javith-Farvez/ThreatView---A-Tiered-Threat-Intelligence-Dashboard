import React from 'react';
import { useHealth } from '../hooks/useHealth';
import { Activity, RefreshCw } from 'lucide-react';

export const HealthBadge: React.FC = () => {
  const { health, loading, refetch } = useHealth();

  const isHealthy = health.status === 'healthy';

  return (
    <div className="inline-flex items-center gap-2.5 px-3 py-1.5 rounded-full bg-slate-900/80 border border-slate-800 text-xs font-medium backdrop-blur-md">
      <span className="relative flex h-2 w-2">
        <span
          className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
            isHealthy ? 'bg-emerald-400' : 'bg-amber-400'
          }`}
        />
        <span
          className={`relative inline-flex rounded-full h-2 w-2 ${
            isHealthy ? 'bg-emerald-500' : 'bg-amber-500'
          }`}
        />
      </span>
      <span className="text-slate-400 flex items-center gap-1.5">
        <Activity className="w-3.5 h-3.5 text-cyan-400" />
        Backend API:
      </span>
      <span
        className={`font-semibold ${
          isHealthy ? 'text-emerald-400' : 'text-amber-400'
        }`}
      >
        {loading ? 'Checking...' : isHealthy ? 'ONLINE' : 'OFFLINE (Phase 0)'}
      </span>
      <button
        onClick={refetch}
        title="Check Backend Health"
        className="ml-1 text-slate-500 hover:text-cyan-400 transition-colors"
      >
        <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} />
      </button>
    </div>
  );
};
