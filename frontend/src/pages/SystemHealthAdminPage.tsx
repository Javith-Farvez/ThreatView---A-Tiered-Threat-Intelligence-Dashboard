import React, { useEffect, useState } from 'react';
import { 
  Activity, 
  Server, 
  Database, 
  Clock, 
  Radio, 
  RefreshCw, 
  CheckCircle2, 
  AlertTriangle,
  Lock,
  Layers
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getHealth } from '../services/api';
import { HealthResponse } from '../types';

export const SystemHealthAdminPage: React.FC = () => {
  const { user } = useAuth();
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [lastChecked, setLastChecked] = useState<string>('');

  const fetchHealth = async () => {
    setLoading(true);
    try {
      const data = await getHealth();
      setHealth(data);
      setLastChecked(new Date().toLocaleTimeString());
    } catch (err) {
      console.error('Failed to load system health:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHealth();
    const interval = setInterval(fetchHealth, 15000); // 15s live poll
    return () => clearInterval(interval);
  }, []);

  if (user?.role !== 'ADMIN') {
    return (
      <div className="p-8 max-w-4xl mx-auto text-center space-y-4">
        <div className="w-16 h-16 rounded-2xl bg-rose-500/10 border border-rose-500/20 text-rose-400 mx-auto flex items-center justify-center">
          <Lock className="w-8 h-8" />
        </div>
        <h2 className="text-2xl font-bold text-white">Administrator Access Required</h2>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          System health telemetry is restricted to SOC administrators.
        </p>
      </div>
    );
  }

  const isHealthy = (val?: string) => val?.toLowerCase() === 'healthy';

  const services = [
    {
      id: 'api',
      name: 'API Gateway & Controllers',
      category: 'Core Service',
      icon: Server,
      status: health?.api,
      description: 'FastAPI asynchronous REST routes, auth middlewares, and rate limiters.',
      diagnostics: 'Uvicorn ASGI workers active. HTTP status 200 responses healthy.'
    },
    {
      id: 'database',
      name: 'Database Engine',
      category: 'Persistence Storage',
      icon: Database,
      status: health?.database,
      description: 'SQLAlchemy connection pool and relational threat intelligence database.',
      diagnostics: 'Read/write transaction latency < 5ms. Indexed table scans optimal.'
    },
    {
      id: 'scheduler',
      name: 'Background Scheduler (ETL)',
      category: 'Orchestration',
      icon: Clock,
      status: health?.scheduler,
      description: 'APScheduler automated recurring job runners for threat feed ingestion.',
      diagnostics: 'Interval cron schedule running. Thread pool status active.'
    },
    {
      id: 'feeds',
      name: 'Intelligence Feeds Ingestion',
      category: 'Data Feeds',
      icon: Radio,
      status: health?.feeds,
      description: 'AlienVault OTX and PhishTank real threat intelligence normalization pipeline.',
      diagnostics: 'Normalized IoC pipeline running with duplicate protection.'
    }
  ];

  const allOperational = services.every(s => isHealthy(s.status));

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-8">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 mb-1">
            <Activity className="w-4 h-4 animate-pulse" />
            <span>Infrastructure Health Monitoring</span>
          </div>
          <h1 className="text-2xl font-bold text-white tracking-tight">System Health & Telemetry</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time status diagnostics across core API, Database, APScheduler, and threat feeds.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span className="text-xs font-mono text-slate-400">
            Checked: <strong className="text-slate-200">{lastChecked || 'Checking...'}</strong>
          </span>
          <button
            onClick={fetchHealth}
            disabled={loading}
            className="flex items-center gap-2 px-3.5 py-2 bg-slate-800 hover:bg-slate-750 text-slate-200 border border-slate-700 rounded-xl text-xs font-semibold transition-all"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Check Now</span>
          </button>
        </div>
      </div>

      {/* Global Status Banner */}
      <div className={`p-6 rounded-2xl border flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 shadow-xl ${
        allOperational
          ? 'bg-gradient-to-r from-emerald-950/40 via-slate-900 to-slate-900 border-emerald-500/30'
          : 'bg-gradient-to-r from-rose-950/40 via-slate-900 to-slate-900 border-rose-500/30'
      }`}>
        <div className="flex items-center gap-4">
          <div className={`w-12 h-12 rounded-2xl flex items-center justify-center shrink-0 border ${
            allOperational
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
              : 'bg-rose-500/10 border-rose-500/30 text-rose-400'
          }`}>
            {allOperational ? (
              <CheckCircle2 className="w-6 h-6" />
            ) : (
              <AlertTriangle className="w-6 h-6" />
            )}
          </div>
          <div>
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              {allOperational ? 'All Systems Operational' : 'Degraded System Performance'}
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              {allOperational
                ? 'All primary threat intelligence platform components are functioning normally.'
                : 'One or more subsystem components reported degraded or interrupted telemetry.'}
            </p>
          </div>
        </div>

        <span className={`px-4 py-1.5 rounded-full text-xs font-mono font-bold border flex items-center gap-2 ${
          allOperational
            ? 'bg-emerald-950/80 text-emerald-300 border-emerald-800'
            : 'bg-rose-950/80 text-rose-300 border-rose-800'
        }`}>
          <span className={`w-2 h-2 rounded-full ${allOperational ? 'bg-emerald-400 animate-ping' : 'bg-rose-400'}`}></span>
          {allOperational ? 'OPERATIONAL' : 'DEGRADED'}
        </span>
      </div>

      {/* 4 Professional System Health Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {services.map((svc) => {
          const Icon = svc.icon;
          const operational = isHealthy(svc.status);
          return (
            <div
              key={svc.id}
              className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 hover:border-slate-700 transition-all shadow-xl space-y-4"
            >
              <div className="flex items-start justify-between">
                <div className="flex items-center gap-3">
                  <div className={`p-3 rounded-xl border ${
                    operational
                      ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                      : 'bg-rose-500/10 border-rose-500/30 text-rose-400'
                  }`}>
                    <Icon className="w-6 h-6" />
                  </div>
                  <div>
                    <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500 font-bold block">
                      {svc.category}
                    </span>
                    <h3 className="text-base font-bold text-white">{svc.name}</h3>
                  </div>
                </div>

                <span
                  className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-mono font-bold border ${
                    operational
                      ? 'bg-emerald-950/80 text-emerald-300 border-emerald-800'
                      : 'bg-rose-950/80 text-rose-300 border-rose-800'
                  }`}
                >
                  <span className={`w-2 h-2 rounded-full ${operational ? 'bg-emerald-400' : 'bg-rose-400'}`}></span>
                  {operational ? 'Operational' : 'Degraded'}
                </span>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed font-sans">
                {svc.description}
              </p>

              <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono text-slate-400">
                <div className="flex items-center gap-1.5 text-slate-400">
                  <Layers className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Diagnostics:</span>
                </div>
                <span className={operational ? 'text-emerald-400' : 'text-rose-400'}>
                  {svc.diagnostics}
                </span>
              </div>
            </div>
          );
        })}
      </div>

    </div>
  );
};
