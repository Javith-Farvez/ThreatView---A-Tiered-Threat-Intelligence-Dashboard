import React, { useEffect, useState } from 'react';
import { 
  Users, 
  ShieldAlert, 
  Radio, 
  CheckCircle2, 
  AlertTriangle, 
  RefreshCw, 
  Clock, 
  Server,
  ArrowRight,
  ShieldCheck,
  Zap,
  Lock
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { getAdminDashboardStats, getHealth } from '../services/api';
import { AdminDashboardStats, HealthResponse } from '../types';

export const AdminDashboardPage: React.FC = () => {
  const { user } = useAuth();
  const [stats, setStats] = useState<AdminDashboardStats | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const fetchAdminData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [statsData, healthData] = await Promise.all([
        getAdminDashboardStats(),
        getHealth()
      ]);
      setStats(statsData);
      setHealth(healthData);
    } catch (err: any) {
      console.error('Failed to load admin stats:', err);
      setError(err?.response?.data?.detail || 'Failed to load administrative telemetry.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAdminData();
  }, []);

  if (user?.role !== 'ADMIN') {
    return (
      <div className="p-8 max-w-4xl mx-auto text-center space-y-4">
        <div className="w-16 h-16 rounded-2xl bg-rose-500/10 border border-rose-500/20 text-rose-400 mx-auto flex items-center justify-center">
          <Lock className="w-8 h-8" />
        </div>
        <h2 className="text-2xl font-bold text-white">Administrator Access Required</h2>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          This section is restricted to ThreatView SOC administrators. Your current account role does not have administrative privileges.
        </p>
        <Link
          to="/dashboard"
          className="inline-flex items-center gap-2 px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-xl text-xs font-semibold"
        >
          Return to Dashboard
        </Link>
      </div>
    );
  }

  const formatStatus = (val?: string) => {
    return val?.toLowerCase() === 'healthy' ? 'Operational' : 'Degraded';
  };

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-8">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 mb-1">
            <ShieldCheck className="w-4 h-4" />
            <span>Root Admin Console</span>
          </div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Admin & Platform Overview</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time subscriber metrics, system health, and threat feed ingestion telemetry.
          </p>
        </div>

        <button
          onClick={fetchAdminData}
          disabled={loading}
          className="flex items-center gap-2 px-3.5 py-2 bg-slate-800 hover:bg-slate-750 text-slate-200 border border-slate-700 rounded-xl text-xs font-semibold transition-all self-start md:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
          <span>Refresh Data</span>
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-950/60 border border-rose-800 text-rose-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* KPI Section: 8 Metrics Required */}
      <div>
        <h2 className="text-xs font-mono uppercase text-slate-400 tracking-wider mb-3">
          Platform Summary Telemetry
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          
          {/* Total Users */}
          <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-2xl shadow-sm">
            <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
              <span>Total Users</span>
              <Users className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="text-3xl font-extrabold text-white mt-2">
              {stats?.total_users ?? '—'}
            </div>
            <p className="text-[11px] text-slate-500 mt-1">All registered accounts</p>
          </div>

          {/* Free Users */}
          <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-2xl shadow-sm">
            <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
              <span>Free Users</span>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300">FREE</span>
            </div>
            <div className="text-3xl font-extrabold text-slate-200 mt-2">
              {stats?.free_users ?? '—'}
            </div>
            <p className="text-[11px] text-slate-500 mt-1">Free tier accounts</p>
          </div>

          {/* Pro Users */}
          <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-2xl shadow-sm">
            <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
              <span>Pro Users</span>
              <Zap className="w-4 h-4 text-purple-400" />
            </div>
            <div className="text-3xl font-extrabold text-purple-400 mt-2">
              {stats?.pro_users ?? '—'}
            </div>
            <p className="text-[11px] text-slate-500 mt-1">PRO plan subscribers</p>
          </div>

          {/* Total Threats */}
          <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-2xl shadow-sm">
            <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
              <span>Total Threats</span>
              <ShieldAlert className="w-4 h-4 text-rose-400" />
            </div>
            <div className="text-3xl font-extrabold text-white mt-2">
              {stats?.total_threats?.toLocaleString() ?? '—'}
            </div>
            <p className="text-[11px] text-slate-500 mt-1">Indexed threat database</p>
          </div>

          {/* Threats Today */}
          <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-2xl shadow-sm">
            <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
              <span>Threats Today</span>
              <Clock className="w-4 h-4 text-amber-400" />
            </div>
            <div className="text-3xl font-extrabold text-amber-400 mt-2">
              {stats?.threats_today ?? '—'}
            </div>
            <p className="text-[11px] text-slate-500 mt-1">Ingested in last 24h</p>
          </div>

          {/* Active Feeds */}
          <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-2xl shadow-sm">
            <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
              <span>Active Feeds</span>
              <Radio className="w-4 h-4 text-emerald-400" />
            </div>
            <div className="text-3xl font-extrabold text-emerald-400 mt-2">
              {stats?.active_feeds ?? '—'}
            </div>
            <p className="text-[11px] text-slate-500 mt-1">Enabled feed sources</p>
          </div>

          {/* Failed Feeds */}
          <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-2xl shadow-sm">
            <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
              <span>Failed Feeds</span>
              <AlertTriangle className="w-4 h-4 text-rose-400" />
            </div>
            <div className="text-3xl font-extrabold text-rose-400 mt-2">
              {stats?.failed_feeds ?? '—'}
            </div>
            <p className="text-[11px] text-slate-500 mt-1">Feeds reporting errors</p>
          </div>

          {/* Last Successful Ingestion */}
          <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-2xl shadow-sm">
            <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
              <span>Last Ingestion</span>
              <CheckCircle2 className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="text-base font-bold text-slate-200 mt-3 font-mono truncate" title={stats?.last_successful_ingestion || 'None'}>
              {stats?.last_successful_ingestion
                ? new Date(stats.last_successful_ingestion).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
                : 'Pending'}
            </div>
            <p className="text-[11px] text-slate-500 mt-1">
              {stats?.last_successful_ingestion
                ? new Date(stats.last_successful_ingestion).toLocaleDateString()
                : 'No sync yet'}
            </p>
          </div>

        </div>
      </div>

      {/* System Health Status Cards */}
      <div>
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-xs font-mono uppercase text-slate-400 tracking-wider">
            System Health Overview
          </h2>
          <Link to="/admin/health" className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 flex items-center gap-1">
            <span>Detailed Telemetry</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            { name: 'API Gateway', status: health?.api, desc: 'FastAPI HTTP/REST Endpoints' },
            { name: 'Database Engine', status: health?.database, desc: 'PostgreSQL / SQLite Storage' },
            { name: 'APScheduler ETL', status: health?.scheduler, desc: 'Automated 60m Background Cron' },
            { name: 'Ingestion Feeds', status: health?.feeds, desc: 'AlienVault OTX & PhishTank' },
          ].map((svc) => {
            const isHealthy = svc.status?.toLowerCase() === 'healthy';
            return (
              <div
                key={svc.name}
                className="p-4 bg-slate-900/80 border border-slate-800 rounded-2xl flex items-center justify-between"
              >
                <div>
                  <h3 className="text-sm font-bold text-white">{svc.name}</h3>
                  <p className="text-[11px] text-slate-400 mt-0.5">{svc.desc}</p>
                </div>
                <div className="text-right">
                  <span
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono font-bold ${
                      isHealthy
                        ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-800/80'
                        : 'bg-rose-950/80 text-rose-300 border border-rose-800/80'
                    }`}
                  >
                    <span className={`w-2 h-2 rounded-full ${isHealthy ? 'bg-emerald-400' : 'bg-rose-400 animate-pulse'}`}></span>
                    {formatStatus(svc.status)}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Quick Action Navigation Panels */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Link
          to="/admin/users"
          className="p-5 bg-gradient-to-r from-slate-900 via-slate-900 to-cyan-950/20 border border-slate-800 hover:border-cyan-500/40 rounded-2xl transition-all group flex items-center justify-between"
        >
          <div className="flex items-center gap-4">
            <div className="p-3 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 group-hover:scale-105 transition-all">
              <Users className="w-6 h-6" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white group-hover:text-cyan-300 transition-colors">
                Manage Platform Users
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Search subscribers, toggle active status, and modify user plans.
              </p>
            </div>
          </div>
          <ArrowRight className="w-5 h-5 text-slate-600 group-hover:text-cyan-400 group-hover:translate-x-1 transition-all" />
        </Link>

        <Link
          to="/admin/sources"
          className="p-5 bg-gradient-to-r from-slate-900 via-slate-900 to-cyan-950/20 border border-slate-800 hover:border-cyan-500/40 rounded-2xl transition-all group flex items-center justify-between"
        >
          <div className="flex items-center gap-4">
            <div className="p-3 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 group-hover:scale-105 transition-all">
              <Server className="w-6 h-6" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white group-hover:text-cyan-300 transition-colors">
                Configure Threat Sources
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Inspect feed telemetry, enable/disable sources, or trigger immediate syncs.
              </p>
            </div>
          </div>
          <ArrowRight className="w-5 h-5 text-slate-600 group-hover:text-cyan-400 group-hover:translate-x-1 transition-all" />
        </Link>
      </div>

    </div>
  );
};
