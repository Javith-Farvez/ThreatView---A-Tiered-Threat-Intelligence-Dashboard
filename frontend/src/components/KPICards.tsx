import React from 'react';
import {
  ShieldAlert,
  AlertOctagon,
  AlertTriangle,
  Zap,
  CheckCircle2,
  Clock,
  TrendingUp,
  TrendingDown,
  Activity
} from 'lucide-react';
import { DashboardSummary } from '../types';

interface KPICardsProps {
  summary: DashboardSummary | null;
  loading: boolean;
}

export const KPICards: React.FC<KPICardsProps> = ({ summary, loading }) => {
  return (
    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4 mb-6">
      
      {/* 1. Total Threats */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-slate-800 flex flex-col justify-between shadow-xl">
        <div className="flex items-center justify-between text-slate-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold">Total Threats</span>
          <ShieldAlert className="w-4 h-4 text-cyan-400" />
        </div>
        <div className="text-2xl font-extrabold text-white my-1">
          {loading ? (
            <div className="h-7 w-20 bg-slate-800 animate-pulse rounded"></div>
          ) : (
            summary?.total_threats.toLocaleString() || '0'
          )}
        </div>
        <div className="flex items-center gap-1 text-[10px] font-mono text-emerald-400">
          <TrendingUp className="w-3 h-3" />
          <span>+12.4% vs last week</span>
        </div>
      </div>

      {/* 2. Critical Threats */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-red-950/80 shadow-lg shadow-red-950/20 flex flex-col justify-between">
        <div className="flex items-center justify-between text-red-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold">Critical Threats</span>
          <AlertOctagon className="w-4 h-4 text-red-400" />
        </div>
        <div className="text-2xl font-extrabold text-red-400 my-1">
          {loading ? (
            <div className="h-7 w-16 bg-slate-800 animate-pulse rounded"></div>
          ) : (
            summary?.critical_threats.toLocaleString() || '0'
          )}
        </div>
        <div className="flex items-center gap-1 text-[10px] font-mono text-red-400">
          <Activity className="w-3 h-3" />
          <span>Requires Instant SOC Action</span>
        </div>
      </div>

      {/* 3. High Threats */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-amber-950/80 flex flex-col justify-between shadow-xl">
        <div className="flex items-center justify-between text-amber-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold">High Threats</span>
          <AlertTriangle className="w-4 h-4 text-amber-400" />
        </div>
        <div className="text-2xl font-extrabold text-amber-400 my-1">
          {loading ? (
            <div className="h-7 w-16 bg-slate-800 animate-pulse rounded"></div>
          ) : (
            summary?.high_threats.toLocaleString() || '0'
          )}
        </div>
        <div className="flex items-center gap-1 text-[10px] font-mono text-amber-400/80">
          <TrendingUp className="w-3 h-3" />
          <span>+4.2% active surge</span>
        </div>
      </div>

      {/* 4. New Today */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-cyan-950/80 flex flex-col justify-between shadow-xl">
        <div className="flex items-center justify-between text-cyan-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold">New Today</span>
          <Zap className="w-4 h-4 text-cyan-400" />
        </div>
        <div className="text-2xl font-extrabold text-cyan-300 my-1">
          {loading ? (
            <div className="h-7 w-16 bg-slate-800 animate-pulse rounded"></div>
          ) : (
            summary?.new_threats_today.toLocaleString() || '0'
          )}
        </div>
        <div className="flex items-center gap-1 text-[10px] font-mono text-cyan-400">
          <TrendingDown className="w-3 h-3" />
          <span>-3.1% daily delta</span>
        </div>
      </div>

      {/* 5. Active Sources */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-slate-800 flex flex-col justify-between shadow-xl">
        <div className="flex items-center justify-between text-slate-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold">Active Sources</span>
          <CheckCircle2 className="w-4 h-4 text-emerald-400" />
        </div>
        <div className="text-2xl font-extrabold text-white my-1">
          {loading ? (
            <div className="h-7 w-12 bg-slate-800 animate-pulse rounded"></div>
          ) : (
            `${summary?.active_sources || 0} Feeds`
          )}
        </div>
        <div className="flex items-center gap-1 text-[10px] font-mono text-emerald-400">
          <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-ping"></span>
          <span>100% Ingestion Up</span>
        </div>
      </div>

      {/* 6. Last Sync */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-slate-800 flex flex-col justify-between shadow-xl">
        <div className="flex items-center justify-between text-slate-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold">Last Sync</span>
          <Clock className="w-4 h-4 text-cyan-400" />
        </div>
        <div className="text-xs font-mono font-bold text-slate-200 my-1 truncate">
          {loading ? (
            <div className="h-7 w-20 bg-slate-800 animate-pulse rounded"></div>
          ) : summary?.last_sync ? (
            new Date(summary.last_sync).toLocaleTimeString()
          ) : (
            'Recently'
          )}
        </div>
        <div className="flex items-center gap-1 text-[10px] font-mono text-slate-400">
          <span>Auto-sync 60m interval</span>
        </div>
      </div>

    </div>
  );
};
