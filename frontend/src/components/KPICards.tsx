import React from 'react';
import {
  ShieldAlert,
  AlertOctagon,
  AlertTriangle,
  Activity,
  Bookmark,
  Briefcase,
  Bell,
  Layers,
} from 'lucide-react';
import { DashboardSummary } from '../types';
import { Link } from 'react-router-dom';

interface KPICardsProps {
  summary: DashboardSummary | null;
  loading: boolean;
}

export const KPICards: React.FC<KPICardsProps> = ({ summary, loading }) => {
  const mediumCount = summary?.medium_threats ?? 0;
  const lowCount = summary?.low_threats ?? 0;

  return (
    <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-4 mb-6">
      {/* 1. Total Real Indicators */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-slate-800 flex flex-col justify-between shadow-xl">
        <div className="flex items-center justify-between text-slate-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold">Total Indicators</span>
          <ShieldAlert className="w-4 h-4 text-cyan-400" />
        </div>
        <div className="text-2xl font-extrabold text-white my-1">
          {loading ? (
            <div className="h-7 w-20 bg-slate-800 animate-pulse rounded" />
          ) : (
            (summary?.total_threats ?? 0).toLocaleString()
          )}
        </div>
        <div className="text-[10px] font-mono text-slate-400">
          {summary?.new_threats_today
            ? `${summary.new_threats_today.toLocaleString()} ingested today`
            : 'Verified DB total'}
        </div>
      </div>

      {/* 2. Critical Threats */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-red-950/80 shadow-lg shadow-red-950/20 flex flex-col justify-between">
        <div className="flex items-center justify-between text-red-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold">Critical</span>
          <AlertOctagon className="w-4 h-4 text-red-400" />
        </div>
        <div className="text-2xl font-extrabold text-red-400 my-1">
          {loading ? (
            <div className="h-7 w-16 bg-slate-800 animate-pulse rounded" />
          ) : (
            (summary?.critical_threats ?? 0).toLocaleString()
          )}
        </div>
        <div className="flex items-center gap-1 text-[10px] font-mono text-red-400/90">
          <Activity className="w-3 h-3" />
          <span>Severity: CRITICAL</span>
        </div>
      </div>

      {/* 3. High Threats */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-amber-950/80 flex flex-col justify-between shadow-xl">
        <div className="flex items-center justify-between text-amber-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold">High</span>
          <AlertTriangle className="w-4 h-4 text-amber-400" />
        </div>
        <div className="text-2xl font-extrabold text-amber-400 my-1">
          {loading ? (
            <div className="h-7 w-16 bg-slate-800 animate-pulse rounded" />
          ) : (
            (summary?.high_threats ?? 0).toLocaleString()
          )}
        </div>
        <div className="text-[10px] font-mono text-amber-400/80">
          <span>Severity: HIGH</span>
        </div>
      </div>

      {/* 4. Medium & Low Threats */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-slate-800 flex flex-col justify-between shadow-xl">
        <div className="flex items-center justify-between text-slate-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold">Medium / Low</span>
          <Layers className="w-4 h-4 text-blue-400" />
        </div>
        <div className="text-lg font-extrabold text-slate-200 my-1 font-mono">
          {loading ? (
            <div className="h-7 w-16 bg-slate-800 animate-pulse rounded" />
          ) : (
            <span>
              <span className="text-yellow-400">{mediumCount.toLocaleString()}</span>
              <span className="text-slate-500 mx-1">/</span>
              <span className="text-blue-400">{lowCount.toLocaleString()}</span>
            </span>
          )}
        </div>
        <div className="text-[10px] font-mono text-slate-400">
          <span>MED {mediumCount} &bull; LOW {lowCount}</span>
        </div>
      </div>

      {/* 5. Active Watchlist Count */}
      <Link
        to="/watchlist"
        className="p-4 rounded-2xl bg-slate-900/90 border border-indigo-950/80 hover:border-indigo-600/50 transition-all flex flex-col justify-between shadow-xl group"
      >
        <div className="flex items-center justify-between text-indigo-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold group-hover:text-indigo-300">
            Watchlist
          </span>
          <Bookmark className="w-4 h-4 text-indigo-400 group-hover:scale-110 transition-transform" />
        </div>
        <div className="text-2xl font-extrabold text-indigo-300 my-1">
          {loading ? (
            <div className="h-7 w-12 bg-slate-800 animate-pulse rounded" />
          ) : (
            summary?.active_watchlist_count ?? 0
          )}
        </div>
        <div className="flex items-center gap-1 text-[10px] font-mono text-indigo-400">
          <span>Tracked Indicators</span>
        </div>
      </Link>

      {/* 6. Open Investigations Count */}
      <Link
        to="/investigations"
        className="p-4 rounded-2xl bg-slate-900/90 border border-cyan-950/80 hover:border-cyan-600/50 transition-all flex flex-col justify-between shadow-xl group"
      >
        <div className="flex items-center justify-between text-cyan-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold group-hover:text-cyan-300">
            Investigations
          </span>
          <Briefcase className="w-4 h-4 text-cyan-400 group-hover:scale-110 transition-transform" />
        </div>
        <div className="text-2xl font-extrabold text-cyan-300 my-1">
          {loading ? (
            <div className="h-7 w-12 bg-slate-800 animate-pulse rounded" />
          ) : (
            summary?.open_investigations_count ?? 0
          )}
        </div>
        <div className="flex items-center gap-1 text-[10px] font-mono text-cyan-400">
          <span>Open SOC Cases</span>
        </div>
      </Link>

      {/* 7. Unread Alerts Count */}
      <Link
        to="/alerts"
        className="p-4 rounded-2xl bg-slate-900/90 border border-slate-800 hover:border-amber-500/50 transition-all flex flex-col justify-between shadow-xl group"
      >
        <div className="flex items-center justify-between text-amber-400 mb-1">
          <span className="text-[11px] font-mono uppercase font-semibold group-hover:text-amber-300">
            Unread Alerts
          </span>
          <Bell className="w-4 h-4 text-amber-400 group-hover:scale-110 transition-transform" />
        </div>
        <div className="text-2xl font-extrabold text-white my-1 flex items-center gap-2">
          {loading ? (
            <div className="h-7 w-12 bg-slate-800 animate-pulse rounded" />
          ) : (
            <>
              <span>{summary?.unread_alerts_count ?? 0}</span>
              {(summary?.unread_alerts_count ?? 0) > 0 && (
                <span className="w-2 h-2 rounded-full bg-amber-400 animate-ping" />
              )}
            </>
          )}
        </div>
        <div className="flex items-center gap-1 text-[10px] font-mono text-slate-400">
          <span>Pending Review</span>
        </div>
      </Link>
    </div>
  );
};
