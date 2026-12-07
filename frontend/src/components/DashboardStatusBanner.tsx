import React from 'react';
import {
  Radio,
  Clock,
  Activity,
  ArrowRight,
} from 'lucide-react';
import { DashboardSummary } from '../types';
import { Link } from 'react-router-dom';

interface Props {
  summary: DashboardSummary | null;
  loading?: boolean;
}

export const DashboardStatusBanner: React.FC<Props> = ({ summary }) => {
  const freshness = summary?.data_freshness;
  const feedSync = summary?.last_feed_sync;
  const health = summary?.feed_health_summary;

  const getFreshnessBadge = (status?: string) => {
    switch (status) {
      case 'LIVE':
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 text-xs font-mono font-bold">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
            LIVE TELEMETRY
          </span>
        );
      case 'RECENT':
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-cyan-500/15 text-cyan-400 border border-cyan-500/30 text-xs font-mono font-bold">
            <span className="w-2 h-2 rounded-full bg-cyan-400" />
            RECENT (&lt; 1H)
          </span>
        );
      case 'NORMAL':
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-blue-500/15 text-blue-400 border border-blue-500/30 text-xs font-mono font-bold">
            <span className="w-2 h-2 rounded-full bg-blue-400" />
            ACTIVE (&lt; 24H)
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-amber-500/15 text-amber-400 border border-amber-500/30 text-xs font-mono font-bold">
            <span className="w-2 h-2 rounded-full bg-amber-400" />
            STALE TELEMETRY
          </span>
        );
    }
  };

  const formatAge = (seconds?: number | null) => {
    if (seconds == null) return 'No real indicators ingested yet';
    if (seconds < 60) return `${seconds}s ago`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
    return `${Math.floor(seconds / 86400)}d ago`;
  };

  return (
    <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
      {/* 1. Data Freshness Indicator */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-slate-800 flex flex-col justify-between shadow-xl">
        <div className="flex items-center justify-between text-slate-400 mb-2">
          <span className="text-[11px] font-mono uppercase font-semibold flex items-center gap-1.5">
            <Radio className="w-4 h-4 text-emerald-400" />
            Data Freshness
          </span>
          {getFreshnessBadge(freshness?.freshness_status)}
        </div>
        <div className="my-1">
          <div className="text-sm font-semibold text-slate-200">
            Last IoC Ingested: {formatAge(freshness?.age_seconds)}
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-0.5">
            {freshness?.last_indicator_at
              ? new Date(freshness.last_indicator_at).toLocaleString()
              : 'Awaiting live feed synchronization'}
          </div>
        </div>
        <div className="text-[10px] text-slate-500 font-mono pt-1">
          Derived directly from database timestamps
        </div>
      </div>

      {/* 2. Last Feed Synchronization Telemetry */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-slate-800 flex flex-col justify-between shadow-xl">
        <div className="flex items-center justify-between text-slate-400 mb-2">
          <span className="text-[11px] font-mono uppercase font-semibold flex items-center gap-1.5">
            <Clock className="w-4 h-4 text-cyan-400" />
            Last Feed Synchronization
          </span>
          {feedSync?.status && (
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                feedSync.status === 'Connected'
                  ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                  : feedSync.status === 'Rate Limited'
                  ? 'bg-orange-500/10 text-orange-400 border border-orange-500/30'
                  : feedSync.status === 'Failed'
                  ? 'bg-rose-500/10 text-rose-400 border border-rose-500/30'
                  : 'bg-amber-500/10 text-amber-400 border border-amber-500/30'
              }`}
            >
              {feedSync.status}
            </span>
          )}
        </div>
        <div className="my-1">
          <div className="text-sm font-semibold text-slate-200 truncate">
            {feedSync?.source_name || 'No sync executed yet'}
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-0.5 flex items-center gap-2">
            <span>
              {feedSync?.sync_at
                ? new Date(feedSync.sync_at).toLocaleTimeString()
                : 'Pending'}
            </span>
            {feedSync?.duration_ms != null && (
              <span>&bull; {feedSync.duration_ms}ms</span>
            )}
            {feedSync?.indicators_collected != null && (
              <span>&bull; {feedSync.indicators_collected} indicators</span>
            )}
          </div>
        </div>
        <Link
          to="/feed-health"
          className="text-[11px] text-cyan-400 hover:text-cyan-300 font-medium inline-flex items-center gap-1 transition-colors"
        >
          View feed health monitoring <ArrowRight className="w-3 h-3" />
        </Link>
      </div>

      {/* 3. Feed Health Summary Breakdown */}
      <div className="p-4 rounded-2xl bg-slate-900/90 border border-slate-800 flex flex-col justify-between shadow-xl">
        <div className="flex items-center justify-between text-slate-400 mb-2">
          <span className="text-[11px] font-mono uppercase font-semibold flex items-center gap-1.5">
            <Activity className="w-4 h-4 text-indigo-400" />
            Source Synchronization Status
          </span>
          <span className="text-xs font-mono text-slate-400">
            {health?.total_sources || 0} Sources
          </span>
        </div>
        <div className="grid grid-cols-5 gap-1.5 my-1 text-center font-mono">
          <div className="bg-slate-950 p-1.5 rounded-lg border border-slate-800/80">
            <div className="text-xs font-bold text-emerald-400">{health?.connected ?? 0}</div>
            <div className="text-[8px] uppercase text-slate-400">Connected</div>
          </div>
          <div className="bg-slate-950 p-1.5 rounded-lg border border-slate-800/80">
            <div className="text-xs font-bold text-amber-400">{health?.degraded ?? 0}</div>
            <div className="text-[8px] uppercase text-slate-400">Degraded</div>
          </div>
          <div className="bg-slate-950 p-1.5 rounded-lg border border-slate-800/80">
            <div className="text-xs font-bold text-orange-400">{health?.rate_limited ?? 0}</div>
            <div className="text-[8px] uppercase text-slate-400">Limited</div>
          </div>
          <div className="bg-slate-950 p-1.5 rounded-lg border border-slate-800/80">
            <div className="text-xs font-bold text-rose-400">{health?.failed ?? 0}</div>
            <div className="text-[8px] uppercase text-slate-400">Failed</div>
          </div>
          <div className="bg-slate-950 p-1.5 rounded-lg border border-slate-800/80">
            <div className="text-xs font-bold text-slate-400">{health?.not_configured ?? 0}</div>
            <div className="text-[8px] uppercase text-slate-500">Unset</div>
          </div>
        </div>
        <Link
          to="/feed-health"
          className="text-[11px] text-indigo-400 hover:text-indigo-300 font-medium inline-flex items-center gap-1 transition-colors"
        >
          Manage &amp; sync sources <ArrowRight className="w-3 h-3" />
        </Link>
      </div>
    </div>
  );
};
