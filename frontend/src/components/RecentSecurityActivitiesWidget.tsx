import React from 'react';
import { Shield, Clock, ArrowRight, User as UserIcon } from 'lucide-react';
import { RecentSecurityActivity } from '../types';
import { Link } from 'react-router-dom';

interface Props {
  activities?: RecentSecurityActivity[];
  loading?: boolean;
}

export const RecentSecurityActivitiesWidget: React.FC<Props> = ({
  activities = [],
  loading = false,
}) => {
  return (
    <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 shadow-xl space-y-4">
      <div className="flex items-center justify-between pb-3 border-b border-slate-800">
        <div>
          <span className="text-[10px] font-mono text-cyan-400 uppercase font-bold block">
            Audited SOC Telemetry
          </span>
          <h3 className="text-base font-bold text-white flex items-center gap-2 mt-0.5">
            <Shield className="w-4 h-4 text-cyan-400" />
            Recent Security Activities
          </h3>
        </div>
        <Link
          to="/audit"
          className="text-xs text-cyan-400 hover:text-cyan-300 font-medium inline-flex items-center gap-1 transition-colors"
        >
          View full audit trail <ArrowRight className="w-3.5 h-3.5" />
        </Link>
      </div>

      {loading ? (
        <div className="py-8 text-center text-slate-500 font-mono text-xs animate-pulse">
          Loading audited security events...
        </div>
      ) : activities.length === 0 ? (
        <div className="py-6 text-center text-slate-500 font-mono text-xs">
          No security events logged recently.
        </div>
      ) : (
        <div className="space-y-2.5">
          {activities.map((act) => (
            <div
              key={act.id}
              className="p-3 rounded-xl bg-slate-950/80 border border-slate-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-2 transition-colors hover:border-slate-700"
            >
              <div className="space-y-0.5">
                <div className="flex items-center gap-2">
                  <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-800 text-slate-300 border border-slate-700">
                    {act.action}
                  </span>
                  <span
                    className={`px-1.5 py-0.2 rounded text-[10px] font-mono font-semibold ${
                      act.status === 'SUCCESS'
                        ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                        : 'bg-rose-500/10 text-rose-400 border border-rose-500/30'
                    }`}
                  >
                    {act.status}
                  </span>
                  <span className="text-xs text-slate-400 flex items-center gap-1">
                    <UserIcon className="w-3 h-3 text-slate-500" />
                    {act.user_name || 'System'}
                  </span>
                </div>
                {act.details && (
                  <p className="text-xs text-slate-300 truncate max-w-xl font-mono">
                    {act.details}
                  </p>
                )}
              </div>

              <div className="text-[11px] font-mono text-slate-500 whitespace-nowrap flex items-center gap-1 shrink-0">
                <Clock className="w-3 h-3" />
                {new Date(act.timestamp).toLocaleTimeString()}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

