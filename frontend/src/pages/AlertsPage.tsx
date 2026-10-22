import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  Bell,
  CheckCircle2,
  Info,
  CheckCheck,
  RefreshCw,
  ExternalLink,
  ShieldAlert
} from 'lucide-react';
import { getUserAlerts, markAlertAsRead, markAllAlertsAsRead } from '../services/api';
import { AlertsListResponse } from '../types';

export const AlertsPage: React.FC = () => {

  const [data, setData] = useState<AlertsListResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [activeTab, setActiveTab] = useState<'all' | 'unread' | 'read' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'>('all');
  const [actionLoading, setActionLoading] = useState<number | null>(null);

  const fetchAlerts = async () => {
    setLoading(true);
    try {
      let unreadOnly = false;
      let sev: string | undefined = undefined;

      if (activeTab === 'unread') unreadOnly = true;
      else if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(activeTab)) {
        sev = activeTab;
      }

      const res = await getUserAlerts({
        unread_only: unreadOnly,
        severity: sev,
        limit: 50,
      });

      // Client-side filter for 'read' tab if selected
      if (activeTab === 'read') {
        res.items = res.items.filter((item) => item.is_read);
      }

      setData(res);
    } catch (err) {
      console.error('Failed to load user alerts:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
  }, [activeTab]);

  const handleMarkAsRead = async (alertId: number) => {
    setActionLoading(alertId);
    try {
      await markAlertAsRead(alertId);
      await fetchAlerts();
    } catch (err) {
      console.error(`Failed to mark alert ${alertId} as read:`, err);
    } finally {
      setActionLoading(null);
    }
  };

  const handleMarkAllAsRead = async () => {
    setLoading(true);
    try {
      await markAllAlertsAsRead();
      await fetchAlerts();
    } catch (err) {
      console.error('Failed to mark all as read:', err);
    } finally {
      setLoading(false);
    }
  };

  const getSeverityBadge = (sev: string) => {
    switch (sev.toUpperCase()) {
      case 'CRITICAL':
        return <span className="px-2.5 py-0.5 rounded text-[10px] font-mono font-bold bg-red-950 text-red-400 border border-red-800">CRITICAL</span>;
      case 'HIGH':
        return <span className="px-2.5 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-950 text-amber-400 border border-amber-800">HIGH</span>;
      case 'MEDIUM':
        return <span className="px-2.5 py-0.5 rounded text-[10px] font-mono font-bold bg-yellow-950 text-yellow-400 border border-yellow-800">MEDIUM</span>;
      default:
        return <span className="px-2.5 py-0.5 rounded text-[10px] font-mono font-bold bg-blue-950 text-blue-400 border border-blue-800">LOW</span>;
    }
  };

  return (
    <div className="max-w-5xl mx-auto space-y-6 py-4">
      
      {/* Header Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 mb-1">
            <Bell className="w-4 h-4" />
            <span>Alert Pipeline & Notifications</span>
          </div>
          <h1 className="text-2xl font-extrabold text-white tracking-tight">
            Security Threat Alerts
          </h1>
          <p className="text-xs text-slate-400 mt-0.5 font-sans">
            Real-time notifications triggered by critical indicators, sector matches, and multi-feed correlations.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {data && data.unread_count > 0 && (
            <button
              onClick={handleMarkAllAsRead}
              disabled={loading}
              className="px-3.5 py-1.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/20 text-xs font-bold transition-all flex items-center gap-1.5"
            >
              <CheckCheck className="w-4 h-4" /> Mark All as Read
            </button>
          )}

          <button
            onClick={fetchAlerts}
            disabled={loading}
            className="p-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-300 hover:text-white transition-all"
            title="Refresh Alerts"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Filter Tabs Header */}
      <div className="flex flex-wrap items-center gap-1.5 bg-slate-950 p-1.5 rounded-xl border border-slate-800 text-xs font-mono">
        {[
          { id: 'all', label: 'All Alerts' },
          { id: 'unread', label: `Unread (${data?.unread_count || 0})` },
          { id: 'read', label: 'Read' },
          { id: 'CRITICAL', label: 'Critical' },
          { id: 'HIGH', label: 'High' },
          { id: 'MEDIUM', label: 'Medium' },
          { id: 'LOW', label: 'Low' },
        ].map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id as any)}
            className={`px-3 py-1.5 rounded-lg font-bold transition-all ${
              activeTab === tab.id
                ? 'bg-cyan-500 text-slate-950 shadow-md'
                : 'text-slate-400 hover:text-white hover:bg-slate-900'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Loading State */}
      {loading && !data && (
        <div className="p-10 rounded-2xl bg-slate-900 border border-cyan-500/30 text-center font-mono text-xs text-cyan-400 animate-pulse">
          Loading security alerts...
        </div>
      )}

      {/* Alerts List */}
      <div className="space-y-4">
        {data && data.items.length > 0 ? (
          data.items.map((alert) => (
            <div
              key={alert.id}
              className={`p-5 rounded-2xl border transition-all shadow-xl flex flex-col sm:flex-row items-start justify-between gap-4 ${
                !alert.is_read
                  ? 'bg-slate-900/90 border-cyan-500/40 shadow-cyan-500/5'
                  : 'bg-slate-900/50 border-slate-800/80 opacity-80'
              }`}
            >
              <div className="space-y-2 flex-1">
                
                <div className="flex flex-wrap items-center gap-2">
                  {!alert.is_read && (
                    <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse" title="Unread"></span>
                  )}
                  {getSeverityBadge(alert.severity)}
                  <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-950 text-slate-300 border border-slate-800">
                    {alert.alert_type}
                  </span>
                  <span className="text-[10px] font-mono text-slate-500">
                    {new Date(alert.created_at).toLocaleString()}
                  </span>
                </div>

                <h3 className="text-base font-bold text-white font-mono flex items-center gap-2">
                  {alert.title}
                </h3>

                <p className="text-xs text-slate-300 font-sans leading-relaxed">
                  {alert.message}
                </p>

                {alert.threat && (
                  <div className="pt-2 flex items-center gap-2">
                    <Link
                      to={`/threats/${alert.threat.id}`}
                      className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-slate-950 border border-slate-800 hover:border-cyan-500/50 text-cyan-300 hover:text-white text-xs font-mono transition-all"
                    >
                      <ShieldAlert className="w-3.5 h-3.5 text-cyan-400" />
                      Inspect Indicator: <strong className="text-cyan-400">{alert.threat.indicator}</strong>
                      <ExternalLink className="w-3 h-3 ml-1" />
                    </Link>
                  </div>
                )}

              </div>

              {!alert.is_read && (
                <button
                  onClick={() => handleMarkAsRead(alert.id)}
                  disabled={actionLoading === alert.id}
                  className="px-3.5 py-1.5 rounded-xl bg-slate-950 border border-slate-800 hover:border-cyan-500/50 text-slate-300 hover:text-white text-xs font-mono font-bold transition-all shrink-0 flex items-center gap-1.5"
                >
                  {actionLoading === alert.id ? (
                    <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                  )}
                  Mark as Read
                </button>
              )}
            </div>
          ))
        ) : (
          !loading && (
            <div className="p-12 rounded-2xl bg-slate-900 border border-slate-800 text-center space-y-3">
              <Info className="w-8 h-8 text-slate-600 mx-auto" />
              <h3 className="text-sm font-bold text-white font-mono">No alerts found</h3>
              <p className="text-xs text-slate-400 max-w-sm mx-auto font-sans">
                There are no security alerts matching your selected filter ({activeTab}).
              </p>
            </div>
          )
        )}
      </div>

    </div>
  );
};
