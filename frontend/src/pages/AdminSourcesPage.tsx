import React, { useState, useEffect } from 'react';
import {
  Server,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Play,
  Radio,
  Power,
  Lock
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getAdminSources, syncAdminSource, updateAdminSourceStatus } from '../services/api';
import { AdminThreatSourceDetail } from '../types';

export const AdminSourcesPage: React.FC = () => {
  const { user } = useAuth();
  const [sources, setSources] = useState<AdminThreatSourceDetail[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [syncingId, setSyncingId] = useState<number | null>(null);
  const [togglingId, setTogglingId] = useState<number | null>(null);
  const [message, setMessage] = useState<{ text: string; type: 'success' | 'error' } | null>(null);

  const fetchSources = async () => {
    setLoading(true);
    try {
      const data = await getAdminSources();
      setSources(data);
    } catch (err: any) {
      console.error('Failed to load admin sources:', err);
      setMessage({ text: err?.response?.data?.detail || 'Failed to load threat sources.', type: 'error' });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchSources();
  }, []);

  const handleSync = async (sourceId: number, sourceName: string) => {
    setSyncingId(sourceId);
    setMessage(null);
    try {
      await syncAdminSource(sourceId);
      setMessage({
        text: `Successfully synced ${sourceName}! Pipeline execution finished.`,
        type: 'success',
      });
      await fetchSources();
    } catch (err: any) {
      console.error(`Sync error for ${sourceName}:`, err);
      setMessage({
        text: err.response?.data?.detail || `Failed to trigger sync for ${sourceName}.`,
        type: 'error',
      });
    } finally {
      setSyncingId(null);
    }
  };

  const handleToggleStatus = async (source: AdminThreatSourceDetail) => {
    setTogglingId(source.id);
    setMessage(null);
    try {
      const updated = await updateAdminSourceStatus(source.id, !source.enabled);
      setSources(prev => prev.map(s => s.id === source.id ? updated : s));
      setMessage({
        text: `Source '${source.name}' has been ${updated.enabled ? 'ENABLED' : 'DISABLED'}.`,
        type: 'success',
      });
    } catch (err: any) {
      console.error(`Error updating source status:`, err);
      setMessage({
        text: err.response?.data?.detail || `Failed to update status for ${source.name}.`,
        type: 'error',
      });
    } finally {
      setTogglingId(null);
    }
  };

  if (user?.role !== 'ADMIN') {
    return (
      <div className="p-8 max-w-4xl mx-auto text-center space-y-4">
        <div className="w-16 h-16 rounded-2xl bg-rose-500/10 border border-rose-500/20 text-rose-400 mx-auto flex items-center justify-center">
          <Lock className="w-8 h-8" />
        </div>
        <h2 className="text-2xl font-bold text-white">Administrator Access Required</h2>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          Threat feed management and ingestion configuration are restricted to SOC administrators.
        </p>
      </div>
    );
  }

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-8">
      
      {/* Page Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 pb-6 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 mb-1">
            <Radio className="w-4 h-4 animate-pulse" />
            <span>Feed Source Telemetry & Orchestration</span>
          </div>
          <h1 className="text-2xl font-bold text-white tracking-tight">
            Threat Intelligence Sources
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Configure automated ingestion feeds, inspect sync telemetry, and trigger on-demand pipeline updates.
          </p>
        </div>

        <button
          onClick={fetchSources}
          disabled={loading}
          className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-750 text-slate-200 border border-slate-700 text-xs font-semibold transition-all"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
          Refresh Sources
        </button>
      </div>

      {/* Notification Toast */}
      {message && (
        <div
          className={`p-4 rounded-xl border text-xs flex items-center justify-between shadow-lg ${
            message.type === 'success'
              ? 'bg-emerald-950/60 border-emerald-800 text-emerald-300'
              : 'bg-rose-950/60 border-rose-800 text-rose-300'
          }`}
        >
          <div className="flex items-center gap-3">
            {message.type === 'success' ? (
              <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
            ) : (
              <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0" />
            )}
            <span className="font-medium">{message.text}</span>
          </div>
          <button onClick={() => setMessage(null)} className="text-slate-400 hover:text-white text-xs font-mono">
            Dismiss
          </button>
        </div>
      )}

      {/* Grid of Feed Sources */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        {loading && sources.length === 0 ? (
          Array.from({ length: 3 }).map((_, idx) => (
            <div key={idx} className="p-6 rounded-2xl bg-slate-900 border border-slate-800 animate-pulse h-80"></div>
          ))
        ) : (
          sources.map((src) => {
            const isSyncing = syncingId === src.id;
            const isToggling = togglingId === src.id;
            const isConnected = src.status === 'Connected' || src.status === 'operational';
            const isDisabled = !src.enabled || src.status === 'disabled';
            const isRateLimited = src.status === 'Rate Limited';
            const isNotConfigured = src.status === 'Not Configured';

            return (
              <div
                key={src.id}
                className="p-6 rounded-2xl bg-slate-900/90 border border-slate-800 hover:border-slate-700 transition-all flex flex-col justify-between shadow-xl space-y-6"
              >
                <div>
                  {/* Top Bar with Name & Status */}
                  <div className="flex items-start justify-between mb-4">
                    <div className="flex items-center gap-2.5">
                      <div className="p-2 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400">
                        <Server className="w-5 h-5" />
                      </div>
                      <div>
                        <h3 className="font-bold text-white text-base">{src.name}</h3>
                        <span className="text-[10px] font-mono uppercase text-slate-400">
                          {src.source_type} Feed
                        </span>
                      </div>
                    </div>

                    <span
                      className={`px-2.5 py-1 rounded-full text-[10px] font-mono font-bold border uppercase ${
                        isDisabled
                          ? 'bg-slate-800 text-slate-400 border-slate-700'
                          : isConnected
                          ? 'bg-emerald-950/80 text-emerald-300 border-emerald-800'
                          : isRateLimited
                          ? 'bg-orange-950/80 text-orange-300 border-orange-800'
                          : isNotConfigured
                          ? 'bg-slate-800 text-slate-300 border-slate-700'
                          : 'bg-rose-950/80 text-rose-300 border-rose-800'
                      }`}
                    >
                      {isDisabled ? 'DISABLED' : src.status}
                    </span>
                  </div>

                  {/* Telemetry Metrics List */}
                  <div className="space-y-2.5 py-3 border-y border-slate-800/80 font-mono text-xs">
                    
                    {/* Enabled Flag */}
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">Enabled:</span>
                      <span className={src.enabled ? 'text-emerald-400 font-bold' : 'text-slate-500 font-bold'}>
                        {src.enabled ? 'YES' : 'NO'}
                      </span>
                    </div>

                    {/* Operational Status */}
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">Status:</span>
                      <span className={isConnected ? 'text-emerald-300 font-semibold' : isRateLimited ? 'text-orange-400 font-semibold' : isNotConfigured ? 'text-slate-400' : 'text-rose-400 font-semibold'}>
                        {isDisabled ? 'Disabled' : src.status}
                      </span>
                    </div>

                    {/* Records Count */}
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">Records:</span>
                      <span className="text-white font-bold">{src.records.toLocaleString()}</span>
                    </div>

                    {/* Last Sync */}
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">Last Sync:</span>
                      <span className="text-slate-300 text-[11px]">
                        {src.last_sync ? new Date(src.last_sync).toLocaleString() : 'Never'}
                      </span>
                    </div>

                    {/* Last Success */}
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">Last Success:</span>
                      <span className="text-slate-300 text-[11px]">
                        {src.last_success ? new Date(src.last_success).toLocaleString() : 'Never'}
                      </span>
                    </div>

                    {/* Last Error */}
                    <div className="pt-1">
                      <span className="text-slate-400 block mb-1">Last Error:</span>
                      <div className={`p-2 rounded-lg text-[10px] break-all max-h-16 overflow-y-auto ${
                        src.last_error
                          ? 'bg-rose-950/40 border border-rose-900/60 text-rose-300'
                          : 'bg-slate-950 border border-slate-850 text-slate-500'
                      }`}>
                        {src.last_error || 'None reported'}
                      </div>
                    </div>

                  </div>
                </div>

                {/* Actions: Enable/Disable & Sync Now */}
                <div className="space-y-2 pt-2">
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      onClick={() => handleToggleStatus(src)}
                      disabled={isToggling}
                      className={`flex items-center justify-center gap-1.5 py-2 px-3 rounded-xl font-bold text-xs border transition-all ${
                        src.enabled
                          ? 'bg-slate-800 hover:bg-slate-750 text-amber-300 border-amber-800/40'
                          : 'bg-emerald-950/60 hover:bg-emerald-900/60 text-emerald-300 border-emerald-800/60'
                      }`}
                    >
                      <Power className="w-3.5 h-3.5" />
                      <span>{src.enabled ? 'Disable' : 'Enable'}</span>
                    </button>

                    <button
                      onClick={() => handleSync(src.id, src.name)}
                      disabled={isSyncing || !src.enabled}
                      className="flex items-center justify-center gap-1.5 py-2 px-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-bold text-xs shadow-lg shadow-cyan-950/50 disabled:opacity-50 disabled:cursor-not-allowed transition-all"
                    >
                      {isSyncing ? (
                        <>
                          <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                          <span>Syncing...</span>
                        </>
                      ) : (
                        <>
                          <Play className="w-3.5 h-3.5 fill-white" />
                          <span>Sync Now</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>

              </div>
            );
          })
        )}
      </div>

    </div>
  );
};
