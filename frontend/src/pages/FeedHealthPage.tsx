import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Database,
  Play,
  Radio,
  RefreshCw,
  Server,
  ShieldAlert,
  SlidersHorizontal,
  XCircle,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getFeedHealth, getFeedSyncLogs, syncAllFeedSources, syncFeedSource } from '../services/api';
import {
  FeedHealthItem,
  FeedHealthListResponse,
  FeedHealthStatus,
  FeedSyncLog,
} from '../types';

const STATUS_BADGE_MAP: Record<
  FeedHealthStatus,
  { bg: string; text: string; border: string; dot: string }
> = {
  Connected: {
    bg: 'bg-emerald-950/60',
    text: 'text-emerald-400',
    border: 'border-emerald-800/70',
    dot: 'bg-emerald-400',
  },
  Degraded: {
    bg: 'bg-amber-950/60',
    text: 'text-amber-400',
    border: 'border-amber-800/70',
    dot: 'bg-amber-400',
  },
  'Rate Limited': {
    bg: 'bg-orange-950/60',
    text: 'text-orange-400',
    border: 'border-orange-800/70',
    dot: 'bg-orange-400',
  },
  Failed: {
    bg: 'bg-rose-950/60',
    text: 'text-rose-400',
    border: 'border-rose-800/70',
    dot: 'bg-rose-400',
  },
  'Not Configured': {
    bg: 'bg-zinc-900',
    text: 'text-zinc-400',
    border: 'border-zinc-700',
    dot: 'bg-zinc-500',
  },
};

function formatDateTime(value: string | null | undefined): string {
  if (!value) return 'Never';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return 'Invalid date';
  return d.toLocaleString();
}

function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return 'N/A';
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export const FeedHealthPage: React.FC = () => {
  const { user } = useAuth();
  const isAdmin = user?.role === 'ADMIN';

  const [data, setData] = useState<FeedHealthListResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'ALL' | FeedHealthStatus>('ALL');
  const [syncingId, setSyncingId] = useState<number | null>(null);
  const [syncingAll, setSyncingAll] = useState<boolean>(false);
  const [feedback, setFeedback] = useState<{ text: string; type: 'success' | 'warning' | 'error' } | null>(null);
  const [expandedSourceId, setExpandedSourceId] = useState<number | null>(null);
  const [logsBySource, setLogsBySource] = useState<Record<number, FeedSyncLog[]>>({});
  const [loadingLogsId, setLoadingLogsId] = useState<number | null>(null);

  const loadHealth = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await getFeedHealth(5);
      setData(res);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to retrieve feed health telemetry.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadHealth();
  }, [loadHealth]);

  const handleSyncSource = async (source: FeedHealthItem) => {
    if (!isAdmin) return;
    setSyncingId(source.id);
    setFeedback(null);
    try {
      const res = await syncFeedSource(source.id);
      const reportStatus = res.sync_report?.status;
      if (reportStatus === 'success') {
        setFeedback({
          text: `Synced '${source.name}': ${res.sync_report.created ?? 0} created, ${res.sync_report.updated ?? 0} updated.`,
          type: 'success',
        });
      } else if (reportStatus === 'rate_limited') {
        setFeedback({
          text: `'${source.name}' is Rate Limited (HTTP 429): ${res.sync_report?.error || 'Upstream API quota exceeded.'}`,
          type: 'warning',
        });
      } else if (reportStatus === 'not_configured') {
        setFeedback({
          text: `'${source.name}' is Not Configured: ${res.sync_report?.error || 'Missing credentials/configuration.'}`,
          type: 'warning',
        });
      } else if (reportStatus === 'disabled') {
        setFeedback({
          text: `'${source.name}' is currently disabled.`,
          type: 'warning',
        });
      } else {
        setFeedback({
          text: `Sync failed for '${source.name}': ${res.sync_report?.error || 'Unknown ingestion error.'}`,
          type: 'error',
        });
      }
      await loadHealth();
      if (expandedSourceId === source.id) {
        const logPage = await getFeedSyncLogs(source.id, 0, 20);
        setLogsBySource((prev) => ({ ...prev, [source.id]: logPage.items }));
      }
    } catch (err: any) {
      setFeedback({
        text: err?.response?.data?.detail || `Manual sync failed for '${source.name}'.`,
        type: 'error',
      });
    } finally {
      setSyncingId(null);
    }
  };

  const handleSyncAll = async () => {
    if (!isAdmin) return;
    setSyncingAll(true);
    setFeedback(null);
    try {
      const res = await syncAllFeedSources();
      setData(res.overview);
      const failedCount = res.reports.filter((r) => r.status === 'error').length;
      const notConfCount = res.reports.filter((r) => r.status === 'not_configured').length;
      if (failedCount > 0 || notConfCount > 0) {
        setFeedback({
          text: `Sync-All completed with ${failedCount} failed and ${notConfCount} not configured feed(s).`,
          type: 'warning',
        });
      } else {
        setFeedback({
          text: res.message,
          type: 'success',
        });
      }
    } catch (err: any) {
      setFeedback({
        text: err?.response?.data?.detail || 'Failed to execute Sync All feeds.',
        type: 'error',
      });
    } finally {
      setSyncingAll(false);
    }
  };

  const toggleLogs = async (sourceId: number) => {
    if (expandedSourceId === sourceId) {
      setExpandedSourceId(null);
      return;
    }
    setExpandedSourceId(sourceId);
    setLoadingLogsId(sourceId);
    try {
      const page = await getFeedSyncLogs(sourceId, 0, 20);
      setLogsBySource((prev) => ({ ...prev, [sourceId]: page.items }));
    } catch (err) {
      console.error('Failed to load sync logs:', err);
    } finally {
      setLoadingLogsId(null);
    }
  };

  const summary = data?.summary;
  const sources = data?.sources ?? [];
  const filteredSources =
    statusFilter === 'ALL' ? sources : sources.filter((s) => s.health_status === statusFilter);

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-7 space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-zinc-800/90">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-amber-400/90 mb-1">
            <Radio className="w-3.5 h-3.5" />
            <span>THREAT INTELLIGENCE PIPELINE TELEMETRY</span>
          </div>
          <h1 className="text-2xl font-semibold text-zinc-100 tracking-tight">
            Feed Health Monitoring
          </h1>
          <p className="text-xs text-zinc-400 mt-1">
            Real-time connection status, synchronization schedules, API response codes, and ingestion errors across all threat feeds.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={loadHealth}
            disabled={loading}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-700/80 text-xs font-medium transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-amber-400' : ''}`} />
            <span>Refresh</span>
          </button>

          {isAdmin && (
            <button
              type="button"
              onClick={handleSyncAll}
              disabled={syncingAll || loading}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-zinc-950 font-semibold text-xs transition-colors disabled:opacity-50"
            >
              <Play className={`w-3.5 h-3.5 ${syncingAll ? 'animate-pulse' : ''}`} />
              <span>{syncingAll ? 'Syncing All...' : 'Sync All Feeds'}</span>
            </button>
          )}
        </div>
      </div>

      {/* Feedback Banner */}
      {feedback && (
        <div
          role="status"
          className={`p-3.5 rounded-lg border text-xs flex items-center justify-between gap-3 ${
            feedback.type === 'success'
              ? 'bg-emerald-950/40 border-emerald-800/70 text-emerald-300'
              : feedback.type === 'warning'
              ? 'bg-amber-950/40 border-amber-800/70 text-amber-300'
              : 'bg-rose-950/40 border-rose-800/70 text-rose-300'
          }`}
        >
          <div className="flex items-center gap-2.5">
            {feedback.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 shrink-0" />
            ) : feedback.type === 'warning' ? (
              <AlertTriangle className="w-4 h-4 shrink-0" />
            ) : (
              <XCircle className="w-4 h-4 shrink-0" />
            )}
            <span>{feedback.text}</span>
          </div>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="text-zinc-400 hover:text-zinc-200 font-mono text-[11px]"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Error State */}
      {error && (
        <div className="p-4 rounded-lg bg-rose-950/40 border border-rose-800/70 text-rose-300 text-xs flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
          <button
            type="button"
            onClick={loadHealth}
            className="px-2.5 py-1 rounded bg-rose-900/50 hover:bg-rose-900 text-rose-200 font-medium"
          >
            Retry
          </button>
        </div>
      )}

      {/* Summary KPI Strip */}
      {summary && (
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3">
          <div className="p-3.5 rounded-lg bg-[#141820] border border-zinc-800/90">
            <div className="text-[11px] font-mono text-zinc-400">TOTAL SOURCES</div>
            <div className="text-xl font-semibold text-zinc-100 mt-1">{summary.total_sources}</div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#141820] border border-emerald-900/50">
            <div className="text-[11px] font-mono text-emerald-400/90">CONNECTED</div>
            <div className="text-xl font-semibold text-emerald-400 mt-1">{summary.connected_count}</div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#141820] border border-amber-900/50">
            <div className="text-[11px] font-mono text-amber-400/90">DEGRADED</div>
            <div className="text-xl font-semibold text-amber-400 mt-1">{summary.degraded_count}</div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#141820] border border-orange-900/50">
            <div className="text-[11px] font-mono text-orange-400/90">RATE LIMITED</div>
            <div className="text-xl font-semibold text-orange-400 mt-1">{summary.rate_limited_count}</div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#141820] border border-rose-900/50">
            <div className="text-[11px] font-mono text-rose-400/90">FAILED</div>
            <div className="text-xl font-semibold text-rose-400 mt-1">{summary.failed_count}</div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#141820] border border-zinc-800">
            <div className="text-[11px] font-mono text-zinc-400">NOT CONFIGURED</div>
            <div className="text-xl font-semibold text-zinc-300 mt-1">{summary.not_configured_count}</div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#141820] border border-zinc-800/90">
            <div className="text-[11px] font-mono text-zinc-400 flex items-center gap-1">
              <Clock className="w-3 h-3" />
              <span>NEXT SYNC</span>
            </div>
            <div className="text-xs font-mono text-zinc-200 mt-1.5 truncate" title={formatDateTime(summary.next_scheduled_sync)}>
              {summary.next_scheduled_sync ? formatDateTime(summary.next_scheduled_sync) : `Every ${summary.sync_interval_minutes}m`}
            </div>
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="inline-flex items-center gap-1.5 text-xs text-zinc-400 mr-1">
            <SlidersHorizontal className="w-3.5 h-3.5" />
            Filter:
          </span>
          {(['ALL', 'Connected', 'Degraded', 'Rate Limited', 'Failed', 'Not Configured'] as const).map((status) => (
            <button
              key={status}
              type="button"
              onClick={() => setStatusFilter(status)}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors border ${
                statusFilter === status
                  ? 'bg-zinc-800 text-zinc-100 border-zinc-600'
                  : 'bg-[#141820] text-zinc-400 border-zinc-800 hover:text-zinc-200'
              }`}
            >
              {status === 'ALL' ? 'All Feeds' : status}
            </button>
          ))}
        </div>

        {summary && (
          <div className="text-xs font-mono text-zinc-400 flex items-center gap-3">
            <span>
              Total Indicators: <strong className="text-zinc-200">{summary.total_indicators.toLocaleString()}</strong>
            </span>
            <span>
              Failed Requests: <strong className={summary.total_failed_requests > 0 ? 'text-rose-400' : 'text-zinc-200'}>{summary.total_failed_requests}</strong>
            </span>
          </div>
        )}
      </div>

      {/* Loading Skeleton */}
      {loading && !data ? (
        <div className="space-y-4">
          {Array.from({ length: 3 }).map((_, idx) => (
            <div key={idx} className="h-44 rounded-xl bg-[#141820] border border-zinc-800 animate-pulse" />
          ))}
        </div>
      ) : filteredSources.length === 0 ? (
        <div className="p-10 rounded-xl bg-[#141820] border border-zinc-800 text-center space-y-2">
          <Database className="w-8 h-8 text-zinc-500 mx-auto" />
          <p className="text-sm font-medium text-zinc-200">No threat feeds match this filter</p>
          <p className="text-xs text-zinc-400">Try selecting "All Feeds" or refreshing telemetry.</p>
        </div>
      ) : (
        <div className="space-y-4">
          {filteredSources.map((src) => {
            const badge = STATUS_BADGE_MAP[src.health_status] ?? STATUS_BADGE_MAP['Not Configured'];
            const isSyncing = syncingId === src.id;
            const isExpanded = expandedSourceId === src.id;
            const logs = logsBySource[src.id] ?? src.recent_logs ?? [];

            return (
              <div
                key={src.id}
                className="rounded-xl bg-[#141820] border border-zinc-800/90 overflow-hidden transition-colors hover:border-zinc-700/80"
              >
                <div className="p-5 space-y-4">
                  {/* Top Row */}
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div className="flex items-start gap-3">
                      <div className="p-2.5 rounded-lg bg-zinc-900 border border-zinc-800 text-zinc-300 shrink-0">
                        <Server className="w-5 h-5" />
                      </div>
                      <div>
                        <div className="flex flex-wrap items-center gap-2.5">
                          <h2 className="text-base font-semibold text-zinc-100">{src.name}</h2>
                          <span
                            className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-mono font-medium border ${badge.bg} ${badge.text} ${badge.border}`}
                          >
                            <span className={`w-1.5 h-1.5 rounded-full ${badge.dot}`} />
                            {src.health_status}
                          </span>
                          {src.normalization_quality && (
                            <span
                              title="Normalization Quality Status (distinct from API connection status)"
                              className={`px-2 py-0.5 rounded-full text-[10px] font-mono border ${
                                src.normalization_quality === 'Clean'
                                  ? 'bg-emerald-950/30 text-emerald-300 border-emerald-800/50'
                                  : src.normalization_quality === 'Unsupported Metadata Skipped'
                                  ? 'bg-sky-950/40 text-sky-300 border-sky-800/60'
                                  : src.normalization_quality === 'Partial Rejections'
                                  ? 'bg-amber-950/40 text-amber-300 border-amber-800/60'
                                  : src.normalization_quality === 'Rate Limited'
                                  ? 'bg-orange-950/40 text-orange-300 border-orange-800/60'
                                  : src.normalization_quality.includes('Failed') || src.normalization_quality.includes('Error')
                                  ? 'bg-rose-950/40 text-rose-300 border-rose-800/60'
                                  : 'bg-zinc-900 text-zinc-400 border-zinc-800'
                              }`}
                            >
                              Quality: {src.normalization_quality}
                            </span>
                          )}
                          <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[10px] font-mono text-zinc-400 uppercase">
                            {src.source_type}
                          </span>
                        </div>
                        <p className="text-xs font-mono text-zinc-500 mt-1 break-all">
                          Connection: <span className="text-zinc-300">{src.connection_status}</span>
                          {src.api_url ? ` · Endpoint: ${src.api_url}` : ''}
                        </p>
                      </div>
                    </div>

                    {/* Actions */}
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => toggleLogs(src.id)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-700/80 text-xs font-medium transition-colors"
                      >
                        <Activity className="w-3.5 h-3.5" />
                        <span>Sync Logs</span>
                        {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      </button>

                      {isAdmin && (
                        <button
                          type="button"
                          onClick={() => handleSyncSource(src)}
                          disabled={isSyncing || !src.enabled}
                          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-zinc-950 font-semibold text-xs transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                        >
                          {isSyncing ? (
                            <>
                              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                              <span>Syncing...</span>
                            </>
                          ) : (
                            <>
                              <Play className="w-3.5 h-3.5" />
                              <span>Sync Now</span>
                            </>
                          )}
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Metrics Grid */}
                  <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 pt-3 border-t border-zinc-800/80 text-xs">
                    <div>
                      <span className="text-zinc-500 font-mono text-[10px] uppercase block">Last Successful Sync</span>
                      <span className="text-zinc-200 font-mono text-[11px] mt-0.5 block">
                        {formatDateTime(src.last_success_at)}
                      </span>
                    </div>
                    <div>
                      <span className="text-zinc-500 font-mono text-[10px] uppercase block">Next Scheduled Sync</span>
                      <span className="text-zinc-200 font-mono text-[11px] mt-0.5 block">
                        {src.enabled ? formatDateTime(src.next_scheduled_sync) : 'Paused (Disabled)'}
                      </span>
                    </div>
                    <div>
                      <span className="text-zinc-500 font-mono text-[10px] uppercase block">Indicators Collected</span>
                      <span className="text-zinc-100 font-mono font-semibold mt-0.5 block">
                        {src.indicators_collected.toLocaleString()}
                        <span className="text-zinc-500 font-normal ml-1">
                          (last: {src.last_indicators_collected})
                        </span>
                      </span>
                    </div>
                    <div>
                      <span className="text-zinc-500 font-mono text-[10px] uppercase block">Failed Requests</span>
                      <span
                        className={`font-mono font-semibold mt-0.5 block ${
                          src.failed_requests_count > 0 ? 'text-rose-400' : 'text-zinc-200'
                        }`}
                      >
                        {src.failed_requests_count}
                      </span>
                    </div>
                    <div>
                      <span className="text-zinc-500 font-mono text-[10px] uppercase block">API Response Status</span>
                      <span
                        className={`font-mono font-semibold mt-0.5 block ${
                          src.last_api_status === 200
                            ? 'text-emerald-400'
                            : src.last_api_status
                            ? 'text-rose-400'
                            : 'text-zinc-400'
                        }`}
                      >
                        {src.last_api_status ? `HTTP ${src.last_api_status}` : 'N/A'}
                      </span>
                    </div>
                    <div>
                      <span className="text-zinc-500 font-mono text-[10px] uppercase block">Ingestion Duration</span>
                      <span className="text-zinc-200 font-mono mt-0.5 block">
                        {formatDuration(src.last_duration_ms)}
                      </span>
                    </div>
                  </div>

                  {/* Detailed Last Sync Telemetry Counters */}
                  <div className="grid grid-cols-3 sm:grid-cols-6 gap-2.5 pt-2.5 border-t border-zinc-800/50 text-[11px] font-mono">
                    <div className="px-2.5 py-1.5 rounded bg-zinc-950/70 border border-zinc-800/70">
                      <span className="text-zinc-500 text-[10px] uppercase block">Fetched</span>
                      <span className="text-zinc-200 font-semibold">{src.last_fetched_count}</span>
                    </div>
                    <div className="px-2.5 py-1.5 rounded bg-zinc-950/70 border border-zinc-800/70">
                      <span className="text-zinc-500 text-[10px] uppercase block">Inserted</span>
                      <span className="text-emerald-400 font-semibold">{src.last_inserted_count}</span>
                    </div>
                    <div className="px-2.5 py-1.5 rounded bg-zinc-950/70 border border-zinc-800/70">
                      <span className="text-zinc-500 text-[10px] uppercase block">Updated</span>
                      <span className="text-sky-400 font-semibold">{src.last_updated_count}</span>
                    </div>
                    <div className="px-2.5 py-1.5 rounded bg-zinc-950/70 border border-zinc-800/70">
                      <span className="text-zinc-500 text-[10px] uppercase block">Duplicate</span>
                      <span className="text-zinc-300 font-semibold">{src.last_duplicate_count}</span>
                    </div>
                    <div className="px-2.5 py-1.5 rounded bg-zinc-950/70 border border-zinc-800/70">
                      <span className="text-zinc-500 text-[10px] uppercase block">Rejected</span>
                      <span className={src.last_rejected_count > 0 ? 'text-amber-400 font-semibold' : 'text-zinc-400 font-semibold'}>
                        {src.last_rejected_count}
                      </span>
                    </div>
                    <div className="px-2.5 py-1.5 rounded bg-zinc-950/70 border border-zinc-800/70">
                      <span className="text-zinc-500 text-[10px] uppercase block">Unsupported</span>
                      <span className={src.last_unsupported_count > 0 ? 'text-sky-300 font-semibold' : 'text-zinc-400 font-semibold'}>
                        {src.last_unsupported_count}
                      </span>
                    </div>
                  </div>

                  {/* Error Message Box */}
                  {src.last_error && (
                    <div className="p-3 rounded-lg bg-rose-950/30 border border-rose-900/60 text-rose-300 text-xs font-mono flex items-start gap-2">
                      <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                      <div className="break-all">
                        <span className="font-semibold text-rose-200">Last Error: </span>
                        {src.last_error}
                      </div>
                    </div>
                  )}
                </div>

                {/* Expandable Sync History Logs */}
                {isExpanded && (
                  <div className="border-t border-zinc-800 bg-[#0e1218] p-4 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <h3 className="text-xs font-mono uppercase tracking-wider text-zinc-400">
                        Recent Synchronization Logs
                      </h3>
                      {loadingLogsId === src.id && (
                        <span className="text-[11px] font-mono text-amber-400">Loading logs...</span>
                      )}
                    </div>

                    {logs.length === 0 ? (
                      <p className="text-xs text-zinc-500 font-mono py-2">
                        No synchronization attempts recorded yet for this source.
                      </p>
                    ) : (
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs font-mono">
                          <thead>
                            <tr className="border-b border-zinc-800 text-zinc-500 text-[10px] uppercase">
                              <th className="py-2 pr-3">Timestamp</th>
                              <th className="py-2 pr-3">Status</th>
                              <th className="py-2 pr-3">Quality</th>
                              <th className="py-2 pr-3">API Code</th>
                              <th className="py-2 pr-3">Fetched</th>
                              <th className="py-2 pr-3">Inserted</th>
                              <th className="py-2 pr-3">Updated</th>
                              <th className="py-2 pr-3">Dup</th>
                              <th className="py-2 pr-3">Rej</th>
                              <th className="py-2 pr-3">Unsup</th>
                              <th className="py-2 pr-3">Duration</th>
                              <th className="py-2 pr-3">Triggered By</th>
                              <th className="py-2">Error / Notes</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-zinc-800/60">
                            {logs.map((log) => (
                              <tr key={log.id} className="text-zinc-300">
                                <td className="py-2 pr-3 whitespace-nowrap text-[11px]">
                                  {formatDateTime(log.started_at)}
                                </td>
                                <td className="py-2 pr-3">
                                  <span
                                    className={
                                      log.status === 'Connected' || log.status === 'Healthy'
                                        ? 'text-emerald-400'
                                        : log.status === 'Degraded'
                                        ? 'text-amber-400'
                                        : log.status === 'Rate Limited'
                                        ? 'text-orange-400'
                                        : log.status === 'Failed'
                                        ? 'text-rose-400'
                                        : 'text-zinc-400'
                                    }
                                  >
                                    {log.status}
                                  </span>
                                </td>
                                <td className="py-2 pr-3 whitespace-nowrap text-[11px] text-zinc-400">
                                  {log.quality_status || '—'}
                                </td>
                                <td className="py-2 pr-3">{log.api_status_code ? `HTTP ${log.api_status_code}` : '—'}</td>
                                <td className="py-2 pr-3">{log.fetched_count}</td>
                                <td className="py-2 pr-3 text-emerald-400">{log.created_count}</td>
                                <td className="py-2 pr-3 text-sky-400">{log.updated_count}</td>
                                <td className="py-2 pr-3 text-zinc-400">{log.duplicate_count}</td>
                                <td className="py-2 pr-3 text-amber-400">{log.rejected_count}</td>
                                <td className="py-2 pr-3 text-sky-300">{log.unsupported_count}</td>
                                <td className="py-2 pr-3">{formatDuration(log.duration_ms)}</td>
                                <td className="py-2 pr-3 text-zinc-400">{log.triggered_by}</td>
                                <td className="py-2 text-rose-300/90 max-w-md truncate" title={log.error_message || ''}>
                                  {log.error_message || '—'}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};

