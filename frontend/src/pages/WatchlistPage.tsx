import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  BookmarkCheck,
  Check,
  Edit3,
  ExternalLink,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import {
  addWatchlistItem,
  getWatchlist,
  removeWatchlistItem,
  updateWatchlistItem,
} from '../services/api';
import { WatchlistItem, WatchlistPage as WatchlistPageData } from '../types';

const TYPE_FILTERS = ['ALL', 'IP', 'DOMAIN', 'URL', 'HASH', 'EMAIL', 'CVE'] as const;

export const WatchlistPage: React.FC = () => {
  const [data, setData] = useState<WatchlistPageData | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [searchTerm, setSearchTerm] = useState<string>('');
  const [typeFilter, setTypeFilter] = useState<string>('ALL');

  const [newIndicator, setNewIndicator] = useState<string>('');
  const [newNote, setNewNote] = useState<string>('');
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [formFeedback, setFormFeedback] = useState<{ text: string; type: 'success' | 'error' } | null>(null);

  const [editingId, setEditingId] = useState<number | null>(null);
  const [editingNote, setEditingNote] = useState<string>('');
  const [removingId, setRemovingId] = useState<number | null>(null);

  const loadWatchlist = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await getWatchlist({
        search: searchTerm.trim() || undefined,
        indicator_type: typeFilter === 'ALL' ? undefined : typeFilter,
        limit: 100,
      });
      setData(res);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to load your watchlist.');
    } finally {
      setLoading(false);
    }
  }, [searchTerm, typeFilter]);

  useEffect(() => {
    loadWatchlist();
  }, [loadWatchlist]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newIndicator.trim()) return;
    setSubmitting(true);
    setFormFeedback(null);
    try {
      const created = await addWatchlistItem({
        indicator: newIndicator.trim(),
        note: newNote.trim() || undefined,
      });
      setNewIndicator('');
      setNewNote('');
      setFormFeedback({
        text: `Added '${created.indicator}' (${created.indicator_type}) to your watchlist.`,
        type: 'success',
      });
      await loadWatchlist();
    } catch (err: any) {
      setFormFeedback({
        text: err?.response?.data?.detail || 'Failed to add indicator. Check format and try again.',
        type: 'error',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleStartEdit = (item: WatchlistItem) => {
    setEditingId(item.id);
    setEditingNote(item.note || '');
  };

  const handleSaveNote = async (itemId: number) => {
    try {
      const updated = await updateWatchlistItem(itemId, editingNote.trim() || null);
      setData((prev) =>
        prev
          ? {
              ...prev,
              items: prev.items.map((i) => (i.id === itemId ? updated : i)),
            }
          : prev
      );
      setEditingId(null);
    } catch (err: any) {
      setFormFeedback({
        text: err?.response?.data?.detail || 'Failed to update note.',
        type: 'error',
      });
    }
  };

  const handleRemove = async (item: WatchlistItem) => {
    setRemovingId(item.id);
    try {
      await removeWatchlistItem(item.id);
      setFormFeedback({
        text: `Removed '${item.indicator}' from your watchlist.`,
        type: 'success',
      });
      await loadWatchlist();
    } catch (err: any) {
      setFormFeedback({
        text: err?.response?.data?.detail || 'Failed to remove indicator.',
        type: 'error',
      });
    } finally {
      setRemovingId(null);
    }
  };

  const items = data?.items ?? [];

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-7 space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-zinc-800/90">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-amber-400/90 mb-1">
            <BookmarkCheck className="w-3.5 h-3.5" />
            <span>USER-SPECIFIC IOC MONITORING</span>
          </div>
          <h1 className="text-2xl font-semibold text-zinc-100 tracking-tight">
            Indicator Watchlist
          </h1>
          <p className="text-xs text-zinc-400 mt-1">
            Monitor suspicious IPs, domains, URLs, file hashes, and email addresses. Receive alerts automatically when watched indicators appear or update.
          </p>
        </div>

        <button
          type="button"
          onClick={loadWatchlist}
          disabled={loading}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-700/80 text-xs font-medium transition-colors disabled:opacity-50 self-start md:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-amber-400' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Summary KPIs */}
      {data && (
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="p-4 rounded-lg bg-[#141820] border border-zinc-800/90">
            <div className="text-[11px] font-mono text-zinc-400 uppercase">Total Watched Indicators</div>
            <div className="text-2xl font-semibold text-zinc-100 mt-1">{data.total}</div>
          </div>
          <div className="p-4 rounded-lg bg-[#141820] border border-rose-900/50">
            <div className="text-[11px] font-mono text-rose-400/90 uppercase">Active Threats Matched</div>
            <div className="text-2xl font-semibold text-rose-400 mt-1">{data.active_threats_count}</div>
          </div>
          <div className="p-4 rounded-lg bg-[#141820] border border-emerald-900/50">
            <div className="text-[11px] font-mono text-emerald-400/90 uppercase">Monitoring (No Threat Match)</div>
            <div className="text-2xl font-semibold text-emerald-400 mt-1">{data.monitoring_count}</div>
          </div>
        </div>
      )}

      {/* Add Indicator Form */}
      <form
        onSubmit={handleAdd}
        className="p-5 rounded-xl bg-[#141820] border border-zinc-800/90 space-y-4"
      >
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-zinc-100">Add Indicator to Watchlist</h2>
          <span className="text-[11px] font-mono text-zinc-500">
            Supports IPv4/6, Domain, URL, MD5/SHA1/SHA256, Email
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-5">
            <label htmlFor="watchlist-indicator" className="sr-only">
              Indicator
            </label>
            <input
              id="watchlist-indicator"
              type="text"
              value={newIndicator}
              onChange={(e) => setNewIndicator(e.target.value)}
              placeholder="e.g. 198.51.100.42, evil-domain.com, user@phish.org"
              required
              className="w-full px-3.5 py-2 rounded-lg bg-[#0d1117] border border-zinc-700/80 text-xs font-mono text-zinc-100 placeholder-zinc-500 focus:outline-none focus:border-amber-500/70"
            />
          </div>
          <div className="md:col-span-5">
            <label htmlFor="watchlist-note" className="sr-only">
              Custom Note
            </label>
            <input
              id="watchlist-note"
              type="text"
              value={newNote}
              onChange={(e) => setNewNote(e.target.value)}
              placeholder="Optional analyst note (e.g. Suspected C2 from incident ticket)"
              maxLength={1000}
              className="w-full px-3.5 py-2 rounded-lg bg-[#0d1117] border border-zinc-700/80 text-xs text-zinc-100 placeholder-zinc-500 focus:outline-none focus:border-amber-500/70"
            />
          </div>
          <div className="md:col-span-2">
            <button
              type="submit"
              disabled={submitting || !newIndicator.trim()}
              className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-zinc-950 font-semibold text-xs transition-colors disabled:opacity-50"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>{submitting ? 'Adding...' : 'Watch IoC'}</span>
            </button>
          </div>
        </div>

        {formFeedback && (
          <div
            role="status"
            className={`p-3 rounded-lg border text-xs flex items-center justify-between ${
              formFeedback.type === 'success'
                ? 'bg-emerald-950/40 border-emerald-800/70 text-emerald-300'
                : 'bg-rose-950/40 border-rose-800/70 text-rose-300'
            }`}
          >
            <span>{formFeedback.text}</span>
            <button
              type="button"
              onClick={() => setFormFeedback(null)}
              className="text-zinc-400 hover:text-zinc-200 font-mono text-[11px]"
            >
              Dismiss
            </button>
          </div>
        )}
      </form>

      {/* Search & Filter */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Filter by indicator or note..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-[#141820] border border-zinc-800 text-xs text-zinc-100 placeholder-zinc-500 focus:outline-none focus:border-zinc-600"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {TYPE_FILTERS.map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTypeFilter(t)}
              className={`px-2.5 py-1.5 rounded-md text-[11px] font-mono border transition-colors ${
                typeFilter === t
                  ? 'bg-zinc-800 text-zinc-100 border-zinc-600'
                  : 'bg-[#141820] text-zinc-400 border-zinc-800 hover:text-zinc-200'
              }`}
            >
              {t}
            </button>
          ))}
        </div>
      </div>

      {/* Error State */}
      {error && (
        <div className="p-4 rounded-lg bg-rose-950/40 border border-rose-800/70 text-rose-300 text-xs flex items-center justify-between">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
          <button
            type="button"
            onClick={loadWatchlist}
            className="px-2.5 py-1 rounded bg-rose-900/50 hover:bg-rose-900 text-rose-200"
          >
            Retry
          </button>
        </div>
      )}

      {/* List / Table */}
      {loading && !data ? (
        <div className="space-y-3">
          {Array.from({ length: 4 }).map((_, idx) => (
            <div key={idx} className="h-16 rounded-xl bg-[#141820] border border-zinc-800 animate-pulse" />
          ))}
        </div>
      ) : items.length === 0 ? (
        <div className="p-10 rounded-xl bg-[#141820] border border-zinc-800 text-center space-y-2">
          <BookmarkCheck className="w-8 h-8 text-zinc-500 mx-auto" />
          <p className="text-sm font-medium text-zinc-200">Your watchlist is empty</p>
          <p className="text-xs text-zinc-400">
            Add suspicious IPs, domains, URLs, file hashes, or email addresses above to track their threat status.
          </p>
        </div>
      ) : (
        <div className="rounded-xl bg-[#141820] border border-zinc-800/90 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-zinc-800 bg-[#0e1218] text-zinc-400 font-mono text-[10px] uppercase">
                  <th className="py-3 px-4">Indicator</th>
                  <th className="py-3 px-4">Type</th>
                  <th className="py-3 px-4">Current Threat Status</th>
                  <th className="py-3 px-4">Analyst Note</th>
                  <th className="py-3 px-4">Added</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {items.map((item) => {
                  const isActiveThreat = item.threat_status === 'Active Threat';
                  const isEditing = editingId === item.id;

                  return (
                    <tr key={item.id} className="hover:bg-zinc-900/40 transition-colors">
                      <td className="py-3.5 px-4 font-mono text-zinc-100 max-w-xs truncate" title={item.indicator}>
                        {item.threat_id ? (
                          <Link
                            to={`/threats/${item.threat_id}`}
                            className="inline-flex items-center gap-1.5 text-amber-300 hover:text-amber-200"
                          >
                            <span className="truncate max-w-[220px]">{item.indicator}</span>
                            <ExternalLink className="w-3 h-3 shrink-0" />
                          </Link>
                        ) : (
                          item.indicator
                        )}
                      </td>
                      <td className="py-3.5 px-4">
                        <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-700/80 font-mono text-[10px] text-zinc-300">
                          {item.indicator_type}
                        </span>
                      </td>
                      <td className="py-3.5 px-4">
                        {isActiveThreat ? (
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-rose-950/60 border border-rose-800/70 text-rose-300 font-mono text-[11px]">
                              <ShieldAlert className="w-3 h-3" />
                              {item.severity || 'ACTIVE'}
                            </span>
                            {item.risk_score !== null && (
                              <span className="text-[11px] font-mono text-zinc-400">
                                Risk {item.risk_score}/100
                              </span>
                            )}
                          </div>
                        ) : item.threat_status === 'Inactive Threat' ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-950/50 border border-amber-800/60 text-amber-300 font-mono text-[11px]">
                            Inactive Threat
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-950/50 border border-emerald-800/60 text-emerald-300 font-mono text-[11px]">
                            <ShieldCheck className="w-3 h-3" />
                            Monitoring
                          </span>
                        )}
                      </td>
                      <td className="py-3.5 px-4 max-w-sm">
                        {isEditing ? (
                          <div className="flex items-center gap-1.5">
                            <input
                              type="text"
                              value={editingNote}
                              onChange={(e) => setEditingNote(e.target.value)}
                              className="flex-1 px-2 py-1 rounded bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100"
                            />
                            <button
                              type="button"
                              onClick={() => handleSaveNote(item.id)}
                              aria-label="Save note"
                              className="p-1 rounded bg-emerald-900/60 text-emerald-300 hover:bg-emerald-800/70"
                            >
                              <Check className="w-3.5 h-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => setEditingId(null)}
                              aria-label="Cancel edit"
                              className="p-1 rounded bg-zinc-800 text-zinc-400 hover:text-zinc-200"
                            >
                              <X className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        ) : (
                          <div className="flex items-center gap-2 group">
                            <span className="text-zinc-300 truncate max-w-[240px]">
                              {item.note || <span className="text-zinc-600 italic">No note</span>}
                            </span>
                            <button
                              type="button"
                              onClick={() => handleStartEdit(item)}
                              aria-label="Edit note"
                              className="opacity-60 group-hover:opacity-100 text-zinc-400 hover:text-zinc-200"
                            >
                              <Edit3 className="w-3 h-3" />
                            </button>
                          </div>
                        )}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-[11px] text-zinc-400 whitespace-nowrap">
                        {new Date(item.created_at).toLocaleDateString()}
                      </td>
                      <td className="py-3.5 px-4 text-right">
                        <button
                          type="button"
                          onClick={() => handleRemove(item)}
                          disabled={removingId === item.id}
                          aria-label={`Remove ${item.indicator}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-zinc-900 hover:bg-rose-950/60 text-zinc-400 hover:text-rose-300 border border-zinc-800 hover:border-rose-800/70 text-[11px] transition-colors disabled:opacity-50"
                        >
                          <Trash2 className="w-3 h-3" />
                          <span>Remove</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

