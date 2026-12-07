import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  Briefcase,
  ExternalLink,
  Plus,
  RefreshCw,
  Search,
  UserCheck,
  X,
} from 'lucide-react';
import {
  createInvestigation,
  getInvestigationAnalysts,
  getInvestigations,
  getThreats,
} from '../services/api';
import {
  AnalystSummary,
  InvestigationListResponse,
  InvestigationStatus,
  Threat,
} from '../types';

const STATUS_TABS: ('ALL' | InvestigationStatus)[] = [
  'ALL',
  'Open',
  'In Progress',
  'Under Review',
  'Resolved',
  'Closed',
];

export const statusBadgeClass = (st: string): string => {
  switch (st) {
    case 'Open':
      return 'bg-rose-950/60 text-rose-300 border-rose-800/70';
    case 'In Progress':
      return 'bg-amber-950/60 text-amber-300 border-amber-800/70';
    case 'Under Review':
      return 'bg-zinc-800 text-amber-200 border-zinc-600';
    case 'Resolved':
      return 'bg-emerald-950/60 text-emerald-300 border-emerald-800/70';
    case 'Closed':
      return 'bg-zinc-900 text-zinc-400 border-zinc-700';
    default:
      return 'bg-zinc-900 text-zinc-300 border-zinc-700';
  }
};

export const InvestigationsPage: React.FC = () => {
  const navigate = useNavigate();
  const [data, setData] = useState<InvestigationListResponse | null>(null);
  const [analysts, setAnalysts] = useState<AnalystSummary[]>([]);
  const [availableThreats, setAvailableThreats] = useState<Threat[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [search, setSearch] = useState<string>('');
  const [assignedToMe, setAssignedToMe] = useState<boolean>(false);

  // Create modal
  const [showCreate, setShowCreate] = useState<boolean>(false);
  const [title, setTitle] = useState<string>('');
  const [description, setDescription] = useState<string>('');
  const [severity, setSeverity] = useState<'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'>('HIGH');
  const [assignedToId, setAssignedToId] = useState<string>('');
  const [selectedThreatIds, setSelectedThreatIds] = useState<number[]>([]);
  const [threatSearch, setThreatSearch] = useState<string>('');
  const [creating, setCreating] = useState<boolean>(false);
  const [formError, setFormError] = useState<string | null>(null);

  const loadInvestigations = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await getInvestigations({
        status: statusFilter === 'ALL' ? undefined : statusFilter,
        search: search.trim() || undefined,
        assigned_to_me: assignedToMe,
        limit: 100,
      });
      setData(res);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to load investigations.');
    } finally {
      setLoading(false);
    }
  }, [statusFilter, search, assignedToMe]);

  useEffect(() => {
    loadInvestigations();
  }, [loadInvestigations]);

  useEffect(() => {
    if (!showCreate) return;
    getInvestigationAnalysts().then(setAnalysts).catch(() => {});
    getThreats({ page_size: 50, search: threatSearch.trim() || undefined })
      .then((res) => setAvailableThreats(res.items))
      .catch(() => {});
  }, [showCreate, threatSearch]);

  const toggleThreatSelection = (tid: number) => {
    setSelectedThreatIds((prev) =>
      prev.includes(tid) ? prev.filter((id) => id !== tid) : [...prev, tid]
    );
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;
    setCreating(true);
    setFormError(null);
    try {
      const created = await createInvestigation({
        title: title.trim(),
        description: description.trim() || undefined,
        severity,
        assigned_to_id: assignedToId ? Number(assignedToId) : null,
        threat_ids: selectedThreatIds,
      });
      setShowCreate(false);
      navigate(`/investigations/${created.id}`);
    } catch (err: any) {
      setFormError(err?.response?.data?.detail || 'Failed to create investigation.');
    } finally {
      setCreating(false);
    }
  };

  const items = data?.items ?? [];

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-7 space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-zinc-800/90">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-amber-400/90 mb-1">
            <Briefcase className="w-3.5 h-3.5" />
            <span>SOC CASE & INCIDENT WORKFLOWS</span>
          </div>
          <h1 className="text-2xl font-semibold text-zinc-100 tracking-tight">
            Incident Investigations
          </h1>
          <p className="text-xs text-zinc-400 mt-1">
            Create, assign, and track security investigations linked to threat indicators and analyst notes.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={loadInvestigations}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-700/80 text-xs font-medium"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-amber-400' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={() => setShowCreate(true)}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-zinc-950 font-semibold text-xs transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>New Investigation</span>
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      {data && (
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <div className="p-3.5 rounded-lg bg-[#141820] border border-rose-900/50">
            <div className="text-[11px] font-mono text-rose-400/90">OPEN</div>
            <div className="text-xl font-semibold text-rose-400 mt-1">{data.open_count}</div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#141820] border border-amber-900/50">
            <div className="text-[11px] font-mono text-amber-400/90">IN PROGRESS</div>
            <div className="text-xl font-semibold text-amber-400 mt-1">{data.in_progress_count}</div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#141820] border border-zinc-800">
            <div className="text-[11px] font-mono text-zinc-400">UNDER REVIEW</div>
            <div className="text-xl font-semibold text-zinc-200 mt-1">{data.under_review_count}</div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#141820] border border-emerald-900/50">
            <div className="text-[11px] font-mono text-emerald-400/90">RESOLVED</div>
            <div className="text-xl font-semibold text-emerald-400 mt-1">{data.resolved_count}</div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#141820] border border-zinc-800/90">
            <div className="text-[11px] font-mono text-zinc-500">CLOSED</div>
            <div className="text-xl font-semibold text-zinc-400 mt-1">{data.closed_count}</div>
          </div>
        </div>
      )}

      {/* Filters */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {STATUS_TABS.map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setStatusFilter(st)}
              className={`px-3 py-1.5 rounded-md text-xs font-medium border transition-colors ${
                statusFilter === st
                  ? 'bg-zinc-800 text-zinc-100 border-zinc-600'
                  : 'bg-[#141820] text-zinc-400 border-zinc-800 hover:text-zinc-200'
              }`}
            >
              {st === 'ALL' ? 'All Cases' : st}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => setAssignedToMe((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs border transition-colors ${
              assignedToMe
                ? 'bg-amber-950/50 text-amber-300 border-amber-700/70'
                : 'bg-[#141820] text-zinc-400 border-zinc-800 hover:text-zinc-200'
            }`}
          >
            <UserCheck className="w-3.5 h-3.5" />
            <span>Assigned to Me</span>
          </button>

          <div className="relative">
            <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search case # or title..."
              className="pl-9 pr-3 py-1.5 rounded-lg bg-[#141820] border border-zinc-800 text-xs text-zinc-100 placeholder-zinc-500 focus:outline-none focus:border-zinc-600"
            />
          </div>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-lg bg-rose-950/40 border border-rose-800/70 text-rose-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Investigations Table */}
      {loading && !data ? (
        <div className="space-y-3">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="h-16 rounded-xl bg-[#141820] border border-zinc-800 animate-pulse" />
          ))}
        </div>
      ) : items.length === 0 ? (
        <div className="p-10 rounded-xl bg-[#141820] border border-zinc-800 text-center space-y-2">
          <Briefcase className="w-8 h-8 text-zinc-500 mx-auto" />
          <p className="text-sm font-medium text-zinc-200">No investigations found</p>
          <p className="text-xs text-zinc-400">
            Create a new investigation to track linked indicators, notes, and status.
          </p>
        </div>
      ) : (
        <div className="rounded-xl bg-[#141820] border border-zinc-800/90 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-zinc-800 bg-[#0e1218] text-zinc-400 font-mono text-[10px] uppercase">
                  <th className="py-3 px-4">Investigation ID</th>
                  <th className="py-3 px-4">Title</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Assigned Analyst</th>
                  <th className="py-3 px-4">Linked IoCs</th>
                  <th className="py-3 px-4">Created</th>
                  <th className="py-3 px-4">Last Updated</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {items.map((inv) => (
                  <tr key={inv.id} className="hover:bg-zinc-900/40 transition-colors">
                    <td className="py-3.5 px-4 font-mono">
                      <Link
                        to={`/investigations/${inv.id}`}
                        className="inline-flex items-center gap-1 text-amber-300 hover:text-amber-200 font-semibold"
                      >
                        <span>{inv.case_number}</span>
                        <ExternalLink className="w-3 h-3" />
                      </Link>
                    </td>
                    <td className="py-3.5 px-4 font-medium text-zinc-100 max-w-xs truncate">
                      <Link to={`/investigations/${inv.id}`} className="hover:underline">
                        {inv.title}
                      </Link>
                    </td>
                    <td className="py-3.5 px-4">
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[11px] font-mono border ${statusBadgeClass(
                          inv.status
                        )}`}
                      >
                        {inv.status}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 text-zinc-300">
                      {inv.assigned_analyst_name || <span className="text-zinc-500 italic">Unassigned</span>}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-zinc-200">
                      {inv.linked_indicators_count}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-[11px] text-zinc-400 whitespace-nowrap">
                      {new Date(inv.created_at).toLocaleString()}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-[11px] text-zinc-400 whitespace-nowrap">
                      {new Date(inv.updated_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Create Investigation Modal */}
      {showCreate && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-2xl rounded-2xl bg-[#141820] border border-zinc-800 shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-6 py-4 border-b border-zinc-800">
              <h2 className="text-base font-semibold text-zinc-100">Create New Investigation</h2>
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="text-zinc-400 hover:text-zinc-200"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleCreate} className="p-6 space-y-4 max-h-[80vh] overflow-y-auto">
              {formError && (
                <div className="p-3 rounded-lg bg-rose-950/50 border border-rose-800 text-rose-300 text-xs">
                  {formError}
                </div>
              )}

              <div>
                <label className="block text-xs font-mono text-zinc-400 mb-1">Title *</label>
                <input
                  type="text"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  required
                  minLength={3}
                  placeholder="e.g. Suspected LockBit C2 Beaconing from Finance Workstation"
                  className="w-full px-3.5 py-2 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100 focus:outline-none focus:border-amber-500/70"
                />
              </div>

              <div>
                <label className="block text-xs font-mono text-zinc-400 mb-1">Description</label>
                <textarea
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  rows={3}
                  placeholder="Initial triage summary, scope, and suspected impact..."
                  className="w-full px-3.5 py-2 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100 focus:outline-none focus:border-amber-500/70"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-mono text-zinc-400 mb-1">Severity</label>
                  <select
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value as any)}
                    className="w-full px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100"
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-mono text-zinc-400 mb-1">Assign Analyst</label>
                  <select
                    value={assignedToId}
                    onChange={(e) => setAssignedToId(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100"
                  >
                    <option value="">Unassigned</option>
                    {analysts.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} ({a.email})
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="space-y-2">
                <label className="block text-xs font-mono text-zinc-400">
                  Link Threat Indicators ({selectedThreatIds.length} selected)
                </label>
                <input
                  type="text"
                  value={threatSearch}
                  onChange={(e) => setThreatSearch(e.target.value)}
                  placeholder="Search indicators to link..."
                  className="w-full px-3 py-1.5 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100"
                />
                <div className="max-h-40 overflow-y-auto rounded-lg border border-zinc-800 bg-[#0d1117] divide-y divide-zinc-800/70">
                  {availableThreats.map((t) => {
                    const checked = selectedThreatIds.includes(t.id);
                    return (
                      <label
                        key={t.id}
                        className="flex items-center justify-between px-3 py-2 text-xs cursor-pointer hover:bg-zinc-900/60"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleThreatSelection(t.id)}
                            className="rounded border-zinc-600"
                          />
                          <span className="font-mono text-zinc-200 truncate">{t.indicator}</span>
                        </div>
                        <span className="font-mono text-[10px] text-zinc-400 shrink-0 ml-2">
                          {t.indicator_type} · {t.severity}
                        </span>
                      </label>
                    );
                  })}
                </div>
              </div>

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreate(false)}
                  className="px-4 py-2 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-zinc-300 text-xs font-medium"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creating || !title.trim()}
                  className="px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-zinc-950 font-semibold text-xs disabled:opacity-50"
                >
                  {creating ? 'Creating...' : 'Create Investigation'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
