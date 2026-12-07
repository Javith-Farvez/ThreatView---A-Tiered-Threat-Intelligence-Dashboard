import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ExternalLink,
  Link2,
  MessageSquarePlus,
  Trash2,
} from 'lucide-react';
import {
  addInvestigationNote,
  getInvestigationAnalysts,
  getInvestigationDetail,
  getThreats,
  linkInvestigationIndicators,
  unlinkInvestigationIndicator,
  updateInvestigation,
} from '../services/api';
import {
  AnalystSummary,
  InvestigationDetail,
  InvestigationStatus,
  Threat,
} from '../types';
import { statusBadgeClass } from './InvestigationsPage';

const STATUSES: InvestigationStatus[] = [
  'Open',
  'In Progress',
  'Under Review',
  'Resolved',
  'Closed',
];

export const InvestigationDetailPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [inv, setInv] = useState<InvestigationDetail | null>(null);
  const [analysts, setAnalysts] = useState<AnalystSummary[]>([]);
  const [threats, setThreats] = useState<Threat[]>([]);
  const [threatQuery, setThreatQuery] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ text: string; type: 'success' | 'error' } | null>(null);

  const [noteContent, setNoteContent] = useState<string>('');
  const [addingNote, setAddingNote] = useState<boolean>(false);
  const [selectedLinkId, setSelectedLinkId] = useState<string>('');

  const loadDetail = useCallback(async () => {
    if (!id) return;
    setLoading(true);
    setError(null);
    try {
      const [detail, analystList] = await Promise.all([
        getInvestigationDetail(Number(id)),
        getInvestigationAnalysts(),
      ]);
      setInv(detail);
      setAnalysts(analystList);
    } catch (err: any) {
      setError(
        err?.response?.data?.detail || 'Investigation not found or you are not authorized to view it.'
      );
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadDetail();
  }, [loadDetail]);

  useEffect(() => {
    getThreats({ page_size: 30, search: threatQuery.trim() || undefined })
      .then((res) => setThreats(res.items))
      .catch(() => {});
  }, [threatQuery]);

  const handleStatusChange = async (newStatus: string) => {
    if (!inv) return;
    try {
      const updated = await updateInvestigation(inv.id, { status: newStatus });
      setInv(updated);
      setFeedback({ text: `Status updated to '${newStatus}'.`, type: 'success' });
    } catch (err: any) {
      setFeedback({ text: err?.response?.data?.detail || 'Failed to update status.', type: 'error' });
    }
  };

  const handleAssigneeChange = async (val: string) => {
    if (!inv) return;
    try {
      const updated = await updateInvestigation(
        inv.id,
        val ? { assigned_to_id: Number(val) } : { unassign: true }
      );
      setInv(updated);
      setFeedback({ text: 'Assignment updated.', type: 'success' });
    } catch (err: any) {
      setFeedback({ text: err?.response?.data?.detail || 'Failed to update assignment.', type: 'error' });
    }
  };

  const handleLinkIndicator = async () => {
    if (!inv || !selectedLinkId) return;
    try {
      const updated = await linkInvestigationIndicators(inv.id, [Number(selectedLinkId)]);
      setInv(updated);
      setSelectedLinkId('');
      setFeedback({ text: 'Indicator linked to investigation.', type: 'success' });
    } catch (err: any) {
      setFeedback({ text: err?.response?.data?.detail || 'Failed to link indicator.', type: 'error' });
    }
  };

  const handleUnlinkIndicator = async (threatId: number) => {
    if (!inv) return;
    try {
      const updated = await unlinkInvestigationIndicator(inv.id, threatId);
      setInv(updated);
      setFeedback({ text: 'Indicator unlinked.', type: 'success' });
    } catch (err: any) {
      setFeedback({ text: err?.response?.data?.detail || 'Failed to unlink indicator.', type: 'error' });
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inv || !noteContent.trim()) return;
    setAddingNote(true);
    try {
      await addInvestigationNote(inv.id, noteContent.trim());
      setNoteContent('');
      await loadDetail();
      setFeedback({ text: 'Investigation note added.', type: 'success' });
    } catch (err: any) {
      setFeedback({ text: err?.response?.data?.detail || 'Failed to add note.', type: 'error' });
    } finally {
      setAddingNote(false);
    }
  };

  if (loading) {
    return (
      <div className="max-w-6xl mx-auto p-6 space-y-4">
        <div className="h-24 rounded-xl bg-[#141820] border border-zinc-800 animate-pulse" />
        <div className="h-64 rounded-xl bg-[#141820] border border-zinc-800 animate-pulse" />
      </div>
    );
  }

  if (error || !inv) {
    return (
      <div className="max-w-4xl mx-auto p-6 space-y-4">
        <button
          type="button"
          onClick={() => navigate('/investigations')}
          className="inline-flex items-center gap-1.5 text-xs font-mono text-amber-400 hover:text-amber-300"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Investigations</span>
        </button>
        <div className="p-6 rounded-xl bg-rose-950/40 border border-rose-800/70 text-rose-300 text-sm flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 shrink-0" />
          <span>{error || 'Investigation not found.'}</span>
        </div>
      </div>
    );
  }

  const linkedIds = new Set(inv.linked_indicators.map((t) => t.id));
  const linkableThreats = threats.filter((t) => !linkedIds.has(t.id));

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-7 space-y-6">
      <div className="flex items-center justify-between border-b border-zinc-800 pb-4">
        <button
          type="button"
          onClick={() => navigate('/investigations')}
          className="inline-flex items-center gap-1.5 text-xs font-mono text-amber-400 hover:text-amber-300"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Investigations</span>
        </button>
        <span className="text-xs font-mono text-zinc-400">{inv.case_number}</span>
      </div>

      {feedback && (
        <div
          className={`p-3 rounded-lg border text-xs flex items-center justify-between ${
            feedback.type === 'success'
              ? 'bg-emerald-950/40 border-emerald-800/70 text-emerald-300'
              : 'bg-rose-950/40 border-rose-800/70 text-rose-300'
          }`}
        >
          <span>{feedback.text}</span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="text-zinc-400 hover:text-zinc-200 font-mono text-[11px]"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Investigation Header Card */}
      <div className="p-6 rounded-xl bg-[#141820] border border-zinc-800/90 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="px-2.5 py-0.5 rounded bg-zinc-900 border border-zinc-700 font-mono text-xs text-amber-300">
                {inv.case_number}
              </span>
              <span
                className={`px-2.5 py-0.5 rounded-full text-xs font-mono border ${statusBadgeClass(
                  inv.status
                )}`}
              >
                {inv.status}
              </span>
              <span className="px-2.5 py-0.5 rounded bg-rose-950/60 border border-rose-800/70 text-xs font-mono text-rose-300">
                {inv.severity}
              </span>
            </div>
            <h1 className="text-xl font-semibold text-zinc-100">{inv.title}</h1>
            {inv.description && <p className="text-xs text-zinc-300 leading-relaxed">{inv.description}</p>}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 shrink-0">
            <div>
              <label className="block text-[10px] font-mono text-zinc-400 uppercase mb-1">Status</label>
              <select
                value={inv.status}
                onChange={(e) => handleStatusChange(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100"
              >
                {STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[10px] font-mono text-zinc-400 uppercase mb-1">Assigned Analyst</label>
              <select
                value={inv.assigned_to_id ? String(inv.assigned_to_id) : ''}
                onChange={(e) => handleAssigneeChange(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100"
              >
                <option value="">Unassigned</option>
                {analysts.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-4 border-t border-zinc-800 text-xs font-mono">
          <div>
            <span className="text-zinc-500 text-[10px] block">CREATED BY</span>
            <span className="text-zinc-200">{inv.created_by_name || 'System'}</span>
          </div>
          <div>
            <span className="text-zinc-500 text-[10px] block">LINKED INDICATORS</span>
            <span className="text-zinc-200">{inv.linked_indicators_count}</span>
          </div>
          <div>
            <span className="text-zinc-500 text-[10px] block">CREATED DATE</span>
            <span className="text-zinc-300 text-[11px]">{new Date(inv.created_at).toLocaleString()}</span>
          </div>
          <div>
            <span className="text-zinc-500 text-[10px] block">LAST UPDATED</span>
            <span className="text-zinc-300 text-[11px]">{new Date(inv.updated_at).toLocaleString()}</span>
          </div>
        </div>
      </div>

      {/* Linked Indicators */}
      <div className="p-6 rounded-xl bg-[#141820] border border-zinc-800/90 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
            <Link2 className="w-4 h-4 text-amber-400" />
            <span>Linked Threat Indicators ({inv.linked_indicators.length})</span>
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={threatQuery}
              onChange={(e) => setThreatQuery(e.target.value)}
              placeholder="Filter threats..."
              className="px-2.5 py-1.5 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100 w-40"
            />
            <select
              value={selectedLinkId}
              onChange={(e) => setSelectedLinkId(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100 max-w-xs"
            >
              <option value="">Select indicator to link...</option>
              {linkableThreats.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.indicator} ({t.indicator_type} · {t.severity})
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={handleLinkIndicator}
              disabled={!selectedLinkId}
              className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-zinc-950 font-semibold text-xs disabled:opacity-50"
            >
              Link IoC
            </button>
          </div>
        </div>

        {inv.linked_indicators.length === 0 ? (
          <p className="text-xs text-zinc-500 font-mono">No threat indicators linked yet.</p>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {inv.linked_indicators.map((t) => (
              <div
                key={t.id}
                className="p-3.5 rounded-lg bg-[#0e1218] border border-zinc-800 flex items-center justify-between gap-3"
              >
                <div className="min-w-0">
                  <Link
                    to={`/threats/${t.id}`}
                    className="font-mono text-xs text-amber-300 hover:text-amber-200 inline-flex items-center gap-1 truncate max-w-full"
                  >
                    <span className="truncate">{t.indicator}</span>
                    <ExternalLink className="w-3 h-3 shrink-0" />
                  </Link>
                  <div className="text-[11px] font-mono text-zinc-400 mt-0.5">
                    {t.indicator_type} · {t.threat_type} · {t.severity} (Risk {t.risk_score}/100)
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleUnlinkIndicator(t.id)}
                  aria-label={`Unlink ${t.indicator}`}
                  className="p-1.5 rounded bg-zinc-900 hover:bg-rose-950/60 text-zinc-400 hover:text-rose-300 border border-zinc-800"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Notes & Activity History */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Notes */}
        <div className="p-6 rounded-xl bg-[#141820] border border-zinc-800/90 space-y-4">
          <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
            <MessageSquarePlus className="w-4 h-4 text-amber-400" />
            <span>Investigation Notes ({inv.notes.length})</span>
          </h2>

          <form onSubmit={handleAddNote} className="space-y-2">
            <textarea
              value={noteContent}
              onChange={(e) => setNoteContent(e.target.value)}
              rows={3}
              required
              placeholder="Document findings, containment actions, or IOC pivots..."
              className="w-full px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100 focus:outline-none focus:border-amber-500/70"
            />
            <button
              type="submit"
              disabled={addingNote || !noteContent.trim()}
              className="px-4 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-zinc-950 font-semibold text-xs disabled:opacity-50"
            >
              {addingNote ? 'Adding...' : 'Add Note'}
            </button>
          </form>

          <div className="space-y-2.5 max-h-80 overflow-y-auto">
            {inv.notes.length === 0 ? (
              <p className="text-xs text-zinc-500 font-mono">No investigation notes recorded yet.</p>
            ) : (
              inv.notes.map((n) => (
                <div key={n.id} className="p-3 rounded-lg bg-[#0e1218] border border-zinc-800 space-y-1">
                  <div className="flex items-center justify-between text-[11px] font-mono text-zinc-400">
                    <span className="text-zinc-200 font-semibold">{n.author_name || 'Analyst'}</span>
                    <span>{new Date(n.created_at).toLocaleString()}</span>
                  </div>
                  <p className="text-xs text-zinc-300 whitespace-pre-wrap">{n.content}</p>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Activity History */}
        <div className="p-6 rounded-xl bg-[#141820] border border-zinc-800/90 space-y-4">
          <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
            <Activity className="w-4 h-4 text-amber-400" />
            <span>Activity History ({inv.activities.length})</span>
          </h2>

          <div className="relative pl-5 space-y-3 border-l border-zinc-800 ml-1.5 max-h-96 overflow-y-auto">
            {inv.activities.map((act) => (
              <div key={act.id} className="relative">
                <div className="absolute -left-[25px] top-1.5 w-2.5 h-2.5 rounded-full bg-amber-400/80 border border-zinc-900" />
                <div className="p-3 rounded-lg bg-[#0e1218] border border-zinc-800/80 space-y-1">
                  <div className="flex items-center justify-between text-[11px] font-mono">
                    <span className="text-amber-300 font-semibold">{act.action}</span>
                    <span className="text-zinc-500">{new Date(act.created_at).toLocaleString()}</span>
                  </div>
                  <p className="text-xs text-zinc-300">{act.details}</p>
                  {act.actor_name && (
                    <span className="text-[10px] font-mono text-zinc-500 block">By {act.actor_name}</span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
