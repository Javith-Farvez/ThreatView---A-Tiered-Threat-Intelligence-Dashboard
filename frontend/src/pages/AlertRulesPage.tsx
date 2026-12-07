import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  BellRing,
  Edit3,
  ExternalLink,
  History,
  Plus,
  Power,
  RefreshCw,
  Sliders,
  Trash2,
} from 'lucide-react';
import {
  createAlertRule,
  deleteAlertRule,
  getAlertRuleHistory,
  getAlertRules,
  toggleAlertRule,
  updateAlertRule,
} from '../services/api';
import {
  AlertRule,
  AlertRuleConditionType,
  AlertRuleCreatePayload,
  AlertRuleHistoryItem,
  NotificationPreference,
} from '../types';

const CONDITION_LABELS: Record<AlertRuleConditionType, string> = {
  SEVERITY_MATCH: 'Severity Threshold (e.g. CRITICAL)',
  THREAT_TYPE_MATCH: 'Threat Type Appears (e.g. RANSOMWARE)',
  MULTIPLE_SOURCES: 'Multiple Independent Sources',
  INDUSTRY_MATCH: 'Matches My Selected Industry',
  BRAND_IMPERSONATION: 'Registered Brand Impersonation',
};

const PRESETS: { label: string; payload: AlertRuleCreatePayload }[] = [
  {
    label: 'Critical Threat Detected',
    payload: {
      name: 'Critical Threat Detection',
      description: 'Alert whenever any CRITICAL severity indicator is ingested.',
      condition_type: 'SEVERITY_MATCH',
      severity: 'CRITICAL',
      threat_type: null,
      notification_preference: 'IN_APP_AND_EMAIL',
    },
  },
  {
    label: 'New Ransomware Indicator',
    payload: {
      name: 'New Ransomware Indicator',
      description: 'Alert whenever a new ransomware indicator appears in feeds.',
      condition_type: 'THREAT_TYPE_MATCH',
      severity: null,
      threat_type: 'RANSOMWARE',
      notification_preference: 'IN_APP_AND_EMAIL',
    },
  },
  {
    label: 'Multi-Source Corroboration',
    payload: {
      name: 'Multi-Source Corroborated IoC',
      description: 'Alert when 2 or more independent feeds report the same indicator.',
      condition_type: 'MULTIPLE_SOURCES',
      min_sources: 2,
      notification_preference: 'IN_APP',
    },
  },
  {
    label: 'My Industry Targeted',
    payload: {
      name: 'Industry Sector Threat',
      description: 'Alert when a threat matches your selected organization industry.',
      condition_type: 'INDUSTRY_MATCH',
      notification_preference: 'IN_APP_AND_EMAIL',
    },
  },
  {
    label: 'Brand Impersonation',
    payload: {
      name: 'Brand Impersonation Watch',
      description: 'Alert when a registered brand domain may be impersonated.',
      condition_type: 'BRAND_IMPERSONATION',
      notification_preference: 'IN_APP_AND_EMAIL',
    },
  },
];

export const AlertRulesPage: React.FC = () => {
  const [rules, setRules] = useState<AlertRule[]>([]);
  const [history, setHistory] = useState<AlertRuleHistoryItem[]>([]);
  const [activeTab, setActiveTab] = useState<'rules' | 'history'>('rules');
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ text: string; type: 'success' | 'error' } | null>(null);

  // Form state
  const [editingRuleId, setEditingRuleId] = useState<number | null>(null);
  const [name, setName] = useState<string>('');
  const [description, setDescription] = useState<string>('');
  const [conditionType, setConditionType] = useState<AlertRuleConditionType>('SEVERITY_MATCH');
  const [severity, setSeverity] = useState<string>('CRITICAL');
  const [threatType, setThreatType] = useState<string>('ANY');
  const [minSources, setMinSources] = useState<number>(2);
  const [notificationPref, setNotificationPref] = useState<NotificationPreference>('IN_APP_AND_EMAIL');
  const [saving, setSaving] = useState<boolean>(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [rulesRes, historyRes] = await Promise.all([
        getAlertRules({ limit: 100 }),
        getAlertRuleHistory({ limit: 100 }),
      ]);
      setRules(rulesRes.items);
      setHistory(historyRes.items);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to load custom alert rules.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const resetForm = () => {
    setEditingRuleId(null);
    setName('');
    setDescription('');
    setConditionType('SEVERITY_MATCH');
    setSeverity('CRITICAL');
    setThreatType('ANY');
    setMinSources(2);
    setNotificationPref('IN_APP_AND_EMAIL');
  };

  const applyPreset = (preset: AlertRuleCreatePayload) => {
    setEditingRuleId(null);
    setName(preset.name);
    setDescription(preset.description || '');
    setConditionType(preset.condition_type);
    setSeverity(preset.severity || 'ANY');
    setThreatType(preset.threat_type || 'ANY');
    setMinSources(preset.min_sources || 2);
    setNotificationPref(preset.notification_preference);
  };

  const startEdit = (rule: AlertRule) => {
    setEditingRuleId(rule.id);
    setName(rule.name);
    setDescription(rule.description || '');
    setConditionType(rule.condition_type);
    setSeverity(rule.severity || 'ANY');
    setThreatType(rule.threat_type || 'ANY');
    setMinSources(rule.min_sources || 2);
    setNotificationPref(rule.notification_preference);
    setActiveTab('rules');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setSaving(true);
    setFeedback(null);
    const payload: AlertRuleCreatePayload = {
      name: name.trim(),
      description: description.trim() || undefined,
      condition_type: conditionType,
      severity: severity === 'ANY' ? null : severity,
      threat_type: threatType === 'ANY' ? null : threatType,
      min_sources: minSources,
      notification_preference: notificationPref,
    };

    try {
      if (editingRuleId) {
        await updateAlertRule(editingRuleId, payload);
        setFeedback({ text: `Updated alert rule '${payload.name}'.`, type: 'success' });
      } else {
        await createAlertRule(payload);
        setFeedback({ text: `Created alert rule '${payload.name}'.`, type: 'success' });
      }
      resetForm();
      await loadData();
    } catch (err: any) {
      setFeedback({
        text: err?.response?.data?.detail || 'Failed to save alert rule.',
        type: 'error',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async (rule: AlertRule) => {
    try {
      const updated = await toggleAlertRule(rule.id);
      setRules((prev) => prev.map((r) => (r.id === rule.id ? updated : r)));
      setFeedback({
        text: `Rule '${updated.name}' is now ${updated.enabled ? 'enabled' : 'disabled'}.`,
        type: 'success',
      });
    } catch (err: any) {
      setFeedback({
        text: err?.response?.data?.detail || 'Failed to toggle rule.',
        type: 'error',
      });
    }
  };

  const handleDelete = async (rule: AlertRule) => {
    try {
      await deleteAlertRule(rule.id);
      setFeedback({ text: `Deleted rule '${rule.name}'.`, type: 'success' });
      if (editingRuleId === rule.id) resetForm();
      await loadData();
    } catch (err: any) {
      setFeedback({
        text: err?.response?.data?.detail || 'Failed to delete rule.',
        type: 'error',
      });
    }
  };

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-7 space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-zinc-800/90">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-amber-400/90 mb-1">
            <Sliders className="w-3.5 h-3.5" />
            <span>AUTOMATED DETECTION & NOTIFICATION RULES</span>
          </div>
          <h1 className="text-2xl font-semibold text-zinc-100 tracking-tight">
            Custom Alert Rules
          </h1>
          <p className="text-xs text-zinc-400 mt-1">
            Configure custom alert conditions evaluated automatically during threat ingestion with duplicate alert prevention.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setActiveTab('rules')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium border transition-colors ${
              activeTab === 'rules'
                ? 'bg-zinc-800 text-zinc-100 border-zinc-600'
                : 'bg-[#141820] text-zinc-400 border-zinc-800 hover:text-zinc-200'
            }`}
          >
            <BellRing className="w-3.5 h-3.5" />
            <span>Rules ({rules.length})</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('history')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium border transition-colors ${
              activeTab === 'history'
                ? 'bg-zinc-800 text-zinc-100 border-zinc-600'
                : 'bg-[#141820] text-zinc-400 border-zinc-800 hover:text-zinc-200'
            }`}
          >
            <History className="w-3.5 h-3.5" />
            <span>Triggered History ({history.length})</span>
          </button>
          <button
            type="button"
            onClick={loadData}
            disabled={loading}
            aria-label="Refresh rules"
            className="p-2 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-700/80"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-amber-400' : ''}`} />
          </button>
        </div>
      </div>

      {feedback && (
        <div
          role="status"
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

      {error && (
        <div className="p-4 rounded-lg bg-rose-950/40 border border-rose-800/70 text-rose-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {activeTab === 'rules' ? (
        <div className="space-y-6">
          {/* Rule Builder Form */}
          <form
            onSubmit={handleSubmit}
            className="p-5 rounded-xl bg-[#141820] border border-zinc-800/90 space-y-4"
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-zinc-100">
                {editingRuleId ? `Edit Alert Rule #${editingRuleId}` : 'Create Custom Alert Rule'}
              </h2>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-mono text-zinc-500 mr-1">Presets:</span>
                {PRESETS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => applyPreset(p.payload)}
                    className="px-2 py-1 rounded bg-zinc-900 hover:bg-zinc-800 border border-zinc-700/80 text-[10px] font-mono text-zinc-300 transition-colors"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              <div>
                <label className="block text-[11px] font-mono text-zinc-400 mb-1">Rule Name *</label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  required
                  placeholder="e.g. Critical Ransomware Escalation"
                  className="w-full px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-700/80 text-xs text-zinc-100 focus:outline-none focus:border-amber-500/70"
                />
              </div>

              <div>
                <label className="block text-[11px] font-mono text-zinc-400 mb-1">Condition *</label>
                <select
                  value={conditionType}
                  onChange={(e) => setConditionType(e.target.value as AlertRuleConditionType)}
                  className="w-full px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-700/80 text-xs text-zinc-100 focus:outline-none focus:border-amber-500/70"
                >
                  {Object.entries(CONDITION_LABELS).map(([k, label]) => (
                    <option key={k} value={k}>
                      {label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-[11px] font-mono text-zinc-400 mb-1">Notification Preference</label>
                <select
                  value={notificationPref}
                  onChange={(e) => setNotificationPref(e.target.value as NotificationPreference)}
                  className="w-full px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-700/80 text-xs text-zinc-100 focus:outline-none focus:border-amber-500/70"
                >
                  <option value="IN_APP_AND_EMAIL">In-App & Email</option>
                  <option value="IN_APP">In-App Only</option>
                  <option value="EMAIL">Email (with In-App Record)</option>
                </select>
              </div>

              <div>
                <label className="block text-[11px] font-mono text-zinc-400 mb-1">Severity Filter</label>
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-700/80 text-xs text-zinc-100 focus:outline-none focus:border-amber-500/70"
                >
                  <option value="ANY">Any Severity</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
              </div>

              <div>
                <label className="block text-[11px] font-mono text-zinc-400 mb-1">Threat Type Filter</label>
                <select
                  value={threatType}
                  onChange={(e) => setThreatType(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-700/80 text-xs text-zinc-100 focus:outline-none focus:border-amber-500/70"
                >
                  <option value="ANY">Any Threat Type</option>
                  <option value="RANSOMWARE">RANSOMWARE</option>
                  <option value="PHISHING">PHISHING</option>
                  <option value="MALWARE">MALWARE</option>
                  <option value="BOTNET">BOTNET</option>
                  <option value="TROJAN">TROJAN</option>
                  <option value="SPYWARE">SPYWARE</option>
                  <option value="EXPLOIT">EXPLOIT</option>
                  <option value="SUSPICIOUS">SUSPICIOUS</option>
                </select>
              </div>

              {conditionType === 'MULTIPLE_SOURCES' ? (
                <div>
                  <label className="block text-[11px] font-mono text-zinc-400 mb-1">Minimum Sources</label>
                  <input
                    type="number"
                    min={2}
                    max={20}
                    value={minSources}
                    onChange={(e) => setMinSources(Number(e.target.value) || 2)}
                    className="w-full px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-700/80 text-xs text-zinc-100 focus:outline-none focus:border-amber-500/70"
                  />
                </div>
              ) : (
                <div>
                  <label className="block text-[11px] font-mono text-zinc-400 mb-1">Description</label>
                  <input
                    type="text"
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="Optional rule notes..."
                    className="w-full px-3 py-2 rounded-lg bg-[#0d1117] border border-zinc-700/80 text-xs text-zinc-100 focus:outline-none focus:border-amber-500/70"
                  />
                </div>
              )}
            </div>

            <div className="flex items-center gap-2 pt-1">
              <button
                type="submit"
                disabled={saving || !name.trim()}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-zinc-950 font-semibold text-xs transition-colors disabled:opacity-50"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{saving ? 'Saving...' : editingRuleId ? 'Save Changes' : 'Create Rule'}</span>
              </button>
              {editingRuleId && (
                <button
                  type="button"
                  onClick={resetForm}
                  className="px-3.5 py-2 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-zinc-300 text-xs font-medium"
                >
                  Cancel Edit
                </button>
              )}
            </div>
          </form>

          {/* Rules List */}
          {loading && rules.length === 0 ? (
            <div className="space-y-3">
              {Array.from({ length: 3 }).map((_, i) => (
                <div key={i} className="h-24 rounded-xl bg-[#141820] border border-zinc-800 animate-pulse" />
              ))}
            </div>
          ) : rules.length === 0 ? (
            <div className="p-10 rounded-xl bg-[#141820] border border-zinc-800 text-center space-y-2">
              <BellRing className="w-8 h-8 text-zinc-500 mx-auto" />
              <p className="text-sm font-medium text-zinc-200">No custom alert rules configured</p>
              <p className="text-xs text-zinc-400">Use a preset or the rule builder above to create your first detection rule.</p>
            </div>
          ) : (
            <div className="space-y-3">
              {rules.map((rule) => (
                <div
                  key={rule.id}
                  className="p-4 rounded-xl bg-[#141820] border border-zinc-800/90 flex flex-col md:flex-row md:items-center justify-between gap-4"
                >
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-zinc-100">{rule.name}</span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-mono border ${
                          rule.enabled
                            ? 'bg-emerald-950/60 text-emerald-400 border-emerald-800/70'
                            : 'bg-zinc-900 text-zinc-500 border-zinc-700'
                        }`}
                      >
                        {rule.enabled ? 'ENABLED' : 'DISABLED'}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[10px] font-mono text-amber-300">
                        {rule.condition_type}
                      </span>
                      {rule.severity && (
                        <span className="px-2 py-0.5 rounded bg-rose-950/50 border border-rose-800/60 text-[10px] font-mono text-rose-300">
                          {rule.severity}
                        </span>
                      )}
                      {rule.threat_type && (
                        <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-700 text-[10px] font-mono text-zinc-300">
                          {rule.threat_type}
                        </span>
                      )}
                    </div>
                    {rule.description && <p className="text-xs text-zinc-400">{rule.description}</p>}
                    <div className="flex flex-wrap items-center gap-4 text-[11px] font-mono text-zinc-500">
                      <span>Notify: {rule.notification_preference}</span>
                      <span>Triggered: {rule.trigger_count}x</span>
                      <span>
                        Last Triggered:{' '}
                        {rule.last_triggered_at ? new Date(rule.last_triggered_at).toLocaleString() : 'Never'}
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleToggle(rule)}
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                        rule.enabled
                          ? 'bg-zinc-900 hover:bg-zinc-800 text-amber-300 border-zinc-700'
                          : 'bg-emerald-950/50 hover:bg-emerald-900/50 text-emerald-300 border-emerald-800/70'
                      }`}
                    >
                      <Power className="w-3.5 h-3.5" />
                      <span>{rule.enabled ? 'Disable' : 'Enable'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => startEdit(rule)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-700 text-xs"
                    >
                      <Edit3 className="w-3.5 h-3.5" />
                      <span>Edit</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(rule)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-zinc-900 hover:bg-rose-950/60 text-zinc-400 hover:text-rose-300 border border-zinc-800 hover:border-rose-800/70 text-xs"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : (
        /* Triggered Alert History Tab */
        <div className="rounded-xl bg-[#141820] border border-zinc-800/90 overflow-hidden">
          {history.length === 0 ? (
            <div className="p-10 text-center space-y-2">
              <History className="w-8 h-8 text-zinc-500 mx-auto" />
              <p className="text-sm font-medium text-zinc-200">No custom rule alerts triggered yet</p>
              <p className="text-xs text-zinc-400">
                Triggered alerts will appear here when ingested threats match your enabled rules.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-zinc-800 bg-[#0e1218] text-zinc-400 font-mono text-[10px] uppercase">
                    <th className="py-3 px-4">Timestamp</th>
                    <th className="py-3 px-4">Rule</th>
                    <th className="py-3 px-4">Severity</th>
                    <th className="py-3 px-4">Indicator</th>
                    <th className="py-3 px-4">Message</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/70">
                  {history.map((h) => (
                    <tr key={h.id} className="hover:bg-zinc-900/40">
                      <td className="py-3 px-4 font-mono text-[11px] text-zinc-400 whitespace-nowrap">
                        {new Date(h.created_at).toLocaleString()}
                      </td>
                      <td className="py-3 px-4 font-medium text-zinc-200">
                        {h.rule_name || h.alert_type}
                      </td>
                      <td className="py-3 px-4">
                        <span className="px-2 py-0.5 rounded bg-rose-950/60 border border-rose-800/70 font-mono text-[10px] text-rose-300">
                          {h.severity}
                        </span>
                      </td>
                      <td className="py-3 px-4 font-mono">
                        {h.threat_id && h.indicator ? (
                          <Link
                            to={`/threats/${h.threat_id}`}
                            className="inline-flex items-center gap-1 text-amber-300 hover:text-amber-200"
                          >
                            <span>{h.indicator}</span>
                            <ExternalLink className="w-3 h-3" />
                          </Link>
                        ) : (
                          <span className="text-zinc-400">{h.indicator || '—'}</span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-zinc-300 max-w-md">{h.message}</td>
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
};

