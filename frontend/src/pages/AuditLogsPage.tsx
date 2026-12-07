import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Filter,
  Lock,
  RefreshCw,
  Search,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getAuditLogs } from '../services/api';
import { AuditLogPage } from '../types';

export const AuditLogsPage: React.FC = () => {
  const { user } = useAuth();
  const isAdmin = user?.role === 'ADMIN';

  const [data, setData] = useState<AuditLogPage | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedAction, setSelectedAction] = useState<string>('ALL');
  const [selectedStatus, setSelectedStatus] = useState<string>('ALL');
  const [search, setSearch] = useState<string>('');
  const [page, setPage] = useState<number>(0);
  const limit = 50;

  const loadLogs = useCallback(async () => {
    if (!isAdmin) return;
    setLoading(true);
    setError(null);
    try {
      const res = await getAuditLogs({
        action: selectedAction === 'ALL' ? undefined : selectedAction,
        status: selectedStatus === 'ALL' ? undefined : selectedStatus,
        search: search.trim() || undefined,
        skip: page * limit,
        limit,
      });
      setData(res);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to retrieve audit logs.');
    } finally {
      setLoading(false);
    }
  }, [isAdmin, selectedAction, selectedStatus, search, page]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  if (!isAdmin) {
    return (
      <div className="p-8 max-w-4xl mx-auto text-center space-y-4">
        <div className="w-16 h-16 rounded-2xl bg-rose-500/10 border border-rose-500/20 text-rose-400 mx-auto flex items-center justify-center">
          <Lock className="w-8 h-8" />
        </div>
        <h2 className="text-2xl font-bold text-white">Administrator Access Required</h2>
        <p className="text-sm text-zinc-400 max-w-md mx-auto">
          Complete SOC audit logs are restricted to authorized administrators only.
        </p>
      </div>
    );
  }

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const totalPages = Math.ceil(total / limit);

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-7 space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-zinc-800/90">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-amber-400/90 mb-1">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>SOC COMPLIANCE & ACCESS AUDIT TRAIL</span>
          </div>
          <h1 className="text-2xl font-semibold text-zinc-100 tracking-tight">
            Security Audit Trail
          </h1>
          <p className="text-xs text-zinc-400 mt-1">
            Tamper-resistant audit records for logins, failed attempts, threat searches, investigations, alert rules, and administration. Passwords and secrets are never stored.
          </p>
        </div>

        <button
          type="button"
          onClick={loadLogs}
          disabled={loading}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-700/80 text-xs font-medium self-start md:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-amber-400' : ''}`} />
          <span>Refresh Logs</span>
        </button>
      </div>

      {/* KPI Counters */}
      {data && (
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="p-4 rounded-lg bg-[#141820] border border-zinc-800/90">
            <div className="text-[11px] font-mono text-zinc-400 uppercase">Total Audit Records</div>
            <div className="text-2xl font-semibold text-zinc-100 mt-1">{total.toLocaleString()}</div>
          </div>
          <div className="p-4 rounded-lg bg-[#141820] border border-emerald-900/50">
            <div className="text-[11px] font-mono text-emerald-400/90 uppercase">Successful Actions</div>
            <div className="text-2xl font-semibold text-emerald-400 mt-1">{data.success_count.toLocaleString()}</div>
          </div>
          <div className="p-4 rounded-lg bg-[#141820] border border-rose-900/50">
            <div className="text-[11px] font-mono text-rose-400/90 uppercase">Failures / Errors</div>
            <div className="text-2xl font-semibold text-rose-400 mt-1">{data.failure_count.toLocaleString()}</div>
          </div>
        </div>
      )}

      {/* Filters Bar */}
      <div className="p-4 rounded-xl bg-[#141820] border border-zinc-800/90 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(0);
              }}
              placeholder="Search user, action, details, IP..."
              className="pl-9 pr-3 py-1.5 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100 w-64"
            />
          </div>

          <div className="flex items-center gap-1.5">
            <Filter className="w-3.5 h-3.5 text-zinc-500" />
            <select
              value={selectedAction}
              onChange={(e) => {
                setSelectedAction(e.target.value);
                setPage(0);
              }}
              className="px-2.5 py-1.5 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100"
            >
              <option value="ALL">All Actions</option>
              {data?.unique_actions.map((act) => (
                <option key={act} value={act}>
                  {act}
                </option>
              ))}
            </select>
          </div>

          <select
            value={selectedStatus}
            onChange={(e) => {
              setSelectedStatus(e.target.value);
              setPage(0);
            }}
            className="px-2.5 py-1.5 rounded-lg bg-[#0d1117] border border-zinc-700 text-xs text-zinc-100"
          >
            <option value="ALL">All Statuses</option>
            <option value="SUCCESS">Success Only</option>
            <option value="FAILURE">Failure / Error Only</option>
          </select>
        </div>

        <span className="text-[11px] font-mono text-zinc-400">
          Showing {items.length} of {total} records
        </span>
      </div>

      {error && (
        <div className="p-4 rounded-lg bg-rose-950/40 border border-rose-800/70 text-rose-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Table */}
      {loading && !data ? (
        <div className="space-y-3">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="h-16 rounded-xl bg-[#141820] border border-zinc-800 animate-pulse" />
          ))}
        </div>
      ) : items.length === 0 ? (
        <div className="p-10 rounded-xl bg-[#141820] border border-zinc-800 text-center space-y-2">
          <ShieldCheck className="w-8 h-8 text-zinc-500 mx-auto" />
          <p className="text-sm font-medium text-zinc-200">No audit records match the current filter</p>
          <p className="text-xs text-zinc-400">Try resetting the action or search filter.</p>
        </div>
      ) : (
        <div className="rounded-xl bg-[#141820] border border-zinc-800/90 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-zinc-800 bg-[#0e1218] text-zinc-400 font-mono text-[10px] uppercase">
                  <th className="py-3 px-4">Timestamp</th>
                  <th className="py-3 px-4">User</th>
                  <th className="py-3 px-4">Action</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">IP Address</th>
                  <th className="py-3 px-4">Action Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {items.map((log) => {
                  const isSuccess = log.status === 'SUCCESS';
                  return (
                    <tr key={log.id} className="hover:bg-zinc-900/40">
                      <td className="py-3 px-4 font-mono text-[11px] text-zinc-400 whitespace-nowrap">
                        {new Date(log.created_at).toLocaleString()}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        {log.user_email ? (
                          <div>
                            <div className="text-zinc-200 font-medium">{log.user_name || log.user_email}</div>
                            <span className="text-[10px] font-mono text-zinc-500">{log.user_email}</span>
                          </div>
                        ) : (
                          <span className="text-zinc-500 font-mono text-[11px]">System / Anonymous</span>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono font-semibold text-amber-300">
                        {log.action}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono border ${
                            isSuccess
                              ? 'bg-emerald-950/60 text-emerald-300 border-emerald-800/70'
                              : 'bg-rose-950/60 text-rose-300 border-rose-800/70'
                          }`}
                        >
                          {isSuccess ? (
                            <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                          ) : (
                            <XCircle className="w-3 h-3 text-rose-400" />
                          )}
                          <span>{log.status}</span>
                        </span>
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-zinc-400 whitespace-nowrap">
                        {log.ip_address || '—'}
                      </td>
                      <td className="py-3 px-4 text-zinc-300 max-w-md break-all">
                        {log.details || '—'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          {totalPages > 1 && (
            <div className="flex items-center justify-between px-4 py-3 border-t border-zinc-800 bg-[#0e1218] text-xs">
              <span className="text-zinc-400 font-mono text-[11px]">
                Page {page + 1} of {totalPages}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={page === 0}
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  className="px-3 py-1 rounded bg-zinc-900 border border-zinc-700 text-zinc-300 disabled:opacity-50"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={page + 1 >= totalPages}
                  onClick={() => setPage((p) => p + 1)}
                  className="px-3 py-1 rounded bg-zinc-900 border border-zinc-700 text-zinc-300 disabled:opacity-50"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
