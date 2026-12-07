import React, { useState } from 'react';
import {
  Search,
  ArrowUpDown,
  Eye,
  Globe,
  Check,
  Copy,
  ChevronLeft,
  ChevronRight,
  ShieldAlert,
  Info
} from 'lucide-react';
import { Threat, ThreatPaginatedResponse } from '../types';

interface RecentIoCTableProps {
  data: ThreatPaginatedResponse | null;
  loading: boolean;
  page: number;
  onPageChange: (newPage: number) => void;
  search: string;
  onSearchChange: (value: string) => void;
  severity: string;
  onSeverityChange: (value: string) => void;
  indicatorType: string;
  onIndicatorTypeChange: (value: string) => void;
  onRefresh: () => void;
}

export const RecentIoCTable: React.FC<RecentIoCTableProps> = ({
  data,
  loading,
  page,
  onPageChange,
  search,
  onSearchChange,
  severity,
  onSeverityChange,
  indicatorType,
  onIndicatorTypeChange,
}) => {
  const [selectedThreat, setSelectedThreat] = useState<Threat | null>(null);
  const [copied, setCopied] = useState<boolean>(false);
  const [sortField, setSortField] = useState<'risk_score' | 'last_seen' | 'indicator'>('risk_score');
  const [sortAsc, setSortAsc] = useState<boolean>(false);

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const getSeverityBadge = (sev: string) => {
    switch (sev.toUpperCase()) {
      case 'CRITICAL':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-red-950/80 text-red-400 border border-red-800/60">CRITICAL</span>;
      case 'HIGH':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-950/80 text-amber-400 border border-amber-800/60">HIGH</span>;
      case 'MEDIUM':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-yellow-950/80 text-yellow-400 border border-yellow-800/60">MEDIUM</span>;
      case 'LOW':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-blue-950/80 text-blue-400 border border-blue-800/60">LOW</span>;
      default:
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-800 text-slate-400">UNKNOWN</span>;
    }
  };

  const sortedItems = React.useMemo(() => {
    if (!data || !data.items) return [];
    return [...data.items].sort((a, b) => {
      let valA = a[sortField];
      let valB = b[sortField];
      if (typeof valA === 'string') valA = valA.toLowerCase();
      if (typeof valB === 'string') valB = valB.toLowerCase();
      if (valA < valB) return sortAsc ? -1 : 1;
      if (valA > valB) return sortAsc ? 1 : -1;
      return 0;
    });
  }, [data, sortField, sortAsc]);

  const toggleSort = (field: 'risk_score' | 'last_seen' | 'indicator') => {
    if (sortField === field) {
      setSortAsc(!sortAsc);
    } else {
      setSortField(field);
      setSortAsc(false);
    }
  };

  return (
    <div className="p-5 rounded-2xl bg-slate-900/90 border border-slate-800 shadow-xl">
      
      {/* Table Title & Filter Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 mb-4 pb-4 border-b border-slate-800">
        <div>
          <h3 className="text-base font-bold text-white flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
            Recent Indicators of Compromise (IoCs)
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Normalized live feed data collected from connected public security feeds
          </p>
        </div>

        {/* Filter Controls */}
        <div className="flex flex-wrap items-center gap-2">
          
          {/* Search Input */}
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search IoC..."
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
              className="pl-8 pr-3 py-1.5 rounded-xl bg-slate-950 border border-slate-800 text-white placeholder-slate-500 text-xs font-mono focus:outline-none focus:border-cyan-500 w-44"
            />
          </div>

          {/* Severity Dropdown */}
          <select
            value={severity}
            onChange={(e) => onSeverityChange(e.target.value)}
            className="px-2.5 py-1.5 rounded-xl bg-slate-950 border border-slate-800 text-slate-300 text-xs font-mono focus:outline-none focus:border-cyan-500"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          {/* Type Dropdown */}
          <select
            value={indicatorType}
            onChange={(e) => onIndicatorTypeChange(e.target.value)}
            className="px-2.5 py-1.5 rounded-xl bg-slate-950 border border-slate-800 text-slate-300 text-xs font-mono focus:outline-none focus:border-cyan-500"
          >
            <option value="">All Types</option>
            <option value="IP">IPv4 / IPv6</option>
            <option value="DOMAIN">Domain</option>
            <option value="URL">URL</option>
            <option value="HASH">File Hash</option>
            <option value="EMAIL">Email</option>
            <option value="CVE">CVE</option>
          </select>

        </div>
      </div>

      {/* Table Data */}
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="bg-slate-950/80 text-[10px] font-mono uppercase text-slate-400 border-b border-slate-800">
              <th
                onClick={() => toggleSort('indicator')}
                className="py-3 px-3 font-bold cursor-pointer hover:text-white transition-colors"
              >
                Indicator (Defanged) <ArrowUpDown className="w-3 h-3 inline ml-1 text-slate-500" />
              </th>
              <th className="py-3 px-3 font-bold">Type</th>
              <th className="py-3 px-3 font-bold">Threat</th>
              <th className="py-3 px-3 font-bold">Severity</th>
              <th
                onClick={() => toggleSort('risk_score')}
                className="py-3 px-3 font-bold cursor-pointer hover:text-white transition-colors"
              >
                Risk Score <ArrowUpDown className="w-3 h-3 inline ml-1 text-slate-500" />
              </th>
              <th className="py-3 px-3 font-bold">Country</th>
              <th className="py-3 px-3 font-bold">Source</th>
              <th
                onClick={() => toggleSort('last_seen')}
                className="py-3 px-3 font-bold cursor-pointer hover:text-white transition-colors"
              >
                Last Seen <ArrowUpDown className="w-3 h-3 inline ml-1 text-slate-500" />
              </th>
              <th className="py-3 px-3 font-bold text-right">Inspect</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60 text-xs font-mono">
            {loading ? (
              Array.from({ length: 5 }).map((_, idx) => (
                <tr key={idx} className="animate-pulse">
                  <td className="py-3.5 px-3"><div className="h-4 bg-slate-800 rounded w-36"></div></td>
                  <td className="py-3.5 px-3"><div className="h-4 bg-slate-800 rounded w-12"></div></td>
                  <td className="py-3.5 px-3"><div className="h-4 bg-slate-800 rounded w-20"></div></td>
                  <td className="py-3.5 px-3"><div className="h-4 bg-slate-800 rounded w-16"></div></td>
                  <td className="py-3.5 px-3"><div className="h-4 bg-slate-800 rounded w-16"></div></td>
                  <td className="py-3.5 px-3"><div className="h-4 bg-slate-800 rounded w-12"></div></td>
                  <td className="py-3.5 px-3"><div className="h-4 bg-slate-800 rounded w-20"></div></td>
                  <td className="py-3.5 px-3"><div className="h-4 bg-slate-800 rounded w-20"></div></td>
                  <td className="py-3.5 px-3 text-right"><div className="h-4 bg-slate-800 rounded w-10 ml-auto"></div></td>
                </tr>
              ))
            ) : sortedItems.length > 0 ? (
              sortedItems.map((threat) => (
                <tr
                  key={threat.id}
                  onClick={() => setSelectedThreat(threat)}
                  className="hover:bg-slate-800/40 transition-colors cursor-pointer group"
                >
                  <td className="py-3 px-3 font-bold text-cyan-300 group-hover:text-cyan-200 truncate max-w-xs">
                    {threat.indicator}
                  </td>
                  <td className="py-3 px-3">
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-slate-800 text-slate-300 uppercase border border-slate-700">
                      {threat.indicator_type}
                    </span>
                  </td>
                  <td className="py-3 px-3 text-slate-300 font-sans font-medium">
                    {threat.threat_type}
                  </td>
                  <td className="py-3 px-3">
                    {getSeverityBadge(threat.severity)}
                  </td>
                  <td className="py-3 px-3">
                    <div className="flex items-center gap-1.5">
                      <div className="w-12 bg-slate-800 h-1.5 rounded-full overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            threat.risk_score >= 85
                              ? 'bg-red-500'
                              : threat.risk_score >= 60
                              ? 'bg-amber-500'
                              : 'bg-cyan-400'
                          }`}
                          style={{ width: `${threat.risk_score}%` }}
                        />
                      </div>
                      <span className="text-[10px] font-bold text-slate-300">{threat.risk_score}</span>
                    </div>
                  </td>
                  <td className="py-3 px-3 text-slate-400 flex items-center gap-1">
                    <Globe className="w-3 h-3 text-slate-500" />
                    <span>{threat.country_code || threat.country || 'Global'}</span>
                  </td>
                  <td className="py-3 px-3 text-slate-400 text-[11px] font-sans">
                    {threat.mappings && threat.mappings.length > 0
                      ? threat.mappings
                          .map((m) => m.source?.name)
                          .filter(Boolean)
                          .join(', ') || 'Attributed Source'
                      : 'Unattributed'}
                  </td>
                  <td className="py-3 px-3 text-slate-400 text-[10px]">
                    {new Date(threat.last_seen).toLocaleDateString()}
                  </td>
                  <td className="py-3 px-3 text-right">
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedThreat(threat);
                      }}
                      className="p-1 rounded bg-cyan-500/10 text-cyan-400 hover:bg-cyan-500/20 border border-cyan-500/30 text-[10px] font-bold"
                    >
                      <Eye className="w-3.5 h-3.5 inline" />
                    </button>
                  </td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={9} className="py-10 text-center text-slate-400 font-sans">
                  <Info className="w-6 h-6 text-slate-600 mx-auto mb-1" />
                  No threats found.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Bar */}
      {data && data.total_pages > 1 && (
        <div className="mt-4 pt-3 border-t border-slate-800 flex items-center justify-between text-xs font-mono text-slate-400">
          <div>
            Page <strong className="text-white">{data.page}</strong> of <strong className="text-white">{data.total_pages}</strong> ({data.total} items)
          </div>
          <div className="flex items-center gap-1">
            <button
              disabled={page <= 1}
              onClick={() => onPageChange(page - 1)}
              className="p-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 disabled:opacity-40 hover:bg-slate-800"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button
              disabled={page >= data.total_pages}
              onClick={() => onPageChange(page + 1)}
              className="p-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 disabled:opacity-40 hover:bg-slate-800"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}

      {/* IoC Inspection Modal */}
      {selectedThreat && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm">
          <div className="bg-slate-900 border border-cyan-500/30 rounded-2xl max-w-xl w-full p-6 shadow-2xl relative">
            <div className="flex items-start justify-between pb-3 mb-4 border-b border-slate-800">
              <div>
                <span className="text-[10px] font-mono text-cyan-400 uppercase font-bold block">
                  Threat Indicator Inspection
                </span>
                <h2 className="text-lg font-bold text-white font-mono mt-1">{selectedThreat.indicator}</h2>
              </div>
              <button onClick={() => setSelectedThreat(null)} className="text-slate-400 hover:text-white text-xs">✕</button>
            </div>

            <div className="space-y-3 text-xs font-sans">
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between font-mono">
                <span className="text-cyan-300 font-bold">{selectedThreat.indicator}</span>
                <button
                  onClick={() => handleCopy(selectedThreat.indicator)}
                  className="px-2.5 py-1 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/20 text-[11px] font-bold flex items-center gap-1"
                >
                  {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  {copied ? 'Copied' : 'Copy Defanged'}
                </button>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800">
                  <span className="text-slate-500 font-mono text-[10px] block">Category</span>
                  <span className="text-slate-200 font-bold">{selectedThreat.threat_type}</span>
                </div>
                <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800">
                  <span className="text-slate-500 font-mono text-[10px] block">Severity / Score</span>
                  <span className="text-cyan-400 font-mono font-bold">{selectedThreat.severity} ({selectedThreat.risk_score}/100)</span>
                </div>
              </div>
            </div>

            <div className="mt-5 flex justify-end">
              <button
                onClick={() => setSelectedThreat(null)}
                className="px-4 py-1.5 rounded-lg bg-slate-800 text-slate-200 hover:text-white text-xs font-bold"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
};
