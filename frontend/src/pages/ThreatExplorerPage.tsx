import React, { useState, useEffect } from 'react';
import {
  Search,
  Filter,
  ShieldAlert,
  Globe,
  Copy,
  Check,
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  Eye,
  AlertTriangle,
  Info
} from 'lucide-react';
import { getThreats } from '../services/api';
import { Threat, ThreatPaginatedResponse } from '../types';

export const ThreatExplorerPage: React.FC = () => {
  const [data, setData] = useState<ThreatPaginatedResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Filters
  const [search, setSearch] = useState<string>('');
  const [severity, setSeverity] = useState<string>('');
  const [threatType, setThreatType] = useState<string>('');
  const [indicatorType, setIndicatorType] = useState<string>('');
  const [page, setPage] = useState<number>(1);
  const pageSize = 12;

  // Selected Threat for Drawer / Modal
  const [selectedThreat, setSelectedThreat] = useState<Threat | null>(null);
  const [copied, setCopied] = useState<boolean>(false);

  const fetchThreats = async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await getThreats({
        page,
        page_size: pageSize,
        search: search.trim() || undefined,
        severity: severity || undefined,
        threat_type: threatType || undefined,
        indicator_type: indicatorType || undefined,
      });
      setData(response);
    } catch (err: any) {
      console.error('Failed to load threats:', err);
      setError(err.response?.data?.detail || 'Failed to retrieve threats from intelligence feed.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchThreats();
  }, [page, severity, threatType, indicatorType]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    fetchThreats();
  };

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const getSeverityBadge = (sev: string) => {
    switch (sev.toUpperCase()) {
      case 'CRITICAL':
        return <span className="px-2.5 py-1 rounded-md text-[11px] font-mono font-bold bg-red-950/80 text-red-400 border border-red-800/60 shadow-sm">CRITICAL</span>;
      case 'HIGH':
        return <span className="px-2.5 py-1 rounded-md text-[11px] font-mono font-bold bg-amber-950/80 text-amber-400 border border-amber-800/60 shadow-sm">HIGH</span>;
      case 'MEDIUM':
        return <span className="px-2.5 py-1 rounded-md text-[11px] font-mono font-bold bg-yellow-950/80 text-yellow-400 border border-yellow-800/60 shadow-sm">MEDIUM</span>;
      case 'LOW':
        return <span className="px-2.5 py-1 rounded-md text-[11px] font-mono font-bold bg-blue-950/80 text-blue-400 border border-blue-800/60 shadow-sm">LOW</span>;
      default:
        return <span className="px-2.5 py-1 rounded-md text-[11px] font-mono font-bold bg-slate-800 text-slate-400 border border-slate-700">UNKNOWN</span>;
    }
  };

  const getIndicatorBadge = (type: string) => {
    const uppercase = type.toUpperCase();
    return (
      <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-800/80 text-cyan-300 border border-slate-700 uppercase">
        {uppercase}
      </span>
    );
  };

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-10">
      
      {/* Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 mb-8 pb-6 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 mb-1">
            <ShieldAlert className="w-4 h-4" />
            <span>Threat Intelligence Database</span>
          </div>
          <h1 className="text-3xl font-extrabold text-white tracking-tight">
            Indicators of Compromise (IoCs)
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Search, filter, and analyze normalized threat feeds collected from global sources.
          </p>
        </div>

        <button
          onClick={fetchThreats}
          disabled={loading}
          className="flex items-center gap-2 px-4 py-2 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/20 hover:border-cyan-500/50 text-xs font-bold transition-all"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh Indicators
        </button>
      </div>

      {/* Search and Filters Bar */}
      <div className="bg-slate-900/90 border border-slate-800 p-4 rounded-2xl mb-8 shadow-xl">
        <form onSubmit={handleSearchSubmit} className="flex flex-col lg:flex-row items-stretch lg:items-center gap-4">
          
          {/* Search Input */}
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search IP, Domain, Hash, URL or threat category..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-white placeholder-slate-500 text-xs font-mono focus:outline-none focus:border-cyan-500 transition-all"
            />
          </div>

          <button
            type="submit"
            className="px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs shadow-lg shadow-cyan-500/20 transition-all shrink-0"
          >
            Search
          </button>

          {/* Select Filters */}
          <div className="flex flex-wrap items-center gap-3 shrink-0 pt-2 lg:pt-0 border-t lg:border-t-0 border-slate-800">
            <div className="flex items-center gap-1.5 text-xs text-slate-400 font-mono">
              <Filter className="w-3.5 h-3.5 text-cyan-400" />
              <span>Filters:</span>
            </div>

            {/* Severity Filter */}
            <select
              value={severity}
              onChange={(e) => { setSeverity(e.target.value); setPage(1); }}
              className="px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 text-slate-300 text-xs focus:outline-none focus:border-cyan-500 font-mono"
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>

            {/* Indicator Type Filter */}
            <select
              value={indicatorType}
              onChange={(e) => { setIndicatorType(e.target.value); setPage(1); }}
              className="px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 text-slate-300 text-xs focus:outline-none focus:border-cyan-500 font-mono"
            >
              <option value="">All Types</option>
              <option value="IP">IPv4 / IPv6</option>
              <option value="DOMAIN">Domain</option>
              <option value="URL">URL</option>
              <option value="HASH">File Hash</option>
              <option value="EMAIL">Email</option>
              <option value="CVE">CVE</option>
            </select>

            {/* Threat Type Filter */}
            <select
              value={threatType}
              onChange={(e) => { setThreatType(e.target.value); setPage(1); }}
              className="px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 text-slate-300 text-xs focus:outline-none focus:border-cyan-500 font-mono"
            >
              <option value="">All Categories</option>
              <option value="RANSOMWARE">Ransomware</option>
              <option value="PHISHING">Phishing</option>
              <option value="MALWARE">Malware</option>
              <option value="BOTNET">Botnet</option>
              <option value="TROJAN">Trojan</option>
              <option value="SPYWARE">Spyware</option>
              <option value="EXPLOIT">Exploit</option>
              <option value="SUSPICIOUS">Suspicious</option>
            </select>
          </div>
        </form>
      </div>

      {/* Error state */}
      {error && (
        <div className="mb-6 p-4 rounded-xl bg-red-950/40 border border-red-800/60 text-red-300 text-xs flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 text-red-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Threat List Table */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden shadow-xl mb-6">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-950/90 border-b border-slate-800 text-[11px] font-mono uppercase text-slate-400">
                <th className="py-3.5 px-4 font-bold">Indicator (Defanged)</th>
                <th className="py-3.5 px-4 font-bold">Type</th>
                <th className="py-3.5 px-4 font-bold">Category</th>
                <th className="py-3.5 px-4 font-bold">Severity</th>
                <th className="py-3.5 px-4 font-bold">Risk Score</th>
                <th className="py-3.5 px-4 font-bold">Origin</th>
                <th className="py-3.5 px-4 font-bold">Last Seen</th>
                <th className="py-3.5 px-4 font-bold text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs font-mono">
              {loading ? (
                Array.from({ length: 6 }).map((_, idx) => (
                  <tr key={idx} className="animate-pulse">
                    <td className="py-4 px-4"><div className="h-4 bg-slate-800 rounded w-48"></div></td>
                    <td className="py-4 px-4"><div className="h-4 bg-slate-800 rounded w-16"></div></td>
                    <td className="py-4 px-4"><div className="h-4 bg-slate-800 rounded w-24"></div></td>
                    <td className="py-4 px-4"><div className="h-4 bg-slate-800 rounded w-16"></div></td>
                    <td className="py-4 px-4"><div className="h-4 bg-slate-800 rounded w-20"></div></td>
                    <td className="py-4 px-4"><div className="h-4 bg-slate-800 rounded w-16"></div></td>
                    <td className="py-4 px-4"><div className="h-4 bg-slate-800 rounded w-24"></div></td>
                    <td className="py-4 px-4 text-right"><div className="h-4 bg-slate-800 rounded w-12 ml-auto"></div></td>
                  </tr>
                ))
              ) : data && data.items.length > 0 ? (
                data.items.map((threat) => (
                  <tr
                    key={threat.id}
                    className="hover:bg-slate-800/50 transition-colors cursor-pointer group"
                    onClick={() => setSelectedThreat(threat)}
                  >
                    <td className="py-3.5 px-4 font-bold text-cyan-300 group-hover:text-cyan-200 truncate max-w-xs">
                      {threat.indicator}
                    </td>
                    <td className="py-3.5 px-4">
                      {getIndicatorBadge(threat.indicator_type)}
                    </td>
                    <td className="py-3.5 px-4 text-slate-300 font-sans font-medium">
                      {threat.threat_type}
                    </td>
                    <td className="py-3.5 px-4">
                      {getSeverityBadge(threat.severity)}
                    </td>
                    <td className="py-3.5 px-4">
                      <div className="flex items-center gap-2">
                        <div className="w-16 bg-slate-800 h-2 rounded-full overflow-hidden">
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
                        <span className="text-[11px] font-bold text-slate-300">{threat.risk_score}</span>
                      </div>
                    </td>
                    <td className="py-3.5 px-4 text-slate-400 flex items-center gap-1.5">
                      <Globe className="w-3.5 h-3.5 text-slate-500" />
                      <span>{threat.country_code || threat.country || 'Global'}</span>
                    </td>
                    <td className="py-3.5 px-4 text-slate-400 text-[11px]">
                      {new Date(threat.last_seen).toLocaleDateString()}
                    </td>
                    <td className="py-3.5 px-4 text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedThreat(threat);
                        }}
                        className="p-1.5 rounded-lg bg-cyan-500/10 text-cyan-400 hover:bg-cyan-500/20 border border-cyan-500/30 transition-all inline-flex items-center gap-1 text-[11px] font-bold"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8} className="py-12 text-center text-slate-400 font-sans">
                    <Info className="w-8 h-8 text-slate-600 mx-auto mb-2" />
                    No threat indicators found matching your filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination Bar */}
        {data && data.total_pages > 1 && (
          <div className="p-4 bg-slate-950/80 border-t border-slate-800 flex items-center justify-between text-xs font-mono text-slate-400">
            <div>
              Showing page <span className="text-white font-bold">{data.page}</span> of{' '}
              <span className="text-white font-bold">{data.total_pages}</span> ({data.total} total indicators)
            </div>

            <div className="flex items-center gap-2">
              <button
                disabled={page <= 1}
                onClick={() => setPage(page - 1)}
                className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-800 transition-all"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
                disabled={page >= data.total_pages}
                onClick={() => setPage(page + 1)}
                className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-800 transition-all"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Detailed Threat Drawer / Modal */}
      {selectedThreat && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md animate-fade-in">
          <div className="bg-slate-900 border border-cyan-500/30 rounded-2xl max-w-2xl w-full p-6 shadow-2xl relative overflow-hidden">
            
            <div className="flex items-start justify-between mb-4 pb-4 border-b border-slate-800">
              <div>
                <div className="flex items-center gap-2 mb-1">
                  {getIndicatorBadge(selectedThreat.indicator_type)}
                  {getSeverityBadge(selectedThreat.severity)}
                  <span className="text-xs font-mono text-slate-400">
                    Confidence: <strong className="text-cyan-400">{selectedThreat.confidence_score}%</strong>
                  </span>
                </div>
                <h2 className="text-xl font-bold text-white font-mono flex items-center gap-2 mt-2">
                  {selectedThreat.indicator}
                </h2>
              </div>

              <button
                onClick={() => setSelectedThreat(null)}
                className="text-slate-400 hover:text-white p-1 rounded-lg bg-slate-800 text-xs"
              >
                ✕
              </button>
            </div>

            {/* Content Details */}
            <div className="space-y-4 text-xs">
              
              <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between">
                <div>
                  <span className="text-slate-500 font-mono block text-[10px] uppercase">Defanged Indicator</span>
                  <span className="font-mono text-cyan-300 font-bold text-sm">{selectedThreat.indicator}</span>
                </div>
                <button
                  onClick={() => handleCopy(selectedThreat.indicator)}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/20 text-xs font-bold transition-all"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  {copied ? 'Copied' : 'Copy'}
                </button>
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800">
                  <span className="text-slate-500 font-mono block text-[10px] uppercase">Threat Category</span>
                  <span className="text-slate-200 font-semibold">{selectedThreat.threat_type}</span>
                </div>
                <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800">
                  <span className="text-slate-500 font-mono block text-[10px] uppercase">Risk Score</span>
                  <span className="text-cyan-400 font-bold font-mono text-sm">{selectedThreat.risk_score} / 100</span>
                </div>
                <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800">
                  <span className="text-slate-500 font-mono block text-[10px] uppercase">Target Sector</span>
                  <span className="text-slate-200">{selectedThreat.industry || 'All SMB Sectors'}</span>
                </div>
                <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800">
                  <span className="text-slate-500 font-mono block text-[10px] uppercase">Country Origin</span>
                  <span className="text-slate-200">{selectedThreat.country || selectedThreat.country_code || 'Global / Unknown'}</span>
                </div>
              </div>

              {selectedThreat.description && (
                <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800">
                  <span className="text-slate-500 font-mono block text-[10px] uppercase mb-1">Context & Description</span>
                  <p className="text-slate-300 leading-relaxed font-sans">{selectedThreat.description}</p>
                </div>
              )}

              <div className="flex items-center justify-between text-slate-500 font-mono text-[11px] pt-2 border-t border-slate-800">
                <span>First Seen: {new Date(selectedThreat.first_seen).toLocaleString()}</span>
                <span>Last Ingested: {new Date(selectedThreat.last_seen).toLocaleString()}</span>
              </div>

            </div>

            <div className="mt-6 flex justify-end">
              <button
                onClick={() => setSelectedThreat(null)}
                className="px-4 py-2 rounded-xl bg-slate-800 text-slate-300 hover:text-white hover:bg-slate-700 text-xs font-bold transition-all"
              >
                Close Window
              </button>
            </div>

          </div>
        </div>
      )}

    </div>
  );
};
