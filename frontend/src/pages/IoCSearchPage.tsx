import React, { useState, useEffect } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Search,
  ShieldAlert,
  AlertOctagon,
  AlertTriangle,
  Globe,
  Copy,
  Check,
  ExternalLink,
  Info,
  History,
  Trash2,
  ArrowRight
} from 'lucide-react';
import { searchThreatIndicator } from '../services/api';
import { ThreatSearchResponse } from '../types';

export const IoCSearchPage: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [queryInput, setQueryInput] = useState<string>(searchParams.get('q') || searchParams.get('indicator') || '');
  const [loading, setLoading] = useState<boolean>(false);
  const [result, setResult] = useState<ThreatSearchResponse | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copied, setCopied] = useState<boolean>(false);

  // Recent Searches stored in localStorage
  const [recentSearches, setRecentSearches] = useState<string[]>(() => {
    try {
      const saved = localStorage.getItem('threatview_recent_searches');
      return saved ? JSON.parse(saved) : ['185.10.20.30', 'phish-bank-verify.com', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'];
    } catch {
      return [];
    }
  });

  const saveRecentSearch = (term: string) => {
    if (!term || !term.trim()) return;
    const clean = term.trim();
    setRecentSearches((prev) => {
      const filtered = prev.filter((item) => item.toLowerCase() !== clean.toLowerCase());
      const updated = [clean, ...filtered].slice(0, 8);
      try {
        localStorage.setItem('threatview_recent_searches', JSON.stringify(updated));
      } catch {}
      return updated;
    });
  };

  const clearRecentSearches = () => {
    setRecentSearches([]);
    localStorage.removeItem('threatview_recent_searches');
  };

  const handleInvestigate = async (searchQuery: string) => {
    const trimmed = searchQuery.trim();
    if (!trimmed) {
      setErrorMsg('Please enter an IP, domain, URL, or file hash to investigate.');
      setResult(null);
      return;
    }

    setLoading(true);
    setErrorMsg(null);
    setSearchParams({ q: trimmed });
    saveRecentSearch(trimmed);

    try {
      const data = await searchThreatIndicator(trimmed);
      setResult(data);
    } catch (err: any) {
      console.error('Search query failed:', err);
      setErrorMsg('Unable to communicate with threat search engine.');
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const q = searchParams.get('q') || searchParams.get('indicator');
    if (q) {
      setQueryInput(q);
      handleInvestigate(q);
    }
  }, []);

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    handleInvestigate(queryInput);
  };

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const getSeverityBadge = (sev: string) => {
    switch (sev.toUpperCase()) {
      case 'CRITICAL':
        return <span className="px-3 py-1 rounded-lg text-xs font-mono font-bold bg-red-950 text-red-400 border border-red-800 shadow-md">CRITICAL</span>;
      case 'HIGH':
        return <span className="px-3 py-1 rounded-lg text-xs font-mono font-bold bg-amber-950 text-amber-400 border border-amber-800 shadow-md">HIGH</span>;
      case 'MEDIUM':
        return <span className="px-3 py-1 rounded-lg text-xs font-mono font-bold bg-yellow-950 text-yellow-400 border border-yellow-800 shadow-md">MEDIUM</span>;
      case 'LOW':
        return <span className="px-3 py-1 rounded-lg text-xs font-mono font-bold bg-blue-950 text-blue-400 border border-blue-800 shadow-md">LOW</span>;
      default:
        return <span className="px-3 py-1 rounded-lg text-xs font-mono font-bold bg-slate-800 text-slate-400">UNKNOWN</span>;
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-8 py-4">
      
      {/* Page Header */}
      <div className="text-center space-y-2">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 text-xs font-mono font-bold">
          <ShieldAlert className="w-3.5 h-3.5" />
          IoC Threat Investigator & Lookup Engine
        </div>
        <h1 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight">
          Investigate Cyber Indicators
        </h1>
        <p className="text-xs sm:text-sm text-slate-400 max-w-xl mx-auto font-sans">
          Correlate IP addresses, domain names, URLs, emails, and file hashes (MD5, SHA1, SHA256) against global threat intelligence feeds.
        </p>
      </div>

      {/* Main Search Input Form */}
      <div className="p-6 rounded-2xl bg-slate-900/90 border border-slate-800 shadow-2xl space-y-4">
        <form onSubmit={handleFormSubmit} className="flex flex-col sm:flex-row items-stretch gap-3">
          
          <div className="relative flex-1">
            <Search className="w-5 h-5 text-slate-400 absolute left-4 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search IP, domain, URL or file hash..."
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              className="w-full pl-12 pr-4 py-3.5 rounded-xl bg-slate-950 border border-slate-800 text-white placeholder-slate-500 text-sm font-mono focus:outline-none focus:border-cyan-500 transition-all shadow-inner"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="px-8 py-3.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-extrabold text-sm shadow-lg shadow-cyan-500/25 disabled:opacity-50 transition-all flex items-center justify-center gap-2 shrink-0"
          >
            {loading ? (
              <>
                <div className="w-4 h-4 border-2 border-slate-950 border-t-transparent rounded-full animate-spin"></div>
                Investigating...
              </>
            ) : (
              <>
                Investigate
                <ArrowRight className="w-4 h-4" />
              </>
            )}
          </button>

        </form>

        {/* Supported Indicator Type Badges */}
        <div className="flex flex-wrap items-center justify-between text-[11px] font-mono text-slate-400 pt-2 border-t border-slate-800/80 gap-2">
          <span className="text-slate-500">Supported Formats:</span>
          <div className="flex flex-wrap items-center gap-1.5">
            {['IPv4 / IPv6', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256', 'EMAIL'].map((t) => (
              <span key={t} className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-cyan-300 font-bold text-[10px]">
                {t}
              </span>
            ))}
          </div>
        </div>
      </div>

      {/* Recent Searches Pills for Authenticated Users */}
      {recentSearches.length > 0 && (
        <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800/80 space-y-2">
          <div className="flex items-center justify-between text-xs font-mono text-slate-400">
            <span className="flex items-center gap-1.5 text-slate-300 font-bold">
              <History className="w-3.5 h-3.5 text-cyan-400" /> Recent Investigations
            </span>
            <button
              onClick={clearRecentSearches}
              className="text-[10px] text-slate-500 hover:text-red-400 flex items-center gap-1"
            >
              <Trash2 className="w-3 h-3" /> Clear History
            </button>
          </div>

          <div className="flex flex-wrap gap-2">
            {recentSearches.map((term) => (
              <button
                key={term}
                onClick={() => {
                  setQueryInput(term);
                  handleInvestigate(term);
                }}
                className="px-3 py-1 rounded-lg bg-slate-950 border border-slate-800 hover:border-cyan-500/50 text-xs font-mono text-cyan-300 hover:text-white transition-all text-left truncate max-w-xs"
              >
                {term}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Validation Error Message */}
      {errorMsg && (
        <div className="p-4 rounded-xl bg-red-950/60 border border-red-800/80 text-red-300 text-xs font-mono flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 text-red-400 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Loading Skeleton */}
      {loading && (
        <div className="p-8 rounded-2xl bg-slate-900/80 border border-cyan-500/30 text-center space-y-3">
          <div className="w-8 h-8 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin mx-auto"></div>
          <p className="text-xs font-mono text-cyan-400">
            Correlating indicator against AlienVault OTX, PhishTank, and global feed indices...
          </p>
        </div>
      )}

      {/* Search Result Display */}
      {result && !loading && (
        <div className="space-y-6">
          
          {result.found && result.threat ? (
            /* THREAT DETECTED BANNER & DETAILS */
            <div className="p-6 rounded-2xl bg-slate-900 border border-red-950/80 shadow-2xl space-y-6 relative overflow-hidden">
              
              {/* Alert Header Banner */}
              <div className="p-4 rounded-xl bg-gradient-to-r from-red-950 via-slate-900 to-slate-900 border border-red-800/80 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
                <div className="flex items-center gap-3">
                  <div className="w-12 h-12 rounded-xl bg-red-500/10 border border-red-500/30 text-red-400 flex items-center justify-center shrink-0">
                    <AlertOctagon className="w-6 h-6 animate-pulse" />
                  </div>
                  <div>
                    <h2 className="text-xl font-extrabold text-red-400 tracking-wider">
                      THREAT DETECTED
                    </h2>
                    <p className="text-xs text-slate-300 font-mono mt-0.5">
                      Indicator matches active threat intelligence feed entries.
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  {getSeverityBadge(result.threat.severity)}
                  <span className="px-3 py-1 rounded-lg text-xs font-mono font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                    RISK SCORE: {result.threat.risk_score}/100
                  </span>
                </div>
              </div>

              {/* Indicator Copy Card */}
              <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between font-mono">
                <div>
                  <span className="text-[10px] text-slate-500 uppercase block">Defanged Indicator Value</span>
                  <span className="text-cyan-300 font-bold text-base">{result.threat.indicator}</span>
                </div>
                <button
                  onClick={() => handleCopy(result.threat?.indicator || result.query)}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/20 text-xs font-bold transition-all"
                >
                  {copied ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                  {copied ? 'Copied' : 'Copy'}
                </button>
              </div>

              {/* Telemetry Detail Grid */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs font-mono">
                <div className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800">
                  <span className="text-slate-500 text-[10px] uppercase block">Indicator Type</span>
                  <span className="text-white font-bold uppercase">{result.threat.indicator_type}</span>
                </div>
                <div className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800">
                  <span className="text-slate-500 text-[10px] uppercase block">Threat Category</span>
                  <span className="text-amber-400 font-bold">{result.threat.threat_type}</span>
                </div>
                <div className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800">
                  <span className="text-slate-500 text-[10px] uppercase block">Confidence Score</span>
                  <span className="text-cyan-400 font-bold">{result.threat.confidence_score}%</span>
                </div>
                <div className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800">
                  <span className="text-slate-500 text-[10px] uppercase block">Geographic Origin</span>
                  <span className="text-slate-200 font-bold flex items-center gap-1">
                    <Globe className="w-3 h-3 text-slate-400" />
                    {result.threat.country || result.threat.country_code || 'Global'}
                  </span>
                </div>
              </div>

              {/* Ingestion Feed Sources */}
              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2">
                <span className="text-[10px] font-mono uppercase text-slate-500 block">Reported Feed Sources</span>
                <div className="flex flex-wrap gap-2">
                  {result.sources.map((src) => (
                    <span key={src} className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-700 text-cyan-300 text-xs font-mono font-semibold">
                      {src}
                    </span>
                  ))}
                </div>
              </div>

              {/* Description & Timestamps */}
              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2 text-xs font-sans">
                <span className="text-[10px] font-mono uppercase text-slate-500 block">Intelligence Summary</span>
                <p className="text-slate-300 leading-relaxed">{result.threat.description}</p>
                <div className="flex flex-col sm:flex-row sm:items-center justify-between text-slate-400 text-[11px] font-mono pt-2 border-t border-slate-800 gap-1">
                  <span>First Observed: {new Date(result.threat.first_seen).toLocaleString()}</span>
                  <span>Last Ingested: {new Date(result.threat.last_seen).toLocaleString()}</span>
                </div>
              </div>

              {/* Inspect Detail Button */}
              <div className="flex justify-end">
                <button
                  onClick={() => navigate(`/threats/${result.threat?.id}`)}
                  className="px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-extrabold text-xs shadow-lg shadow-cyan-500/20 transition-all flex items-center gap-2"
                >
                  View Full Intelligence Record
                  <ExternalLink className="w-3.5 h-3.5" />
                </button>
              </div>

            </div>
          ) : (
            /* NO MATCH FOUND DISPLAY */
            <div className="p-8 rounded-2xl bg-slate-900 border border-slate-800 text-center space-y-4 shadow-xl">
              <div className="w-12 h-12 rounded-2xl bg-slate-800 text-slate-400 flex items-center justify-center mx-auto">
                <Info className="w-6 h-6" />
              </div>
              
              <div className="space-y-1">
                <h3 className="text-lg font-bold text-white font-mono">
                  No match found in monitored feeds.
                </h3>
                <p className="text-xs text-slate-400 max-w-md mx-auto font-sans">
                  The queried indicator <strong className="text-cyan-400 font-mono">"{result.query}"</strong> does not exist in active AlienVault OTX, PhishTank, or ThreatView feed records.
                </p>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 max-w-md mx-auto text-left text-xs font-mono space-y-1 text-slate-400">
                <div className="flex justify-between">
                  <span>Cleaned Input:</span>
                  <span className="text-cyan-300">{result.cleaned_query}</span>
                </div>
                <div className="flex justify-between">
                  <span>Detected Format:</span>
                  <span className="text-white uppercase">{result.detected_type || 'Unknown'}</span>
                </div>
              </div>
            </div>
          )}

        </div>
      )}

    </div>
  );
};
