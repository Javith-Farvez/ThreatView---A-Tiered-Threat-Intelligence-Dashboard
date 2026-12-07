import React, { useState, useEffect } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import {
  ShieldAlert,
  ArrowLeft,
  Copy,
  Check,
  Globe,
  Clock,
  Radio,
  AlertOctagon,
  ExternalLink,
  Info,
  Zap,
  Layers
} from 'lucide-react';
import { getThreatById } from '../services/api';
import { ThreatDetailResponse } from '../types';
import { IoCRelationshipGraph } from '../components/IoCRelationshipGraph';

export const ThreatDetailPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [data, setData] = useState<ThreatDetailResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState<boolean>(false);

  useEffect(() => {
    if (!id) return;
    const fetchThreatDetail = async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await getThreatById(Number(id));
        setData(res);
      } catch (err: any) {
        console.error('Failed to load threat detail:', err);
        setError(`Threat intelligence record #${id} not found in database.`);
      } finally {
        setLoading(false);
      }
    };
    fetchThreatDetail();
  }, [id]);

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

  const getRecommendationStyle = (sev: string) => {
    switch (sev.toUpperCase()) {
      case 'CRITICAL':
        return 'bg-red-950/70 border-red-800 text-red-300';
      case 'HIGH':
        return 'bg-amber-950/70 border-amber-800 text-amber-300';
      case 'MEDIUM':
        return 'bg-yellow-950/70 border-yellow-800 text-yellow-300';
      default:
        return 'bg-blue-950/70 border-blue-800 text-blue-300';
    }
  };

  return (
    <div className="max-w-5xl mx-auto space-y-8 py-4">
      
      {/* Navigation Back Header */}
      <div className="flex items-center justify-between border-b border-slate-800/80 pb-4">
        <button
          onClick={() => navigate(-1)}
          className="flex items-center gap-2 text-xs font-mono text-cyan-400 hover:text-cyan-300 transition-colors"
        >
          <ArrowLeft className="w-4 h-4" /> Back to Investigations
        </button>

        <span className="text-xs font-mono text-slate-400">
          Threat Record #{id}
        </span>
      </div>

      {/* Loading State */}
      {loading && (
        <div className="p-12 rounded-2xl bg-slate-900 border border-cyan-500/30 text-center font-mono text-xs text-cyan-400 animate-pulse space-y-3">
          <div className="w-8 h-8 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin mx-auto"></div>
          <p>Loading complete ThreatView intelligence payload and timeline...</p>
        </div>
      )}

      {/* Error State */}
      {error && (
        <div className="p-8 rounded-2xl bg-red-950/60 border border-red-800 text-center space-y-4 shadow-2xl">
          <AlertOctagon className="w-10 h-10 text-red-400 mx-auto" />
          <div className="space-y-1">
            <h3 className="text-lg font-bold text-white font-mono">{error}</h3>
            <p className="text-xs text-slate-400 font-sans max-w-md mx-auto">
              The requested indicator ID does not exist or was purged from active feed indices.
            </p>
          </div>
          <button
            onClick={() => navigate('/search')}
            className="px-5 py-2.5 rounded-xl bg-slate-900 border border-slate-700 text-white font-bold text-xs hover:bg-slate-800 transition-all"
          >
            Return to Search Engine
          </button>
        </div>
      )}

      {/* Full Threat Record Display */}
      {data && !loading && (
        <div className="space-y-8">
          
          {/* 1. Primary Header Card */}
          <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 shadow-2xl space-y-6">
            
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
              <div>
                <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 mb-1">
                  <ShieldAlert className="w-4 h-4" />
                  <span>ThreatView Threat Intelligence Profile</span>
                </div>
                <h1 className="text-2xl font-extrabold text-white font-mono flex items-center gap-3">
                  {data.threat.indicator}
                </h1>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {getSeverityBadge(data.threatview_risk_score.severity)}
                <span className="px-3 py-1 rounded-lg text-xs font-mono font-bold bg-cyan-950 text-cyan-300 border border-cyan-800 shadow-md">
                  RISK SCORE: {data.threatview_risk_score.score}/100
                </span>
              </div>
            </div>

            {/* Defanged Copy Pill */}
            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between font-mono">
              <div>
                <span className="text-[10px] text-slate-500 uppercase block">Defanged Indicator Value</span>
                <span className="text-cyan-300 font-bold text-lg">{data.threat.indicator}</span>
              </div>
              <button
                onClick={() => handleCopy(data.threat.indicator)}
                className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/20 text-xs font-bold transition-all"
              >
                {copied ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                {copied ? 'Copied' : 'Copy Defanged'}
              </button>
            </div>

            {/* Core Metrics Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs font-mono">
              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800">
                <span className="text-slate-500 text-[10px] uppercase block">Indicator Type</span>
                <span className="text-white font-bold uppercase text-sm">{data.threat.indicator_type}</span>
              </div>
              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800">
                <span className="text-slate-500 text-[10px] uppercase block">Threat Category</span>
                <span className="text-amber-400 font-bold text-sm">{data.threat.threat_type}</span>
              </div>
              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800">
                <span className="text-slate-500 text-[10px] uppercase block">Feed Confidence</span>
                <span className="text-cyan-400 font-bold text-sm">{data.threat.confidence_score}%</span>
              </div>
              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800">
                <span className="text-slate-500 text-[10px] uppercase block">Geographic Origin</span>
                <span className="text-slate-200 font-bold text-sm flex items-center gap-1">
                  <Globe className="w-3.5 h-3.5 text-slate-400" />
                  {data.threat.country || data.threat.country_code || 'Global'}
                </span>
              </div>
            </div>

            {/* Mapped Feed Sources */}
            <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2">
              <span className="text-[10px] font-mono uppercase text-slate-500 block">Reporting Intelligence Feeds</span>
              <div className="flex flex-wrap gap-2">
                {data.sources.map((src) => (
                  <span key={src} className="px-3 py-1 rounded-lg bg-slate-900 border border-slate-700 text-cyan-300 text-xs font-mono font-bold flex items-center gap-1.5">
                    <Radio className="w-3 h-3 text-cyan-400" />
                    {src}
                  </span>
                ))}
              </div>
            </div>

            {/* Description Payload */}
            {data.threat.description && (
              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2 text-xs font-sans">
                <span className="text-[10px] font-mono uppercase text-slate-500 block">Intelligence Payload Context</span>
                <p className="text-slate-300 leading-relaxed font-mono">{data.threat.description}</p>
              </div>
            )}

          </div>

          {/* 2. ThreatView Risk Score Transparent Model & Recommendation */}
          <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 shadow-2xl space-y-6">
            
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
              <div>
                <span className="text-[10px] font-mono text-cyan-400 uppercase font-bold block">
                  Scoring Telemetry
                </span>
                <h3 className="text-lg font-bold text-white flex items-center gap-2 mt-0.5">
                  <Zap className="w-5 h-5 text-amber-400" />
                  ThreatView Risk Score
                </h3>
              </div>

              <div className="text-right">
                <span className="text-2xl font-extrabold text-cyan-300 font-mono">
                  {data.threatview_risk_score.score} <span className="text-xs text-slate-500 font-normal">/ 100</span>
                </span>
                <span className="block text-[10px] font-mono text-slate-400">
                  Rating: <strong className="text-cyan-400">{data.threatview_risk_score.severity}</strong>
                </span>
              </div>
            </div>

            {/* Transparent Scoring Model Disclaimer Notice */}
            <div className="p-3.5 rounded-xl bg-cyan-950/40 border border-cyan-500/30 text-xs text-cyan-200 font-mono flex items-start gap-2.5">
              <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
              <div>
                <strong className="block font-bold">Transparent Rule-Based Model</strong>
                {data.threatview_risk_score.disclaimer}
              </div>
            </div>

            {/* Score Breakdown Cards */}
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs font-mono">
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-center">
                <span className="text-slate-500 text-[10px] block">Multiple Feeds</span>
                <span className="text-cyan-300 font-bold text-sm">+{data.threatview_risk_score.breakdown.multiple_sources} pts</span>
              </div>
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-center">
                <span className="text-slate-500 text-[10px] block">Recent Activity</span>
                <span className="text-cyan-300 font-bold text-sm">+{data.threatview_risk_score.breakdown.recent_activity} pts</span>
              </div>
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-center">
                <span className="text-slate-500 text-[10px] block">Known Malware</span>
                <span className="text-cyan-300 font-bold text-sm">+{data.threatview_risk_score.breakdown.known_malware} pts</span>
              </div>
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-center">
                <span className="text-slate-500 text-[10px] block">Known Phishing</span>
                <span className="text-cyan-300 font-bold text-sm">+{data.threatview_risk_score.breakdown.known_phishing} pts</span>
              </div>
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-center">
                <span className="text-slate-500 text-[10px] block">High Confidence</span>
                <span className="text-cyan-300 font-bold text-sm">+{data.threatview_risk_score.breakdown.high_confidence} pts</span>
              </div>
            </div>

            {/* Actionable Rule-Based Recommendation Banner */}
            <div className={`p-4 rounded-xl border ${getRecommendationStyle(data.threatview_risk_score.severity)} shadow-lg space-y-1`}>
              <span className="text-[10px] font-mono uppercase font-bold tracking-wider block opacity-80">
                Actionable Recommendation ({data.threatview_risk_score.severity})
              </span>
              <p className="text-sm font-bold font-sans">{data.recommendation}</p>
            </div>

          </div>

          {/* 3. Visual Timeline Component */}
          <div className="p-6 rounded-2xl bg-[#141820] border border-zinc-800/90 shadow-xl space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <span className="text-[10px] font-mono text-amber-400/90 uppercase font-bold block">
                  Chronological Database Evidence
                </span>
                <h3 className="text-lg font-semibold text-zinc-100 flex items-center gap-2 mt-0.5">
                  <Clock className="w-5 h-5 text-amber-400" />
                  Threat Investigation Timeline
                </h3>
              </div>
              <span className="text-[11px] font-mono text-zinc-400">
                {data.timeline.length} recorded event{data.timeline.length === 1 ? '' : 's'} (chronological)
              </span>
            </div>

            {data.timeline.length === 0 ? (
              <div className="p-6 rounded-xl bg-zinc-950/60 border border-zinc-800 text-center text-xs font-mono text-zinc-500">
                No timeline events recorded in the database for this indicator.
              </div>
            ) : (
              <div className="relative pl-7 space-y-5 border-l-2 border-zinc-800 ml-2.5">
                {data.timeline.map((evt, idx) => {
                  const dotColor =
                    evt.event_type === 'SEVERITY_CHANGED'
                      ? 'border-rose-400 group-hover:bg-rose-400'
                      : evt.event_type === 'ALERT_TRIGGERED' || evt.event_type === 'INVESTIGATION_EVENT'
                      ? 'border-amber-400 group-hover:bg-amber-400'
                      : evt.event_type === 'FIRST_DETECTED' || evt.event_type === 'LAST_OBSERVED'
                      ? 'border-emerald-400 group-hover:bg-emerald-400'
                      : 'border-zinc-400 group-hover:bg-zinc-400';

                  const titleColor =
                    evt.event_type === 'SEVERITY_CHANGED'
                      ? 'text-rose-300'
                      : evt.event_type === 'ALERT_TRIGGERED' || evt.event_type === 'INVESTIGATION_EVENT'
                      ? 'text-amber-300'
                      : evt.event_type === 'FIRST_DETECTED' || evt.event_type === 'LAST_OBSERVED'
                      ? 'text-emerald-300'
                      : 'text-zinc-200';

                  return (
                    <div key={`${evt.event_type}-${idx}`} className="relative group">
                      {/* Timeline Dot */}
                      <div
                        className={`absolute -left-[35px] top-1.5 w-3.5 h-3.5 rounded-full bg-[#0d1117] border-2 transition-colors ${dotColor}`}
                      />

                      <div className="p-4 rounded-xl bg-[#0e1218] border border-zinc-800/80 space-y-2">
                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 text-xs font-mono">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className={`font-semibold ${titleColor}`}>{evt.title}</span>
                            {evt.source_name && (
                              <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-700/80 text-[10px] text-zinc-300">
                                {evt.source_name}
                              </span>
                            )}
                            {evt.old_severity && evt.new_severity && (
                              <span className="px-2 py-0.5 rounded bg-rose-950/60 border border-rose-800/70 text-[10px] text-rose-300">
                                {evt.old_severity} → {evt.new_severity}
                              </span>
                            )}
                          </div>
                          <span className="text-zinc-400 text-[11px] whitespace-nowrap">
                            {new Date(evt.timestamp).toLocaleString()}
                          </span>
                        </div>
                        <p className="text-xs text-zinc-300 font-sans leading-relaxed">{evt.description}</p>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* 4. Interactive IoC Relationship Graph */}
          <IoCRelationshipGraph threatId={Number(id)} />

          {/* 5. Related Intelligence Section */}
          <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 shadow-2xl space-y-6">
            <div>
              <span className="text-[10px] font-mono text-cyan-400 uppercase font-bold block">
                Database Correlation (No Invented Relationships)
              </span>
              <h3 className="text-lg font-bold text-white flex items-center gap-2 mt-0.5">
                <Layers className="w-5 h-5 text-cyan-400" />
                Related Intelligence
              </h3>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              
              {/* Related by Threat Category */}
              <div className="space-y-3">
                <span className="text-xs font-mono text-slate-400 font-bold block border-b border-slate-800 pb-2">
                  Same Category ({data.threat.threat_type})
                </span>
                {data.related_intelligence.same_threat_type.length > 0 ? (
                  <div className="space-y-2">
                    {data.related_intelligence.same_threat_type.map((rel) => (
                      <Link
                        key={rel.id}
                        to={`/threats/${rel.id}`}
                        className="p-3 rounded-xl bg-slate-950 border border-slate-800 hover:border-cyan-500/50 flex items-center justify-between transition-all group"
                      >
                        <div>
                          <span className="font-mono text-xs text-cyan-300 font-bold group-hover:text-cyan-200 block truncate max-w-[200px]">
                            {rel.indicator}
                          </span>
                          <span className="text-[10px] text-slate-500 font-mono">
                            {rel.indicator_type} | Risk {rel.risk_score}
                          </span>
                        </div>
                        <ExternalLink className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400" />
                      </Link>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-500 font-mono py-4">No other indicators found in this category.</p>
                )}
              </div>

              {/* Related by Country Origin */}
              <div className="space-y-3">
                <span className="text-xs font-mono text-slate-400 font-bold block border-b border-slate-800 pb-2">
                  Same Origin Country ({data.threat.country_code || data.threat.country || 'Global'})
                </span>
                {data.related_intelligence.same_country.length > 0 ? (
                  <div className="space-y-2">
                    {data.related_intelligence.same_country.map((rel) => (
                      <Link
                        key={rel.id}
                        to={`/threats/${rel.id}`}
                        className="p-3 rounded-xl bg-slate-950 border border-slate-800 hover:border-cyan-500/50 flex items-center justify-between transition-all group"
                      >
                        <div>
                          <span className="font-mono text-xs text-cyan-300 font-bold group-hover:text-cyan-200 block truncate max-w-[200px]">
                            {rel.indicator}
                          </span>
                          <span className="text-[10px] text-slate-500 font-mono">
                            {rel.threat_type} | Severity {rel.severity}
                          </span>
                        </div>
                        <ExternalLink className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400" />
                      </Link>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-500 font-mono py-4">No other indicators found from this origin.</p>
                )}
              </div>

            </div>
          </div>

        </div>
      )}

    </div>
  );
};
