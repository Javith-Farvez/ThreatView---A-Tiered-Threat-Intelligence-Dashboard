import React, { useState, useEffect } from 'react';
import { RefreshCw, AlertTriangle, Database, Layers, ArrowRight } from 'lucide-react';
import { Link } from 'react-router-dom';
import { SOCLayout } from '../layouts/SOCLayout';
import { KPICards } from '../components/KPICards';
import { DashboardStatusBanner } from '../components/DashboardStatusBanner';
import { RecentSecurityActivitiesWidget } from '../components/RecentSecurityActivitiesWidget';
import { GlobalThreatMap } from '../components/GlobalThreatMap';
import { ThreatTrendChart } from '../components/ThreatTrendChart';
import { RecentIoCTable } from '../components/RecentIoCTable';
import {
  getDashboardSummary,
  getDashboardTrends,
  getDashboardCountries,
  getDashboardThreatTypes,
  getThreats,
} from '../services/api';
import {
  DashboardSummary,
  TrendsResponse,
  CountryThreatCount,
  ThreatTypeCount,
  ThreatPaginatedResponse,
} from '../types';

export const DashboardPage: React.FC = () => {
  // Telemetry States
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [trends, setTrends] = useState<TrendsResponse | null>(null);
  const [countries, setCountries] = useState<CountryThreatCount[]>([]);
  const [threatTypes, setThreatTypes] = useState<ThreatTypeCount[]>([]);
  const [threatsData, setThreatsData] = useState<ThreatPaginatedResponse | null>(null);

  // Filter & Page States
  const [daysPeriod, setDaysPeriod] = useState<number>(30);
  const [threatsPage, setThreatsPage] = useState<number>(1);
  const [search, setSearch] = useState<string>('');
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [indicatorTypeFilter, setIndicatorTypeFilter] = useState<string>('');

  // UI States (Loading, Error, Empty)
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const fetchDashboardMetrics = async () => {
    setLoading(true);
    setError(null);
    try {
      let trendRes: TrendsResponse | null = null;
      try {
        trendRes = await getDashboardTrends(daysPeriod);
      } catch (trendErr) {
        console.warn('Historical trend analytics restricted:', trendErr);
      }

      const [sumRes, countryRes, typesRes, threatRes] = await Promise.all([
        getDashboardSummary({
          severity: severityFilter || undefined,
          country_code: undefined,
        }).catch((err) => {
          console.error('Failed to load dashboard summary:', err);
          return null;
        }),
        getDashboardCountries().catch((err) => {
          console.error('Failed to load dashboard countries:', err);
          return [];
        }),
        getDashboardThreatTypes().catch((err) => {
          console.error('Failed to load threat categories:', err);
          return [];
        }),
        getThreats({
          page: threatsPage,
          page_size: 10,
          search: search.trim() || undefined,
          severity: severityFilter || undefined,
          indicator_type: indicatorTypeFilter || undefined,
        }).catch((err) => {
          console.error('Failed to load threats:', err);
          return null;
        }),
      ]);

      setSummary(sumRes);
      setTrends(trendRes);
      setCountries(countryRes);
      setThreatTypes(typesRes);
      setThreatsData(threatRes);
    } catch (err: any) {
      console.error('Failed to fetch threat intelligence:', err);
      setError('Unable to load threat intelligence.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDashboardMetrics();
  }, [daysPeriod, threatsPage, severityFilter, indicatorTypeFilter]);

  const handleSearchSubmit = () => {
    setThreatsPage(1);
    fetchDashboardMetrics();
  };

  return (
    <SOCLayout>
      <div className="space-y-6">
        
        {/* Top Header Controls */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div>
            <h1 className="text-2xl font-extrabold text-white tracking-tight">
              Threat Intelligence SOC Dashboard
            </h1>
            <p className="text-xs text-slate-400 mt-0.5 font-mono">
              Live automated telemetry & indicator correlation engine
            </p>
          </div>

          <button
            onClick={fetchDashboardMetrics}
            disabled={loading}
            className="flex items-center gap-2 px-3.5 py-1.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/20 text-xs font-bold transition-all shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh Telemetry
          </button>
        </div>

        {/* Global Loading Banner State */}
        {loading && !summary && (
          <div className="p-8 rounded-2xl bg-slate-900/80 border border-cyan-500/30 text-center font-mono text-xs text-cyan-400 animate-pulse">
            Loading threat intelligence...
          </div>
        )}

        {/* Global Error State */}
        {error && (
          <div className="p-4 rounded-xl bg-red-950/60 border border-red-800/80 text-red-300 text-xs flex items-center justify-between shadow-xl">
            <div className="flex items-center gap-3 font-mono">
              <AlertTriangle className="w-5 h-5 text-red-400 shrink-0" />
              <span>{error} Please check backend API server availability.</span>
            </div>
            <button
              onClick={fetchDashboardMetrics}
              className="px-3 py-1 rounded-lg bg-red-900 hover:bg-red-800 text-white font-bold text-xs transition-all"
            >
              Retry
            </button>
          </div>
        )}

        {/* Empty Real-Data State Banner when Database Has 0 Indicators */}
        {!loading && summary && summary.total_threats === 0 && (
          <div className="p-5 rounded-2xl bg-slate-900/90 border border-amber-800/50 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-xl">
            <div className="flex items-start gap-3">
              <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-400 shrink-0">
                <Database className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-white">No Threat Indicators Collected Yet</h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Real-data-only mode is active. Configure AlienVault OTX or PhishTank credentials and run a manual sync to ingest verified intelligence.
                </p>
              </div>
            </div>
            <Link
              to="/feed-health"
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 text-slate-950 font-bold text-xs shrink-0 transition-colors"
            >
              <span>Inspect &amp; Sync Feeds</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        )}

        {/* KPI Cards Grid */}
        <KPICards summary={summary} loading={loading} />

        {/* Feature 8: Telemetry Status Banner (Freshness, Feed Sync, Feed Health) */}
        <DashboardStatusBanner summary={summary} loading={loading} />

        {/* Actual Threat Categories Distribution */}
        <div className="p-5 rounded-2xl bg-slate-900/90 border border-slate-800 shadow-xl space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Layers className="w-4 h-4 text-cyan-400" />
                Actual Threat Categories
              </h3>
              <p className="text-[11px] text-slate-400 font-mono">
                Real indicator classification breakdown from ingested database records
              </p>
            </div>
            <span className="text-xs font-mono text-slate-400">
              {threatTypes.length} {threatTypes.length === 1 ? 'Category' : 'Categories'}
            </span>
          </div>

          {loading ? (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {Array.from({ length: 4 }).map((_, i) => (
                <div key={i} className="h-14 rounded-xl bg-slate-950 animate-pulse border border-slate-800" />
              ))}
            </div>
          ) : threatTypes.length === 0 ? (
            <div className="py-5 text-center text-xs font-mono text-slate-500 bg-slate-950/60 rounded-xl border border-slate-800/80">
              No threat categories recorded yet. Sync an active intelligence feed to populate category metrics.
            </div>
          ) : (
            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-3">
              {threatTypes.map((cat) => (
                <div
                  key={cat.threat_type}
                  className="p-3 rounded-xl bg-slate-950/80 border border-slate-800/90 space-y-1.5"
                >
                  <div className="flex items-center justify-between text-[11px] font-mono">
                    <span className="text-slate-300 font-bold truncate">{cat.threat_type}</span>
                    <span className="text-cyan-400 font-semibold">{cat.percentage ?? 0}%</span>
                  </div>
                  <div className="text-lg font-extrabold text-white">{cat.count.toLocaleString()}</div>
                  <div className="w-full h-1 bg-slate-800 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-cyan-500 rounded-full"
                      style={{ width: `${Math.min(100, Math.max(4, cat.percentage ?? 0))}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Analytics Section: Leaflet Map & Recharts Trend Chart */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <GlobalThreatMap countries={countries} loading={loading} />
          <ThreatTrendChart
            trendsData={trends}
            loading={loading}
            selectedPeriod={daysPeriod}
            onPeriodChange={(period) => {
              setDaysPeriod(period);
            }}
          />
        </div>

        {/* Feature 8: Recent Security Activities Stream */}
        <RecentSecurityActivitiesWidget
          activities={summary?.recent_security_activities}
          loading={loading}
        />

        {/* Recent IoC Interactive Table */}
        <RecentIoCTable
          data={threatsData}
          loading={loading}
          page={threatsPage}
          onPageChange={(p) => setThreatsPage(p)}
          search={search}
          onSearchChange={(s) => setSearch(s)}
          severity={severityFilter}
          onSeverityChange={(sev) => {
            setSeverityFilter(sev);
            setThreatsPage(1);
          }}
          indicatorType={indicatorTypeFilter}
          onIndicatorTypeChange={(type) => {
            setIndicatorTypeFilter(type);
            setThreatsPage(1);
          }}
          onRefresh={handleSearchSubmit}
        />

      </div>
    </SOCLayout>
  );
};
