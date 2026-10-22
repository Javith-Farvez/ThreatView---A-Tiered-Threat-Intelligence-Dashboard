import React, { useState, useEffect } from 'react';
import { RefreshCw, AlertTriangle } from 'lucide-react';
import { SOCLayout } from '../layouts/SOCLayout';
import { KPICards } from '../components/KPICards';
import { GlobalThreatMap } from '../components/GlobalThreatMap';
import { ThreatTrendChart } from '../components/ThreatTrendChart';
import { RecentIoCTable } from '../components/RecentIoCTable';
import {
  getDashboardSummary,
  getDashboardTrends,
  getDashboardCountries,
  getThreats,
} from '../services/api';
import {
  DashboardSummary,
  TrendsResponse,
  CountryThreatCount,
  ThreatPaginatedResponse,
} from '../types';

export const DashboardPage: React.FC = () => {
  // Telemetry States
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [trends, setTrends] = useState<TrendsResponse | null>(null);
  const [countries, setCountries] = useState<CountryThreatCount[]>([]);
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

      const [sumRes, countryRes, threatRes] = await Promise.all([
        getDashboardSummary({
          severity: severityFilter || undefined,
          country_code: undefined,
        }),
        getDashboardCountries(),
        getThreats({
          page: threatsPage,
          page_size: 10,
          search: search.trim() || undefined,
          severity: severityFilter || undefined,
          indicator_type: indicatorTypeFilter || undefined,
        }),
      ]);

      setSummary(sumRes);
      setTrends(trendRes);
      setCountries(countryRes);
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

        {/* KPI Cards Grid */}
        <KPICards summary={summary} loading={loading} />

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
