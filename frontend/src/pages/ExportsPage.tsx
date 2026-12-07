import React, { useState } from 'react';
import { Download, FileSpreadsheet, Filter, RefreshCw } from 'lucide-react';
import { apiClient } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { ProUpgradeBanner } from '../components/ProUpgradeBanner';

export const ExportsPage: React.FC = () => {
  const { user } = useAuth();
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [threatTypeFilter, setThreatTypeFilter] = useState<string>('');
  const [rowLimit, setRowLimit] = useState<number>(1000);
  const [exporting, setExporting] = useState<boolean>(false);

  if (user?.plan === 'FREE' && user?.role !== 'ADMIN') {
    return (
      <div className="p-6 max-w-7xl mx-auto space-y-6">
        <div className="flex items-center space-x-3 border-b border-slate-800 pb-5">
          <div className="p-2 bg-cyan-500/10 border border-cyan-500/20 rounded-lg text-cyan-400">
            <Download className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Threat Intelligence Exports</h1>
            <p className="text-sm text-slate-400 mt-0.5">
              Export normalized threat indicators in CSV format for SIEM ingestion and security analytics.
            </p>
          </div>
        </div>

        <ProUpgradeBanner
          featureName="CSV Threat Exports"
          description="Standardized CSV threat intelligence exports and automated SIEM data ingestion are available on the Pro plan."
        />
      </div>
    );
  }

  const handleDownloadCsv = async () => {
    setExporting(true);
    try {
      const params: any = { limit: rowLimit };
      if (severityFilter) params.severity = severityFilter;
      if (threatTypeFilter) params.threat_type = threatTypeFilter;

      const response = await apiClient.get('/exports/threats.csv', {
        params,
        responseType: 'blob',
      });

      const url = window.URL.createObjectURL(new Blob([response.data], { type: 'text/csv' }));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', 'threatview_threats_export.csv');
      document.body.appendChild(link);
      link.click();
      link.remove();
    } catch (err) {
      console.error('CSV Export Error:', err);
      alert('Failed to export CSV file.');
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-cyan-500/10 border border-cyan-500/20 rounded-lg text-cyan-400">
              <Download className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Threat Intelligence Exports</h1>
              <p className="text-sm text-slate-400 mt-0.5">
                Export normalized threat indicators in CSV format for SIEM ingestion and security analytics.
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Main CSV Export Configuration Card */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-6 shadow-xl space-y-6">
        <div className="flex items-center justify-between border-b border-slate-800 pb-4">
          <div className="flex items-center space-x-3">
            <FileSpreadsheet className="w-6 h-6 text-emerald-400" />
            <div>
              <h2 className="text-lg font-bold text-slate-100">Threat IoC CSV Export</h2>
              <p className="text-xs text-slate-400">Standardized CSV output with risk scores, country data, and source mappings.</p>
            </div>
          </div>
          <span className="px-3 py-1 bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs font-semibold rounded-full">
            Ready for SIEM
          </span>
        </div>

        {/* Filters Grid */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5 flex items-center space-x-1">
              <Filter className="w-3.5 h-3.5 text-cyan-400" />
              <span>Severity Filter</span>
            </label>
            <select
              value={severityFilter}
              onChange={e => setSeverityFilter(e.target.value)}
              className="w-full px-3.5 py-2 bg-slate-950 border border-slate-700 rounded-lg text-slate-200 text-sm focus:outline-none focus:border-cyan-500"
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">Critical Only</option>
              <option value="HIGH">High Only</option>
              <option value="MEDIUM">Medium Only</option>
              <option value="LOW">Low Only</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5 flex items-center space-x-1">
              <Filter className="w-3.5 h-3.5 text-cyan-400" />
              <span>Threat Category</span>
            </label>
            <select
              value={threatTypeFilter}
              onChange={e => setThreatTypeFilter(e.target.value)}
              className="w-full px-3.5 py-2 bg-slate-950 border border-slate-700 rounded-lg text-slate-200 text-sm focus:outline-none focus:border-cyan-500"
            >
              <option value="">All Categories</option>
              <option value="PHISHING">Phishing</option>
              <option value="RANSOMWARE">Ransomware</option>
              <option value="MALWARE">Malware</option>
              <option value="BOTNET">Botnet</option>
              <option value="TROJAN">Trojan</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
              Row Export Limit
            </label>
            <select
              value={rowLimit}
              onChange={e => setRowLimit(Number(e.target.value))}
              className="w-full px-3.5 py-2 bg-slate-950 border border-slate-700 rounded-lg text-slate-200 text-sm focus:outline-none focus:border-cyan-500"
            >
              <option value={500}>500 Rows</option>
              <option value={1000}>1,000 Rows</option>
              <option value={5000}>5,000 Rows</option>
              <option value={10000}>10,000 Rows (Max)</option>
            </select>
          </div>
        </div>

        {/* Output Columns Preview */}
        <div className="bg-slate-950/60 border border-slate-850 p-4 rounded-xl space-y-2">
          <p className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Included CSV Header Columns:</p>
          <div className="flex flex-wrap gap-2 text-xs font-mono text-cyan-300">
            {[
              'indicator',
              'indicator_type',
              'threat_type',
              'severity',
              'risk_score',
              'confidence_score',
              'country',
              'source',
              'first_seen',
              'last_seen'
            ].map(col => (
              <span key={col} className="px-2.5 py-1 bg-slate-900 border border-slate-800 rounded">
                {col}
              </span>
            ))}
          </div>
        </div>

        {/* Submit Action */}
        <div className="flex items-center justify-between pt-2">
          <p className="text-xs text-slate-400">
            Authorization hook active: Available for PRO and ADMIN subscription plans.
          </p>

          <button
            onClick={handleDownloadCsv}
            disabled={exporting}
            className="flex items-center space-x-2 px-6 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-sm font-semibold shadow-lg shadow-emerald-950/40 transition"
          >
            {exporting ? (
              <RefreshCw className="w-4 h-4 animate-spin text-white" />
            ) : (
              <Download className="w-4 h-4" />
            )}
            <span>{exporting ? 'Generating CSV...' : 'Download CSV Export'}</span>
          </button>
        </div>
      </div>
    </div>
  );
};
