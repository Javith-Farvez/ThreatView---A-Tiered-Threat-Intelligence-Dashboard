import React, { useEffect, useState } from 'react';
import { 
  FileText, 
  Download, 
  Eye, 
  Calendar, 
  ShieldAlert, 
  RefreshCw, 
  X
} from 'lucide-react';
import { apiClient } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { ProUpgradeBanner } from '../components/ProUpgradeBanner';

interface ReportData {
  report_title: string;
  generated_at: string;
  reporting_period: string;
  total_threats: number;
  period_threats: number;
  critical_threats: number;
  high_threats: number;
  severity_distribution: Record<string, number>;
  ransomware_pct_change: number;
  phishing_pct_change: number;
  top_country: string;
  executive_summary: string;
  country_distribution: Array<{ country: string; count: number }>;
  top_threat_types: Array<{ threat_type: string; count: number }>;
  critical_iocs: Array<{
    id: number;
    indicator: string;
    indicator_type: string;
    threat_type: string;
    severity: string;
    risk_score: number;
    country: string;
  }>;
  recommendations: string[];
}

export const ReportsPage: React.FC = () => {
  const { user } = useAuth();
  const [reportData, setReportData] = useState<ReportData | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [downloading, setDownloading] = useState<boolean>(false);
  const [isPreviewOpen, setIsPreviewOpen] = useState<boolean>(false);

  const isProOrAdmin = user?.plan === 'PRO' || user?.role === 'ADMIN';

  const fetchReportSummary = async () => {
    if (!isProOrAdmin) return;
    setLoading(true);
    try {
      const response = await apiClient.get<ReportData>('/reports/weekly');
      setReportData(response.data);
    } catch (err) {
      console.error('Failed to load report summary data', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (isProOrAdmin) {
      fetchReportSummary();
    } else {
      setLoading(false);
    }
  }, [isProOrAdmin]);

  if (user?.plan === 'FREE' && user?.role !== 'ADMIN') {
    return (
      <div className="p-6 max-w-7xl mx-auto space-y-6">
        <div className="flex items-center space-x-3 border-b border-slate-800 pb-5">
          <div className="p-2 bg-cyan-500/10 border border-cyan-500/20 rounded-lg text-cyan-400">
            <FileText className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Executive Threat Reports</h1>
            <p className="text-sm text-slate-400 mt-0.5">
              Generate and export publication-ready PDF intelligence landscape reports.
            </p>
          </div>
        </div>

        <ProUpgradeBanner
          featureName="Executive PDF Reports"
          description="Executive PDF threat landscape reports, weekly briefings, and automated summaries are available on the Pro plan."
        />
      </div>
    );
  }

  const handleDownloadPdf = async () => {
    setDownloading(true);
    try {
      const response = await apiClient.get('/reports/weekly/pdf', {
        responseType: 'blob',
      });
      const url = window.URL.createObjectURL(new Blob([response.data], { type: 'application/pdf' }));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', 'threatview-weekly-report.pdf');
      document.body.appendChild(link);
      link.click();
      link.remove();
    } catch (err) {
      console.error('PDF Download Error:', err);
      alert('Failed to generate and download PDF report.');
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-cyan-500/10 border border-cyan-500/20 rounded-lg text-cyan-400">
              <FileText className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Executive Threat Reports</h1>
              <p className="text-sm text-slate-400 mt-0.5">
                Generate and export publication-ready PDF intelligence landscape reports.
              </p>
            </div>
          </div>
        </div>

        <button
          onClick={fetchReportSummary}
          disabled={loading}
          className="flex items-center space-x-2 px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-sm border border-slate-700 transition self-start md:self-auto"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
          <span>Refresh Metrics</span>
        </button>
      </div>

      {/* Primary Report Card: Weekly Threat Landscape */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-6 shadow-xl relative overflow-hidden">
        <div className="absolute top-0 right-0 w-64 h-64 bg-cyan-500/5 rounded-full blur-3xl pointer-events-none"></div>

        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-3 max-w-2xl">
            <div className="flex items-center space-x-2">
              <span className="px-2.5 py-1 bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 text-xs font-semibold rounded-full uppercase tracking-wider">
                Official Report Package
              </span>
              <span className="text-xs text-slate-400 flex items-center space-x-1 font-mono">
                <Calendar className="w-3.5 h-3.5 text-slate-500" />
                <span>Period: {reportData?.reporting_period || 'Last 7 Days'}</span>
              </span>
            </div>

            <h2 className="text-2xl font-extrabold text-slate-100">Weekly Threat Landscape</h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Comprehensive 7-day executive briefing synthesizing active threat indicators, severity distributions, regional breakdowns, and prioritized security remediation recommendations.
            </p>

            {/* Quick Metrics */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2">
              <div className="p-3 bg-slate-950/60 border border-slate-800 rounded-xl">
                <p className="text-[11px] text-slate-400 font-medium uppercase">Total Threats</p>
                <p className="text-xl font-bold text-slate-100 mt-0.5">{reportData?.total_threats ?? '—'}</p>
              </div>

              <div className="p-3 bg-slate-950/60 border border-slate-800 rounded-xl">
                <p className="text-[11px] text-slate-400 font-medium uppercase">Period Threats</p>
                <p className="text-xl font-bold text-cyan-400 mt-0.5">{reportData?.period_threats ?? '—'}</p>
              </div>

              <div className="p-3 bg-slate-950/60 border border-slate-800 rounded-xl">
                <p className="text-[11px] text-slate-400 font-medium uppercase">Critical Count</p>
                <p className="text-xl font-bold text-rose-400 mt-0.5">{reportData?.critical_threats ?? '—'}</p>
              </div>

              <div className="p-3 bg-slate-950/60 border border-slate-800 rounded-xl">
                <p className="text-[11px] text-slate-400 font-medium uppercase">High Severity</p>
                <p className="text-xl font-bold text-orange-400 mt-0.5">{reportData?.high_threats ?? '—'}</p>
              </div>
            </div>
          </div>

          {/* Action Buttons */}
          <div className="flex flex-col sm:flex-row lg:flex-col gap-3 justify-center">
            <button
              onClick={() => setIsPreviewOpen(true)}
              className="flex items-center justify-center space-x-2 px-5 py-2.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-xl text-sm font-medium transition shadow-sm"
            >
              <Eye className="w-4 h-4 text-cyan-400" />
              <span>Preview Report</span>
            </button>

            <button
              onClick={handleDownloadPdf}
              disabled={downloading}
              className="flex items-center justify-center space-x-2 px-5 py-2.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-xl text-sm font-medium transition shadow-lg shadow-cyan-950/50"
            >
              {downloading ? (
                <RefreshCw className="w-4 h-4 animate-spin text-white" />
              ) : (
                <Download className="w-4 h-4" />
              )}
              <span>{downloading ? 'Generating PDF...' : 'Generate PDF'}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Dynamic Executive Summary Highlight */}
      {reportData && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-2">
          <h3 className="text-xs font-semibold text-cyan-400 uppercase tracking-wider flex items-center space-x-2">
            <ShieldAlert className="w-4 h-4" />
            <span>Executive Briefing Summary</span>
          </h3>
          <p className="text-sm text-slate-200 leading-relaxed font-sans italic bg-slate-950/50 p-4 rounded-lg border border-slate-850">
            "{reportData.executive_summary}"
          </p>
        </div>
      )}

      {/* Interactive Report Preview Modal */}
      {isPreviewOpen && reportData && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-xs p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-3xl w-full max-h-[85vh] overflow-y-auto p-6 shadow-2xl space-y-6">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div>
                <h3 className="text-xl font-bold text-slate-100">{reportData.report_title}</h3>
                <p className="text-xs text-slate-400 font-mono">Period: {reportData.reporting_period}</p>
              </div>
              <button
                onClick={() => setIsPreviewOpen(false)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-6 h-6" />
              </button>
            </div>

            {/* Modal Body Section */}
            <div className="space-y-5 text-sm text-slate-300">
              {/* Executive Summary */}
              <div>
                <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">1. Executive Summary</h4>
                <div className="p-4 bg-cyan-950/30 border border-cyan-800/40 rounded-xl text-slate-200 italic leading-relaxed">
                  "{reportData.executive_summary}"
                </div>
              </div>

              {/* Metrics Grid */}
              <div>
                <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">2. Threat Distribution</h4>
                <div className="grid grid-cols-4 gap-2 text-center">
                  <div className="p-2.5 bg-slate-950 border border-slate-800 rounded-lg">
                    <span className="text-xs text-slate-400 block">Critical</span>
                    <span className="text-base font-bold text-rose-400">{reportData.critical_threats}</span>
                  </div>
                  <div className="p-2.5 bg-slate-950 border border-slate-800 rounded-lg">
                    <span className="text-xs text-slate-400 block">High</span>
                    <span className="text-base font-bold text-orange-400">{reportData.high_threats}</span>
                  </div>
                  <div className="p-2.5 bg-slate-950 border border-slate-800 rounded-lg">
                    <span className="text-xs text-slate-400 block">Ransomware %</span>
                    <span className="text-base font-bold text-cyan-400">{reportData.ransomware_pct_change}%</span>
                  </div>
                  <div className="p-2.5 bg-slate-950 border border-slate-800 rounded-lg">
                    <span className="text-xs text-slate-400 block">Phishing %</span>
                    <span className="text-base font-bold text-emerald-400">{reportData.phishing_pct_change}%</span>
                  </div>
                </div>
              </div>

              {/* Critical IoCs Table Preview */}
              <div>
                <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">3. Top Critical IoC Sample</h4>
                <div className="overflow-x-auto border border-slate-800 rounded-lg">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="p-2.5">Indicator</th>
                        <th className="p-2.5">Type</th>
                        <th className="p-2.5">Category</th>
                        <th className="p-2.5 text-right">Risk Score</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60 font-mono">
                      {reportData.critical_iocs.slice(0, 5).map(ioc => (
                        <tr key={ioc.id} className="hover:bg-slate-800/40">
                          <td className="p-2.5 text-cyan-300 font-bold">{ioc.indicator}</td>
                          <td className="p-2.5 uppercase text-slate-400">{ioc.indicator_type}</td>
                          <td className="p-2.5 text-slate-300">{ioc.threat_type}</td>
                          <td className="p-2.5 text-right text-rose-400 font-bold">{ioc.risk_score}/100</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Action Recommendations */}
              <div>
                <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">4. Recommendations</h4>
                <ul className="space-y-1.5 text-xs text-slate-300 bg-slate-950 p-3.5 rounded-lg border border-slate-800">
                  {reportData.recommendations.map((rec, idx) => (
                    <li key={idx} className="flex items-start space-x-2">
                      <span className="text-cyan-400 font-bold">&bull;</span>
                      <span>{rec}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            {/* Modal Footer */}
            <div className="flex items-center justify-between pt-4 border-t border-slate-800">
              <button
                onClick={() => setIsPreviewOpen(false)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-medium"
              >
                Close Preview
              </button>
              <button
                onClick={handleDownloadPdf}
                disabled={downloading}
                className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium flex items-center space-x-1.5"
              >
                <Download className="w-4 h-4" />
                <span>Download PDF File</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
