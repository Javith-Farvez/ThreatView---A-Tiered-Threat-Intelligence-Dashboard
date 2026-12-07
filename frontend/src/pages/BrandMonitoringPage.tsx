import React, { useEffect, useState } from 'react';
import { 
  ShieldAlert, 
  Globe, 
  Plus, 
  Trash2, 
  CheckCircle2, 
  XCircle, 
  AlertTriangle, 
  Eye, 
  RefreshCw
} from 'lucide-react';
import { Brand, AlertItem } from '../types';
import { getUserBrands, createBrand, updateBrand, deleteBrand, getUserAlerts } from '../services/api';
import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { ProUpgradeBanner } from '../components/ProUpgradeBanner';

export const BrandMonitoringPage: React.FC = () => {
  const { user } = useAuth();
  const [brands, setBrands] = useState<Brand[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [loading, setLoading] = useState<boolean>(true);

  // Form Modal State
  const [isModalOpen, setIsModalOpen] = useState<boolean>(false);
  const [brandName, setBrandName] = useState<string>('');
  const [officialDomain, setOfficialDomain] = useState<string>('');
  const [submitting, setSubmitting] = useState<boolean>(false);

  const isProOrAdmin = user?.plan === 'PRO' || user?.role === 'ADMIN';

  const fetchData = async () => {
    if (!isProOrAdmin) return;
    setLoading(true);
    try {
      const [brandData, alertData] = await Promise.all([
        getUserBrands(),
        getUserAlerts({ limit: 100 })
      ]);
      setBrands(brandData);
      // Filter alerts for BRAND_IMPERSONATION
      const brandAlerts = alertData.items.filter(a => a.alert_type === 'BRAND_IMPERSONATION');
      setAlerts(brandAlerts);
    } catch (err: any) {
      console.error('Failed to load brand monitoring data:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (isProOrAdmin) {
      fetchData();
    } else {
      setLoading(false);
    }
  }, [isProOrAdmin]);

  if (user?.plan === 'FREE' && user?.role !== 'ADMIN') {
    return (
      <div className="p-6 max-w-7xl mx-auto space-y-6">
        <div className="flex items-center space-x-3 border-b border-slate-800 pb-5">
          <div className="p-2 bg-rose-500/10 border border-rose-500/20 rounded-lg text-rose-400">
            <ShieldAlert className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Brand Protection & Monitoring</h1>
            <p className="text-sm text-slate-400 mt-0.5">
              Detect phishing domains, lookalikes, and typosquatting impersonating your registered assets.
            </p>
          </div>
        </div>

        <ProUpgradeBanner
          featureName="Brand Monitoring & Protection"
          description="Brand monitoring, phishing lookalike domain detection, and typosquatting alerts are available on the Pro plan."
        />
      </div>
    );
  }

  const handleAddBrand = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!brandName.trim() || !officialDomain.trim()) return;

    setSubmitting(true);
    try {
      await createBrand({
        brand_name: brandName.trim(),
        domain: officialDomain.trim(),
        enabled: true
      });
      setBrandName('');
      setOfficialDomain('');
      setIsModalOpen(false);
      await fetchData();
    } catch (err: any) {
      alert(err?.response?.data?.detail || 'Failed to register brand');
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleEnabled = async (brand: Brand) => {
    try {
      await updateBrand(brand.id, { enabled: !brand.enabled });
      setBrands(prev => prev.map(b => b.id === brand.id ? { ...b, enabled: !b.enabled } : b));
    } catch (err: any) {
      alert(err?.response?.data?.detail || 'Failed to update brand status');
    }
  };

  const handleDeleteBrand = async (brandId: number, name: string) => {
    if (!confirm(`Are you sure you want to remove monitoring for "${name}"?`)) return;

    try {
      await deleteBrand(brandId);
      setBrands(prev => prev.filter(b => b.id !== brandId));
    } catch (err: any) {
      alert(err?.response?.data?.detail || 'Failed to remove brand');
    }
  };

  const activeCount = brands.filter(b => b.enabled).length;

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-rose-500/10 border border-rose-500/20 rounded-lg text-rose-400">
              <ShieldAlert className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Brand Protection & Monitoring</h1>
              <p className="text-sm text-slate-400 mt-0.5">
                Detect phishing domains, lookalikes, and typosquatting impersonating your registered assets.
              </p>
            </div>
          </div>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={fetchData}
            disabled={loading}
            className="flex items-center space-x-2 px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-sm border border-slate-700 transition"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            onClick={() => setIsModalOpen(true)}
            className="flex items-center space-x-2 px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-sm font-medium shadow-lg shadow-cyan-950/40 transition"
          >
            <Plus className="w-4 h-4" />
            <span>Add Monitored Brand</span>
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-xl">
          <p className="text-xs text-slate-400 font-medium uppercase tracking-wider">Registered Brands</p>
          <div className="flex items-baseline justify-between mt-2">
            <span className="text-3xl font-extrabold text-slate-100">{brands.length}</span>
            <Globe className="w-5 h-5 text-cyan-400 opacity-80" />
          </div>
          <p className="text-xs text-slate-500 mt-1">Official domains tracked</p>
        </div>

        <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-xl">
          <p className="text-xs text-slate-400 font-medium uppercase tracking-wider">Active Monitoring</p>
          <div className="flex items-baseline justify-between mt-2">
            <span className="text-3xl font-extrabold text-emerald-400">{activeCount}</span>
            <CheckCircle2 className="w-5 h-5 text-emerald-400 opacity-80" />
          </div>
          <p className="text-xs text-slate-500 mt-1">{brands.length - activeCount} paused</p>
        </div>

        <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-xl">
          <p className="text-xs text-slate-400 font-medium uppercase tracking-wider">Impersonation Detections</p>
          <div className="flex items-baseline justify-between mt-2">
            <span className="text-3xl font-extrabold text-rose-400">{alerts.length}</span>
            <AlertTriangle className="w-5 h-5 text-rose-400 opacity-80" />
          </div>
          <p className="text-xs text-slate-500 mt-1">Potential lookalike threats</p>
        </div>

        <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-xl">
          <p className="text-xs text-slate-400 font-medium uppercase tracking-wider">Detection Status</p>
          <div className="flex items-center space-x-2 mt-2">
            <span className="relative flex h-3 w-3">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-3 w-3 bg-emerald-500"></span>
            </span>
            <span className="text-lg font-bold text-slate-200">Active Pipeline</span>
          </div>
          <p className="text-xs text-slate-500 mt-1">Scanning ingestion feeds</p>
        </div>
      </div>

      {/* Main Grid: Registered Brands List */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 shadow-sm">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-200">Monitored Brand Assets</h2>
            <p className="text-xs text-slate-400">Manage registered organization names and official domains.</p>
          </div>
          <span className="text-xs text-slate-500">{brands.length} total registered</span>
        </div>

        {loading ? (
          <div className="py-12 text-center text-slate-400">
            <RefreshCw className="w-6 h-6 animate-spin mx-auto text-cyan-400 mb-2" />
            <p className="text-sm">Loading registered brand assets...</p>
          </div>
        ) : brands.length === 0 ? (
          <div className="py-12 text-center bg-slate-950/40 rounded-lg border border-dashed border-slate-800 p-8">
            <Globe className="w-10 h-10 text-slate-600 mx-auto mb-3" />
            <h3 className="text-slate-300 font-medium">No Brands Registered Yet</h3>
            <p className="text-xs text-slate-500 max-w-md mx-auto mt-1 mb-4">
              Add your organization name and official domain (e.g., <code>abchospital.com</code>) to enable automatic brand impersonation and typosquatting detection.
            </p>
            <button
              onClick={() => setIsModalOpen(true)}
              className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium inline-flex items-center space-x-2"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Register First Brand</span>
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-xs font-semibold text-slate-400 uppercase tracking-wider bg-slate-950/50">
                  <th className="py-3 px-4">Brand Name</th>
                  <th className="py-3 px-4">Official Domain</th>
                  <th className="py-3 px-4">Monitoring Status</th>
                  <th className="py-3 px-4">Registered Date</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-sm text-slate-300">
                {brands.map(brand => (
                  <tr key={brand.id} className="hover:bg-slate-800/40 transition">
                    <td className="py-3.5 px-4 font-medium text-slate-100">{brand.brand_name}</td>
                    <td className="py-3.5 px-4">
                      <div className="flex items-center space-x-2 text-cyan-400 font-mono text-xs">
                        <Globe className="w-3.5 h-3.5 text-slate-500" />
                        <span>{brand.domain}</span>
                      </div>
                    </td>
                    <td className="py-3.5 px-4">
                      <button
                        onClick={() => handleToggleEnabled(brand)}
                        className={`inline-flex items-center space-x-1.5 px-2.5 py-1 rounded-full text-xs font-medium border transition ${
                          brand.enabled
                            ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30 hover:bg-emerald-500/20'
                            : 'bg-slate-800 text-slate-400 border-slate-700 hover:bg-slate-750'
                        }`}
                      >
                        {brand.enabled ? (
                          <>
                            <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                            <span>Active</span>
                          </>
                        ) : (
                          <>
                            <XCircle className="w-3 h-3 text-slate-500" />
                            <span>Disabled</span>
                          </>
                        )}
                      </button>
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-400">
                      {new Date(brand.created_at).toLocaleDateString()}
                    </td>
                    <td className="py-3.5 px-4 text-right">
                      <button
                        onClick={() => handleDeleteBrand(brand.id, brand.brand_name)}
                        className="p-1.5 text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 rounded transition"
                        title="Remove Monitored Brand"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Impersonation Detections Table */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 shadow-sm">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-200">Potential Brand Impersonation Detections</h2>
            <p className="text-xs text-slate-400">
              Ingested phishing and malware indicators matching registered brand domains or lookalikes.
            </p>
          </div>
          <span className="text-xs text-rose-400 bg-rose-500/10 border border-rose-500/20 px-2.5 py-1 rounded-md font-mono">
            {alerts.length} Flagged
          </span>
        </div>

        {alerts.length === 0 ? (
          <div className="py-8 text-center bg-slate-950/30 rounded-lg border border-slate-850 p-6">
            <CheckCircle2 className="w-8 h-8 text-emerald-500/60 mx-auto mb-2" />
            <p className="text-xs text-slate-400">No brand impersonation threats detected currently.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-xs font-semibold text-slate-400 uppercase tracking-wider bg-slate-950/50">
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4">Impersonated Alert</th>
                  <th className="py-3 px-4">Detection Details</th>
                  <th className="py-3 px-4">Detected At</th>
                  <th className="py-3 px-4 text-right">Investigate</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-sm text-slate-300">
                {alerts.map(alert => (
                  <tr key={alert.id} className="hover:bg-slate-800/40 transition">
                    <td className="py-3.5 px-4">
                      <span className="inline-block px-2.5 py-0.5 text-xs font-bold rounded bg-rose-500/10 text-rose-400 border border-rose-500/30">
                        {alert.severity}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 font-medium text-slate-100">{alert.title}</td>
                    <td className="py-3.5 px-4 text-xs text-slate-300 max-w-md">
                      <div className="bg-slate-950/60 p-2 rounded border border-slate-800 font-mono text-rose-300 text-xs">
                        {alert.message}
                      </div>
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-400 whitespace-nowrap">
                      {new Date(alert.created_at).toLocaleString()}
                    </td>
                    <td className="py-3.5 px-4 text-right">
                      {alert.threat_id ? (
                        <Link
                          to={`/threats/${alert.threat_id}`}
                          className="inline-flex items-center space-x-1 px-3 py-1 bg-cyan-950/60 text-cyan-400 border border-cyan-800/40 hover:bg-cyan-900/60 rounded text-xs transition"
                        >
                          <Eye className="w-3.5 h-3.5" />
                          <span>View Threat</span>
                        </Link>
                      ) : (
                        <span className="text-xs text-slate-500">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add Brand Modal */}
      {isModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-xs p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-md w-full p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-lg font-bold text-slate-100 flex items-center space-x-2">
                <Globe className="w-5 h-5 text-cyan-400" />
                <span>Register Brand for Protection</span>
              </h3>
              <button
                onClick={() => setIsModalOpen(false)}
                className="text-slate-400 hover:text-slate-200"
              >
                <XCircle className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleAddBrand} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
                  Brand / Organization Name
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g. ABC Hospital"
                  value={brandName}
                  onChange={e => setBrandName(e.target.value)}
                  className="w-full px-3.5 py-2 bg-slate-950 border border-slate-700 rounded-lg text-slate-200 text-sm focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
                  Official Primary Domain
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g. abchospital.com"
                  value={officialDomain}
                  onChange={e => setOfficialDomain(e.target.value)}
                  className="w-full px-3.5 py-2 bg-slate-950 border border-slate-700 rounded-lg text-slate-200 text-sm focus:outline-none focus:border-cyan-500 font-mono"
                />
                <p className="text-[11px] text-slate-500 mt-1">
                  Phishing domains containing this keyword or similar typosquatting will trigger brand alerts.
                </p>
              </div>

              <div className="flex items-center justify-end space-x-3 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsModalOpen(false)}
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-medium"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-medium flex items-center space-x-1.5 shadow"
                >
                  {submitting && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                  <span>Save Brand</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
