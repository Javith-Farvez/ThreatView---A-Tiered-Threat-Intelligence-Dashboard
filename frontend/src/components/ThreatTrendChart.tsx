import React from 'react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Legend
} from 'recharts';
import { TrendingUp } from 'lucide-react';
import { TrendsResponse, TrendItem } from '../types';

interface ThreatTrendChartProps {
  trendsData: TrendsResponse | null;
  loading: boolean;
  selectedPeriod: number;
  onPeriodChange: (days: number) => void;
}

export const ThreatTrendChart: React.FC<ThreatTrendChartProps> = ({
  trendsData,
  loading,
  selectedPeriod,
  onPeriodChange,
}) => {
  // Transform backend flat trends data [{date, threat_type, count}] into Recharts time series objects:
  // [{ date: '2026-10-07', Ransomware: 5, Phishing: 12, Malware: 3, Botnet: 2, Trojan: 4 }]
  const formattedChartData = React.useMemo(() => {
    if (!trendsData || !trendsData.trends) return [];

    const mapByDate: Record<string, any> = {};

    trendsData.trends.forEach((item: TrendItem) => {
      const d = item.date;
      if (!mapByDate[d]) {
        mapByDate[d] = {
          date: d,
          Ransomware: 0,
          Phishing: 0,
          Malware: 0,
          Botnet: 0,
          Trojan: 0,
        };
      }
      
      const category = item.threat_type;
      // Match case insensitive
      if (category.toLowerCase().includes('ransomware')) mapByDate[d].Ransomware += item.count;
      else if (category.toLowerCase().includes('phish')) mapByDate[d].Phishing += item.count;
      else if (category.toLowerCase().includes('malware')) mapByDate[d].Malware += item.count;
      else if (category.toLowerCase().includes('botnet')) mapByDate[d].Botnet += item.count;
      else if (category.toLowerCase().includes('trojan')) mapByDate[d].Trojan += item.count;
      else mapByDate[d].Malware += item.count; // Default bucket
    });

    return Object.values(mapByDate);
  }, [trendsData]);

  return (
    <div className="p-5 rounded-2xl bg-slate-900/90 border border-slate-800 shadow-xl flex flex-col justify-between">
      
      {/* Header & Controls */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
        <div>
          <h3 className="text-base font-bold text-white flex items-center gap-2">
            <TrendingUp className="w-4 h-4 text-cyan-400" />
            Threat Trend Analysis
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Historical trajectory by category (Ransomware, Phishing, Malware, Botnet, Trojan)
          </p>
        </div>

        {/* Time Filters: 7D, 30D, 90D */}
        <div className="flex items-center gap-1 bg-slate-950 p-1 rounded-xl border border-slate-800 text-xs font-mono shrink-0">
          {[7, 30, 90].map((d) => (
            <button
              key={d}
              onClick={() => onPeriodChange(d)}
              className={`px-3 py-1 rounded-lg font-bold transition-all ${
                selectedPeriod === d
                  ? 'bg-cyan-500 text-slate-950 shadow-md'
                  : 'text-slate-400 hover:text-white hover:bg-slate-900'
              }`}
            >
              {d}D
            </button>
          ))}
        </div>
      </div>

      {/* Recharts Chart Viewport */}
      <div className="w-full h-80 pt-2">
        {loading ? (
          <div className="w-full h-full flex items-center justify-center text-xs font-mono text-cyan-400 animate-pulse">
            Loading Recharts trend visualization...
          </div>
        ) : formattedChartData.length > 0 ? (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={formattedChartData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="colorRansomware" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#ef4444" stopOpacity={0.4}/>
                  <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                </linearGradient>
                <linearGradient id="colorPhishing" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#f59e0b" stopOpacity={0.4}/>
                  <stop offset="95%" stopColor="#f59e0b" stopOpacity={0}/>
                </linearGradient>
                <linearGradient id="colorMalware" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4}/>
                  <stop offset="95%" stopColor="#06b6d4" stopOpacity={0}/>
                </linearGradient>
                <linearGradient id="colorBotnet" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#a855f7" stopOpacity={0.4}/>
                  <stop offset="95%" stopColor="#a855f7" stopOpacity={0}/>
                </linearGradient>
                <linearGradient id="colorTrojan" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.4}/>
                  <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
                </linearGradient>
              </defs>

              <XAxis dataKey="date" stroke="#64748b" fontSize={10} tickLine={false} />
              <YAxis stroke="#64748b" fontSize={10} tickLine={false} />
              
              <Tooltip
                contentStyle={{
                  backgroundColor: '#0d1527',
                  borderColor: 'rgba(6, 182, 212, 0.4)',
                  borderRadius: '12px',
                  color: '#f8fafc',
                  fontSize: '12px',
                  fontFamily: 'monospace',
                }}
              />
              <Legend wrapperStyle={{ fontSize: '11px', fontFamily: 'monospace', paddingTop: '10px' }} />

              <Area type="monotone" dataKey="Ransomware" stroke="#ef4444" fillOpacity={1} fill="url(#colorRansomware)" />
              <Area type="monotone" dataKey="Phishing" stroke="#f59e0b" fillOpacity={1} fill="url(#colorPhishing)" />
              <Area type="monotone" dataKey="Malware" stroke="#06b6d4" fillOpacity={1} fill="url(#colorMalware)" />
              <Area type="monotone" dataKey="Botnet" stroke="#a855f7" fillOpacity={1} fill="url(#colorBotnet)" />
              <Area type="monotone" dataKey="Trojan" stroke="#3b82f6" fillOpacity={1} fill="url(#colorTrojan)" />
            </AreaChart>
          </ResponsiveContainer>
        ) : (
          <div className="w-full h-full flex items-center justify-center text-xs font-mono text-slate-500">
            No historical trend points available for the selected {selectedPeriod}D period.
          </div>
        )}
      </div>

    </div>
  );
};
