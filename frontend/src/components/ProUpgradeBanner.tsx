import React from 'react';
import { Lock, Zap, CheckCircle2 } from 'lucide-react';

interface ProUpgradeBannerProps {
  featureName: string;
  description: string;
}

export const ProUpgradeBanner: React.FC<ProUpgradeBannerProps> = ({ featureName, description }) => {
  return (
    <div className="bg-slate-900/90 border border-purple-900/40 rounded-2xl p-8 text-center max-w-3xl mx-auto shadow-2xl relative overflow-hidden my-6">
      <div className="absolute -top-10 -right-10 w-40 h-40 bg-purple-500/10 rounded-full blur-3xl pointer-events-none"></div>

      <div className="inline-flex p-3 bg-purple-500/10 border border-purple-500/30 rounded-2xl text-purple-400 mb-4">
        <Lock className="w-8 h-8" />
      </div>

      <h3 className="text-xl font-bold text-slate-100">{featureName} is Available on the Pro Plan</h3>
      <p className="text-sm text-slate-300 max-w-xl mx-auto mt-2 leading-relaxed">
        {description}
      </p>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 max-w-lg mx-auto text-left text-xs text-slate-300 mt-6 bg-slate-950/70 p-4 rounded-xl border border-slate-800">
        <div className="flex items-center space-x-2">
          <CheckCircle2 className="w-4 h-4 text-purple-400 shrink-0" />
          <span>7 / 30 / 90 Day Trend Analytics</span>
        </div>
        <div className="flex items-center space-x-2">
          <CheckCircle2 className="w-4 h-4 text-purple-400 shrink-0" />
          <span>Executive PDF Landscape Reports</span>
        </div>
        <div className="flex items-center space-x-2">
          <CheckCircle2 className="w-4 h-4 text-purple-400 shrink-0" />
          <span>Standardized SIEM CSV Exports</span>
        </div>
        <div className="flex items-center space-x-2">
          <CheckCircle2 className="w-4 h-4 text-purple-400 shrink-0" />
          <span>Brand Monitoring & Typosquatting</span>
        </div>
      </div>

      <div className="mt-6 inline-flex items-center space-x-2 px-4 py-2 bg-purple-900/40 text-purple-300 border border-purple-700/50 rounded-xl text-xs font-semibold">
        <Zap className="w-3.5 h-3.5 text-amber-400" />
        <span>Contact your SOC Administrator to upgrade account to PRO</span>
      </div>
    </div>
  );
};
