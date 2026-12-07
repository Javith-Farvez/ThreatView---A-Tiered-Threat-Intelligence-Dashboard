import React from 'react';
import { Settings } from 'lucide-react';

export const SettingsPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-2xl font-extrabold text-white flex items-center gap-2">
            <Settings className="w-5 h-5 text-cyan-400" /> Platform Settings
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">Configure organization preferences and API keys</p>
        </div>
      </div>
      <div className="p-8 rounded-2xl bg-slate-900/80 border border-slate-800 text-center font-mono text-xs text-slate-400">
        Platform preferences and API keys configuration panel active.
      </div>
    </div>
  );
};
