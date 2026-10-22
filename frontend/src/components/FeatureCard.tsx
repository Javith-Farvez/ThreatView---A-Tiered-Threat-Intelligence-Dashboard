import React from 'react';
import { LucideIcon } from 'lucide-react';

interface FeatureCardProps {
  id: string;
  title: string;
  subtitle: string;
  description: string;
  icon: LucideIcon;
  highlights: string[];
  statusTag?: string;
  accentColor?: 'cyan' | 'blue' | 'purple' | 'emerald';
}

export const FeatureCard: React.FC<FeatureCardProps> = ({
  id,
  title,
  subtitle,
  description,
  icon: Icon,
  highlights,
  statusTag = 'Phase 1 Planned',
  accentColor = 'cyan'
}) => {
  const accentClasses = {
    cyan: 'from-cyan-500/20 to-blue-500/10 border-cyan-500/30 text-cyan-400 group-hover:border-cyan-400/60',
    blue: 'from-blue-500/20 to-indigo-500/10 border-blue-500/30 text-blue-400 group-hover:border-blue-400/60',
    purple: 'from-purple-500/20 to-pink-500/10 border-purple-500/30 text-purple-400 group-hover:border-purple-400/60',
    emerald: 'from-emerald-500/20 to-teal-500/10 border-emerald-500/30 text-emerald-400 group-hover:border-emerald-400/60',
  };

  return (
    <div
      id={id}
      className="group relative rounded-2xl border border-slate-800 bg-[#0c1220]/90 p-8 transition-all duration-300 hover:border-slate-700 hover:bg-[#10182b] hover:shadow-2xl hover:shadow-cyan-950/40 flex flex-col justify-between"
    >
      <div className="absolute top-0 right-0 p-4">
        <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-slate-900 text-slate-400 border border-slate-800">
          {statusTag}
        </span>
      </div>

      <div>
        <div className={`w-14 h-14 rounded-xl bg-gradient-to-br border ${accentClasses[accentColor]} flex items-center justify-center mb-6 transition-all duration-300 group-hover:scale-105`}>
          <Icon className="w-7 h-7" />
        </div>

        <h3 className="text-xl font-bold text-white mb-1 group-hover:text-cyan-300 transition-colors">
          {title}
        </h3>
        <p className="text-xs font-mono text-cyan-400/90 mb-4">{subtitle}</p>
        <p className="text-slate-300 text-sm leading-relaxed mb-6">
          {description}
        </p>
      </div>

      <div className="pt-4 border-t border-slate-800/80">
        <h4 className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold mb-2.5">
          Key Capabilities
        </h4>
        <ul className="space-y-1.5">
          {highlights.map((item, idx) => (
            <li key={idx} className="flex items-center gap-2 text-xs text-slate-300">
              <span className="h-1.5 w-1.5 rounded-full bg-cyan-400" />
              <span>{item}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
};
