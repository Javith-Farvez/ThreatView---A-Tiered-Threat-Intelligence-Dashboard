import React from 'react';
import { Shield, Lock, Database, Terminal } from 'lucide-react';
import { Link } from 'react-router-dom';

export const Footer: React.FC = () => {
  return (
    <footer className="border-t border-slate-800/80 bg-[#050811] text-slate-400 py-12 relative overflow-hidden">
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_bottom,_var(--tw-gradient-stops))] from-cyan-950/20 via-transparent to-transparent pointer-events-none" />
      
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 relative z-10">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-8 mb-8">
          
          {/* Column 1: Brand */}
          <div className="space-y-4 md:col-span-1">
            <div className="flex items-center gap-2.5">
              <div className="p-1.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
                <Shield className="w-4 h-4" />
              </div>
              <span className="font-bold tracking-wider text-white text-base">
                THREAT<span className="text-cyan-400">VIEW</span>
              </span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Actionable Cyber Threat Intelligence Platform tailored specifically for Small and Medium Businesses.
            </p>
            <div className="flex items-center gap-2 text-xs font-mono text-cyan-400/90">
              <Terminal className="w-3.5 h-3.5" />
              <span>Phase 0 Architecture Active</span>
            </div>
          </div>

          {/* Column 2: Platform Sections */}
          <div>
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-200 mb-3">
              Platform Modules
            </h4>
            <ul className="space-y-2 text-xs">
              <li><a href="#threat-intel" className="hover:text-cyan-400 transition-colors">Threat Intelligence Feeds</a></li>
              <li><a href="#ioc-search" className="hover:text-cyan-400 transition-colors">IoC Lookup & Analytics</a></li>
              <li><a href="#alerts" className="hover:text-cyan-400 transition-colors">Actionable Alert Rules</a></li>
              <li><a href="#reports" className="hover:text-cyan-400 transition-colors">Executive Threat Reports</a></li>
            </ul>
          </div>

          {/* Column 3: Stack */}
          <div>
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-200 mb-3">
              Tech Stack
            </h4>
            <ul className="space-y-2 text-xs font-mono text-slate-400">
              <li className="flex items-center gap-1.5"><Lock className="w-3 h-3 text-cyan-400" /> FastAPI (Python 3.12)</li>
              <li className="flex items-center gap-1.5"><Database className="w-3 h-3 text-blue-400" /> PostgreSQL & SQLAlchemy</li>
              <li className="flex items-center gap-1.5"><Terminal className="w-3 h-3 text-emerald-400" /> React 18 + TS + Tailwind</li>
            </ul>
          </div>

          {/* Column 4: Phase 0 Status */}
          <div>
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-200 mb-3">
              Phase 0 Foundation
            </h4>
            <p className="text-xs text-slate-400 leading-relaxed mb-3">
              Project baseline initialized with standard REST health checks, routing structure, CORS, and Docker infrastructure.
            </p>
            <div className="text-[11px] font-mono text-slate-400 bg-slate-900/90 p-2.5 rounded border border-slate-800">
              GET /api/health → 200 OK
            </div>
          </div>
        </div>

        <div className="pt-8 border-t border-slate-800/60 flex flex-col sm:flex-row items-center justify-between text-xs text-slate-400 gap-4">
          <p>© {new Date().getFullYear()} ThreatView Platform. Internship Project Phase 0.</p>
          <div className="flex items-center gap-4">
            <Link to="/" className="hover:text-slate-300 transition-colors">Landing Page</Link>
            <Link to="/dashboard" className="hover:text-slate-300 transition-colors">Dashboard Preview</Link>
            <span className="text-slate-400">|</span>
            <span className="text-slate-400 font-mono">v0.1.0-alpha</span>
          </div>
        </div>
      </div>
    </footer>
  );
};
