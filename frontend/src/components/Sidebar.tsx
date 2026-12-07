import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import {
  LayoutDashboard,
  ShieldAlert,
  Search,
  Bell,
  Eye,
  FileText,
  Download,
  Settings,
  Users,
  Server,
  Activity,
  History,
  Radio,
  BookmarkCheck,
  Sliders,
  Briefcase,
  ShieldCheck
} from 'lucide-react';

export const Sidebar: React.FC = () => {
  const location = useLocation();

  const mainNav = [
    { name: 'Dashboard', href: '/dashboard', icon: LayoutDashboard },
    { name: 'Threat Intelligence', href: '/threats', icon: ShieldAlert },
    { name: 'IoC Search', href: '/ioc-search', icon: Search },
    { name: 'Investigations', href: '/investigations', icon: Briefcase },
    { name: 'Alerts', href: '/alerts', icon: Bell },
    { name: 'Alert Rules', href: '/alert-rules', icon: Sliders },
    { name: 'Watchlist', href: '/watchlist', icon: BookmarkCheck },
    { name: 'Brand Monitoring', href: '/brand-monitoring', icon: Eye },
    { name: 'Reports', href: '/reports', icon: FileText },
    { name: 'Exports', href: '/exports', icon: Download },
    { name: 'Feed Health', href: '/feed-health', icon: Radio },
    { name: 'Settings', href: '/settings', icon: Settings },
  ];

  const adminNav = [
    { name: 'Admin Dashboard', href: '/admin', icon: LayoutDashboard },
    { name: 'Users', href: '/admin/users', icon: Users },
    { name: 'Threat Sources', href: '/admin/sources', icon: Server },
    { name: 'System Health', href: '/admin/health', icon: Activity },
    { name: 'Audit Trail', href: '/admin/audit', icon: History },
  ];

  return (
    <aside className="w-64 shrink-0 border-r border-slate-800/80 bg-[#080d1a]/80 backdrop-blur-md min-h-[calc(100vh-3.5rem)] flex flex-col justify-between p-3 select-none">
      
      <div className="space-y-6">
        
        {/* Main Navigation Section */}
        <div>
          <span className="px-3 text-[10px] font-mono uppercase tracking-wider text-slate-500 font-bold block mb-2">
            SOC Operations
          </span>
          <nav className="space-y-1">
            {mainNav.map((item) => {
              const Icon = item.icon;
              const isActive = location.pathname === item.href;
              return (
                <Link
                  key={item.name}
                  to={item.href}
                  className={`flex items-center gap-3 px-3 py-2 rounded-xl text-xs font-semibold transition-all ${
                    isActive
                      ? 'bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 shadow-sm'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/60'
                  }`}
                >
                  <Icon className={`w-4 h-4 ${isActive ? 'text-cyan-400' : 'text-slate-500'}`} />
                  <span>{item.name}</span>
                </Link>
              );
            })}
          </nav>
        </div>

        {/* Admin Navigation Section */}
        <div>
          <span className="px-3 text-[10px] font-mono uppercase tracking-wider text-slate-500 font-bold block mb-2">
            Admin Management
          </span>
          <nav className="space-y-1">
            {adminNav.map((item) => {
              const Icon = item.icon;
              const isActive = location.pathname === item.href;
              return (
                <Link
                  key={item.name}
                  to={item.href}
                  className={`flex items-center gap-3 px-3 py-2 rounded-xl text-xs font-semibold transition-all ${
                    isActive
                      ? 'bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 shadow-sm'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/60'
                  }`}
                >
                  <Icon className={`w-4 h-4 ${isActive ? 'text-cyan-400' : 'text-slate-500'}`} />
                  <span>{item.name}</span>
                </Link>
              );
            })}
          </nav>
        </div>

      </div>

      {/* Footer System Telemetry Status */}
      <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 text-[11px] font-mono text-slate-400 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping"></span>
          <span>SYSTEM ACTIVE</span>
        </div>
        <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
      </div>

    </aside>
  );
};
