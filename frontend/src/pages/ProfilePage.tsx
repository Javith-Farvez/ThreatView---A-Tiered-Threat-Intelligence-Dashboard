import React from 'react';
import { useAuth } from '../context/AuthContext';
import {
  User as UserIcon,
  Mail,
  Shield,
  Zap,
  Building,
  Calendar,
  LogOut,
  CheckCircle2,
  Lock,
  Activity
} from 'lucide-react';

export const ProfilePage: React.FC = () => {
  const { user, logout } = useAuth();

  if (!user) {
    return null;
  }

  const formatDate = (dateStr: string) => {
    try {
      return new Date(dateStr).toLocaleDateString('en-US', {
        year: 'numeric',
        month: 'long',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
      });
    } catch {
      return dateStr;
    }
  };

  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8 py-10">
      
      {/* Header Banner */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between mb-8 gap-4 pb-6 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 mb-1">
            <UserIcon className="w-4 h-4" />
            <span>Account Profile & Security Info</span>
          </div>
          <h1 className="text-3xl font-extrabold text-white">
            User Settings & Telemetry
          </h1>
        </div>

        <button
          onClick={logout}
          className="flex items-center gap-2 px-4 py-2 rounded-xl bg-red-950/60 border border-red-500/40 text-red-400 hover:bg-red-900/60 hover:text-red-300 text-xs font-bold transition-all shadow-lg shadow-red-950/40"
        >
          <LogOut className="w-4 h-4" />
          Sign Out
        </button>
      </div>

      {/* Main Profile Info Card */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-8 mb-10">
        
        {/* Left Column: User Badge & Identity */}
        <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 flex flex-col items-center text-center">
          <div className="w-20 h-20 rounded-2xl bg-gradient-to-br from-cyan-500/20 to-blue-500/20 border border-cyan-500/40 text-cyan-400 flex items-center justify-center mb-4 shadow-xl">
            <UserIcon className="w-10 h-10" />
          </div>

          <h2 className="text-xl font-bold text-white mb-1">{user.name}</h2>
          <p className="text-xs font-mono text-slate-400 mb-4">{user.email}</p>

          <div className="flex items-center gap-2 mb-6">
            <span className={`px-3 py-1 rounded-full text-xs font-mono font-bold border ${
              user.role === 'ADMIN'
                ? 'bg-purple-950/80 text-purple-300 border-purple-800/60'
                : 'bg-cyan-950/80 text-cyan-300 border-cyan-800/60'
            }`}>
              <Shield className="w-3 h-3 inline mr-1" />
              {user.role}
            </span>

            <span className={`px-3 py-1 rounded-full text-xs font-mono font-bold border ${
              user.plan === 'PRO'
                ? 'bg-emerald-950/80 text-emerald-300 border-emerald-800/60'
                : 'bg-slate-900 text-slate-400 border-slate-700'
            }`}>
              <Zap className="w-3 h-3 inline mr-1" />
              {user.plan} PLAN
            </span>
          </div>

          <div className="w-full pt-4 border-t border-slate-800/80 text-xs text-left space-y-2.5">
            <div className="flex justify-between items-center text-slate-400">
              <span>Account Status:</span>
              <span className="text-emerald-400 font-bold flex items-center gap-1">
                <CheckCircle2 className="w-3.5 h-3.5" /> Active
              </span>
            </div>
            <div className="flex justify-between items-center text-slate-400">
              <span>Database User ID:</span>
              <span className="font-mono text-white font-semibold">#{user.id}</span>
            </div>
          </div>
        </div>

        {/* Right Column: Detailed Account Specifications */}
        <div className="md:col-span-2 space-y-6">
          
          <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800">
            <h3 className="text-sm font-bold text-white mb-4 flex items-center gap-2">
              <Lock className="w-4 h-4 text-cyan-400" />
              Account Metadata & Sector Specs
            </h3>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs font-mono">
              <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/80">
                <span className="text-slate-400 block text-[10px] uppercase mb-1">Industry Sector</span>
                <span className="text-cyan-300 font-bold flex items-center gap-2 text-sm">
                  <Building className="w-4 h-4 text-cyan-400" />
                  {user.industry}
                </span>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/80">
                <span className="text-slate-400 block text-[10px] uppercase mb-1">Registered Email</span>
                <span className="text-slate-200 font-bold flex items-center gap-2 text-sm">
                  <Mail className="w-4 h-4 text-blue-400" />
                  {user.email}
                </span>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/80">
                <span className="text-slate-400 block text-[10px] uppercase mb-1">Account Created At</span>
                <span className="text-slate-200 font-semibold flex items-center gap-2">
                  <Calendar className="w-4 h-4 text-purple-400" />
                  {formatDate(user.created_at)}
                </span>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/80">
                <span className="text-slate-400 block text-[10px] uppercase mb-1">JWT Security Scope</span>
                <span className="text-emerald-400 font-semibold flex items-center gap-2">
                  <Activity className="w-4 h-4 text-emerald-400" />
                  Authenticated Bearer Token
                </span>
              </div>
            </div>
          </div>

          {/* Phase 1 Security Statement */}
          <div className="p-6 rounded-2xl bg-cyan-950/30 border border-cyan-500/30 text-xs text-cyan-200 leading-relaxed">
            <span className="font-bold text-sm text-cyan-300 block mb-1">
              Phase 1 Authorization Foundation Active
            </span>
            Your session is secured using bcrypt hashed password verification and signed JWT tokens with RBAC scope verification (`get_current_user`, `require_admin`, `require_pro`).
          </div>

        </div>

      </div>

    </div>
  );
};
