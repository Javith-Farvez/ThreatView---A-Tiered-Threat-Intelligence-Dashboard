import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Shield,
  Search,
  Bell,
  User as UserIcon,
  Zap,
  LogOut,
  ChevronDown,
  Activity,
  AlertCircle,
  ArrowRight
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getUserAlerts } from '../services/api';
import { AlertItem } from '../types';

interface TopBarProps {
  onToggleSidebar?: () => void;
}

export const TopBar: React.FC<TopBarProps> = () => {
  const { user, logout, isAuthenticated } = useAuth();
  const navigate = useNavigate();

  const [globalSearch, setGlobalSearch] = useState('');
  const [showNotifications, setShowNotifications] = useState(false);
  const [showUserDropdown, setShowUserDropdown] = useState(false);

  const [unreadAlerts, setUnreadAlerts] = useState<AlertItem[]>([]);
  const [unreadCount, setUnreadCount] = useState<number>(0);

  const fetchLiveAlerts = async () => {
    if (!isAuthenticated) return;
    try {
      const res = await getUserAlerts({ unread_only: true, limit: 5 });
      setUnreadAlerts(res.items);
      setUnreadCount(res.unread_count);
    } catch {
      // Gracefully silent fallback
    }
  };

  useEffect(() => {
    fetchLiveAlerts();
    const interval = setInterval(fetchLiveAlerts, 30000); // 30s poll
    return () => clearInterval(interval);
  }, [isAuthenticated]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (globalSearch.trim()) {
      navigate(`/search?q=${encodeURIComponent(globalSearch.trim())}`);
    }
  };

  return (
    <header className="sticky top-0 z-40 w-full border-b border-slate-800/80 bg-[#080d1a]/90 backdrop-blur-md">
      <div className="px-4 sm:px-6 lg:px-8 h-14 flex items-center justify-between gap-4">
        
        {/* Left: Brand Identity */}
        <div className="flex items-center gap-3 shrink-0">
          <Link to="/dashboard" className="flex items-center gap-2.5 group">
            <div className="p-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 group-hover:bg-cyan-500/20 group-hover:border-cyan-500/50 transition-all">
              <Shield className="w-4 h-4" />
            </div>
            <div className="flex items-center gap-2">
              <span className="font-extrabold tracking-wider text-base text-white">
                THREAT<span className="text-cyan-400">VIEW</span>
              </span>
              <span className="hidden sm:inline-block px-1.5 py-0.5 rounded text-[9px] font-mono uppercase bg-slate-900 text-cyan-400 border border-slate-800">
                SOC v1.0
              </span>
            </div>
          </Link>
        </div>

        {/* Center: Global Search Bar */}
        <div className="flex-1 max-w-xl mx-2 sm:mx-4">
          <form onSubmit={handleSearchSubmit} className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Global Search IoC (IP, Domain, MD5, SHA256)..."
              value={globalSearch}
              onChange={(e) => setGlobalSearch(e.target.value)}
              className="w-full pl-9 pr-4 py-1.5 rounded-lg bg-slate-950/80 border border-slate-800/80 text-white placeholder-slate-500 text-xs font-mono focus:outline-none focus:border-cyan-500 transition-all"
            />
          </form>
        </div>

        {/* Right: Telemetry & Actions */}
        <div className="flex items-center gap-3 shrink-0">
          
          {/* Plan Badge */}
          {user && (
            <span
              className={`px-2 py-0.5 rounded-md text-[10px] font-mono font-bold border flex items-center gap-1 ${
                user.plan === 'PRO'
                  ? 'bg-purple-950/80 text-purple-300 border-purple-800'
                  : 'bg-slate-900 text-slate-300 border-slate-700'
              }`}
            >
              <Zap className="w-2.5 h-2.5 text-amber-400" />
              {user.plan} PLAN
            </span>
          )}

          {/* Notifications Dropdown */}
          <div className="relative">
            <button
              onClick={() => {
                setShowNotifications(!showNotifications);
                setShowUserDropdown(false);
              }}
              className="relative p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-900 transition-colors"
              title="Notifications"
            >
              <Bell className="w-4 h-4" />
              {unreadCount > 0 && (
                <span className="absolute -top-1 -right-1 px-1.5 py-0.5 rounded-full text-[9px] font-mono font-bold bg-red-500 text-white animate-pulse">
                  {unreadCount}
                </span>
              )}
            </button>

            {showNotifications && (
              <div className="absolute right-0 mt-2 w-80 rounded-xl bg-slate-900 border border-slate-800 shadow-2xl p-3 z-50 text-xs font-sans">
                <div className="flex items-center justify-between pb-2 mb-2 border-b border-slate-800">
                  <span className="font-bold text-white flex items-center gap-1.5">
                    <Activity className="w-3.5 h-3.5 text-cyan-400" /> Security Notifications
                  </span>
                  <span className="text-[10px] text-slate-400 font-mono">{unreadCount} Unread</span>
                </div>

                <div className="space-y-2">
                  {unreadAlerts.length > 0 ? (
                    unreadAlerts.map((n) => (
                      <div
                        key={n.id}
                        onClick={() => {
                          setShowNotifications(false);
                          navigate('/alerts');
                        }}
                        className="p-2.5 rounded-lg border bg-slate-950 border-cyan-500/30 hover:border-cyan-500/60 cursor-pointer transition-all space-y-1"
                      >
                        <div className="flex items-center justify-between text-slate-200 font-bold text-[11px]">
                          <span className="flex items-center gap-1 truncate max-w-[180px]">
                            <AlertCircle className="w-3 h-3 text-red-400 shrink-0" />
                            {n.title}
                          </span>
                          <span className="text-[9px] font-mono text-slate-500">
                            {new Date(n.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                          </span>
                        </div>
                        <p className="text-[10px] text-slate-400 line-clamp-1">{n.message}</p>
                      </div>
                    ))
                  ) : (
                    <div className="py-4 text-center text-slate-500 font-mono text-xs">
                      No unread alerts.
                    </div>
                  )}
                </div>

                <div className="pt-2 mt-2 border-t border-slate-800 text-center">
                  <Link
                    to="/alerts"
                    onClick={() => setShowNotifications(false)}
                    className="text-[11px] font-bold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
                  >
                    View All Security Alerts <ArrowRight className="w-3 h-3" />
                  </Link>
                </div>
              </div>
            )}
          </div>

          {/* User Profile */}
          {user && (
            <div className="relative">
              <button
                onClick={() => {
                  setShowUserDropdown(!showUserDropdown);
                  setShowNotifications(false);
                }}
                className="flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 hover:border-slate-700 transition-all text-xs"
              >
                <div className="w-6 h-6 rounded-md bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 flex items-center justify-center font-bold text-[11px]">
                  {user.name.charAt(0)}
                </div>
                <span className="hidden md:inline font-semibold text-slate-200">{user.name.split(' ')[0]}</span>
                <ChevronDown className="w-3 h-3 text-slate-400" />
              </button>

              {showUserDropdown && (
                <div className="absolute right-0 mt-2 w-48 rounded-xl bg-slate-900 border border-slate-800 shadow-2xl p-2 z-50 text-xs">
                  <div className="px-3 py-2 border-b border-slate-800 mb-1">
                    <p className="font-bold text-white truncate">{user.name}</p>
                    <p className="text-[10px] font-mono text-slate-400 truncate">{user.email}</p>
                  </div>
                  <Link
                    to="/profile"
                    onClick={() => setShowUserDropdown(false)}
                    className="flex items-center gap-2 px-3 py-1.5 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800 transition-all"
                  >
                    <UserIcon className="w-3.5 h-3.5 text-cyan-400" />
                    Profile Settings
                  </Link>
                  <button
                    onClick={logout}
                    className="w-full flex items-center gap-2 px-3 py-1.5 rounded-lg text-red-400 hover:bg-red-950/40 transition-all mt-1"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    Sign Out
                  </button>
                </div>
              )}
            </div>
          )}

        </div>
      </div>
    </header>
  );
};
