import React, { useEffect, useState } from 'react';
import { 
  Users, 
  Search, 
  RefreshCw, 
  CheckCircle2, 
  XCircle, 
  Shield, 
  Building2, 
  Calendar, 
  Eye, 
  AlertTriangle,
  Lock,
  X
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getAdminUsers, updateAdminUserPlan, updateAdminUserStatus } from '../services/api';
import { User } from '../types';

export const UsersAdminPage: React.FC = () => {
  const { user: currentUser } = useAuth();
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [search, setSearch] = useState<string>('');
  const [selectedUser, setSelectedUser] = useState<User | null>(null);
  const [actionLoadingId, setActionLoadingId] = useState<number | null>(null);
  const [message, setMessage] = useState<{ text: string; type: 'success' | 'error' } | null>(null);

  const fetchUsers = async (searchQuery?: string) => {
    setLoading(true);
    try {
      const data = await getAdminUsers(searchQuery);
      setUsers(data);
    } catch (err: any) {
      console.error('Failed to load users:', err);
      setMessage({ text: err?.response?.data?.detail || 'Failed to load user list.', type: 'error' });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchUsers(search);
  }, []);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchUsers(search);
  };

  const handleToggleStatus = async (user: User) => {
    setActionLoadingId(user.id);
    setMessage(null);
    try {
      const updated = await updateAdminUserStatus(user.id, !user.is_active);
      setUsers(prev => prev.map(u => u.id === user.id ? updated : u));
      if (selectedUser?.id === user.id) {
        setSelectedUser(updated);
      }
      setMessage({
        text: `User ${user.email} is now ${updated.is_active ? 'ACTIVE' : 'DEACTIVATED'}.`,
        type: 'success'
      });
    } catch (err: any) {
      console.error('Failed to update status:', err);
      setMessage({ text: err?.response?.data?.detail || 'Failed to toggle account status.', type: 'error' });
    } finally {
      setActionLoadingId(null);
    }
  };

  const handleChangePlan = async (user: User, newPlan: 'FREE' | 'PRO') => {
    if (user.plan === newPlan) return;
    setActionLoadingId(user.id);
    setMessage(null);
    try {
      const updated = await updateAdminUserPlan(user.id, newPlan);
      setUsers(prev => prev.map(u => u.id === user.id ? updated : u));
      if (selectedUser?.id === user.id) {
        setSelectedUser(updated);
      }
      setMessage({
        text: `Updated ${user.email} subscription plan to ${newPlan}.`,
        type: 'success'
      });
    } catch (err: any) {
      console.error('Failed to change plan:', err);
      setMessage({ text: err?.response?.data?.detail || 'Failed to change user plan.', type: 'error' });
    } finally {
      setActionLoadingId(null);
    }
  };

  if (currentUser?.role !== 'ADMIN') {
    return (
      <div className="p-8 max-w-4xl mx-auto text-center space-y-4">
        <div className="w-16 h-16 rounded-2xl bg-rose-500/10 border border-rose-500/20 text-rose-400 mx-auto flex items-center justify-center">
          <Lock className="w-8 h-8" />
        </div>
        <h2 className="text-2xl font-bold text-white">Administrator Access Required</h2>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          User management and access control is restricted to SOC administrators.
        </p>
      </div>
    );
  }

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 mb-1">
            <Users className="w-4 h-4" />
            <span>Role-Based Access Control</span>
          </div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Platform User Management</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Search accounts, inspect registration profiles, toggle activation states, and adjust tier plans.
          </p>
        </div>

        <button
          onClick={() => fetchUsers(search)}
          disabled={loading}
          className="flex items-center gap-2 px-3.5 py-2 bg-slate-800 hover:bg-slate-750 text-slate-200 border border-slate-700 rounded-xl text-xs font-semibold transition-all self-start md:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
          <span>Refresh Users</span>
        </button>
      </div>

      {/* Notification Toast */}
      {message && (
        <div
          className={`p-4 rounded-xl border text-xs flex items-center justify-between shadow-lg ${
            message.type === 'success'
              ? 'bg-emerald-950/60 border-emerald-800 text-emerald-300'
              : 'bg-rose-950/60 border-rose-800 text-rose-300'
          }`}
        >
          <div className="flex items-center gap-2">
            {message.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
            )}
            <span className="font-medium">{message.text}</span>
          </div>
          <button onClick={() => setMessage(null)} className="text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Controls Bar: Search & Stats */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4 flex flex-col md:flex-row items-center justify-between gap-4">
        <form onSubmit={handleSearchSubmit} className="relative w-full md:w-96">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search by name or email..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-9 pr-4 py-2 rounded-xl bg-slate-950 border border-slate-800 text-white placeholder-slate-500 text-xs focus:outline-none focus:border-cyan-500"
          />
        </form>

        <div className="flex items-center gap-4 text-xs font-mono text-slate-400 self-end md:self-auto">
          <span>Total: <strong className="text-white">{users.length}</strong></span>
          <span>Active: <strong className="text-emerald-400">{users.filter(u => u.is_active).length}</strong></span>
          <span>PRO: <strong className="text-purple-400">{users.filter(u => u.plan === 'PRO').length}</strong></span>
        </div>
      </div>

      {/* User Table */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400 uppercase tracking-wider bg-slate-950/60">
                <th className="py-3 px-4">User</th>
                <th className="py-3 px-4">Role</th>
                <th className="py-3 px-4">Plan Tier</th>
                <th className="py-3 px-4">Industry Sector</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Registered Date</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-xs text-slate-300 font-sans">
              {loading && users.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-500 font-mono">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto text-cyan-400 mb-2" />
                    Loading user accounts...
                  </td>
                </tr>
              ) : users.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-500 font-mono">
                    No users matching criteria.
                  </td>
                </tr>
              ) : (
                users.map((u) => {
                  const isOperating = actionLoadingId === u.id;
                  return (
                    <tr key={u.id} className="hover:bg-slate-800/40 transition">
                      
                      {/* User Info */}
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2.5">
                          <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 flex items-center justify-center font-bold text-xs shrink-0">
                            {u.name.charAt(0)}
                          </div>
                          <div className="truncate max-w-[200px]">
                            <p className="font-bold text-white text-xs">{u.name}</p>
                            <p className="text-[11px] text-slate-400 font-mono truncate">{u.email}</p>
                          </div>
                        </div>
                      </td>

                      {/* Role */}
                      <td className="py-3 px-4">
                        <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                          u.role === 'ADMIN'
                            ? 'bg-rose-950/60 text-rose-300 border border-rose-800/60'
                            : 'bg-slate-800 text-slate-300 border border-slate-700'
                        }`}>
                          <Shield className="w-3 h-3" />
                          {u.role}
                        </span>
                      </td>

                      {/* Plan Tier */}
                      <td className="py-3 px-4">
                        <select
                          value={u.plan}
                          disabled={isOperating}
                          onChange={(e) => handleChangePlan(u, e.target.value as 'FREE' | 'PRO')}
                          className={`px-2 py-1 rounded-lg text-xs font-mono font-bold border focus:outline-none transition-all ${
                            u.plan === 'PRO'
                              ? 'bg-purple-950/80 text-purple-300 border-purple-800'
                              : 'bg-slate-950 text-slate-300 border-slate-800'
                          }`}
                        >
                          <option value="FREE">FREE</option>
                          <option value="PRO">PRO</option>
                        </select>
                      </td>

                      {/* Industry */}
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-1.5 text-slate-300">
                          <Building2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                          <span>{u.industry || 'Other'}</span>
                        </div>
                      </td>

                      {/* Status */}
                      <td className="py-3 px-4">
                        <button
                          onClick={() => handleToggleStatus(u)}
                          disabled={isOperating}
                          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono font-bold transition-all ${
                            u.is_active
                              ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-800 hover:bg-emerald-900/60'
                              : 'bg-slate-800 text-slate-400 border border-slate-700 hover:bg-slate-750'
                          }`}
                        >
                          {u.is_active ? (
                            <>
                              <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                              <span>ACTIVE</span>
                            </>
                          ) : (
                            <>
                              <XCircle className="w-3 h-3 text-slate-500" />
                              <span>INACTIVE</span>
                            </>
                          )}
                        </button>
                      </td>

                      {/* Registered Date */}
                      <td className="py-3 px-4 text-slate-400 font-mono text-[11px] whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <Calendar className="w-3.5 h-3.5 text-slate-500" />
                          <span>{new Date(u.created_at).toLocaleDateString()}</span>
                        </div>
                      </td>

                      {/* Actions */}
                      <td className="py-3 px-4 text-right">
                        <button
                          onClick={() => setSelectedUser(u)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyan-950/60 text-cyan-400 border border-cyan-800/60 hover:bg-cyan-900/60 text-xs font-medium transition-all"
                        >
                          <Eye className="w-3.5 h-3.5" />
                          <span>View</span>
                        </button>
                      </td>

                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* User Detail Modal */}
      {selectedUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-xs p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-lg w-full p-6 shadow-2xl space-y-5 animate-in fade-in zoom-in-95 duration-150">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 flex items-center justify-center font-bold text-base">
                  {selectedUser.name.charAt(0)}
                </div>
                <div>
                  <h3 className="text-base font-bold text-white">{selectedUser.name}</h3>
                  <p className="text-xs text-slate-400 font-mono">{selectedUser.email}</p>
                </div>
              </div>
              <button
                onClick={() => setSelectedUser(null)}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="space-y-3 font-mono text-xs">
              <div className="flex items-center justify-between p-3 rounded-xl bg-slate-950 border border-slate-850">
                <span className="text-slate-400">Account ID:</span>
                <span className="text-white font-bold">#{selectedUser.id}</span>
              </div>

              <div className="flex items-center justify-between p-3 rounded-xl bg-slate-950 border border-slate-850">
                <span className="text-slate-400">Role:</span>
                <span className="text-cyan-400 font-bold uppercase">{selectedUser.role}</span>
              </div>

              <div className="flex items-center justify-between p-3 rounded-xl bg-slate-950 border border-slate-850">
                <span className="text-slate-400">Subscription Plan:</span>
                <span className={selectedUser.plan === 'PRO' ? 'text-purple-400 font-bold' : 'text-slate-300 font-bold'}>
                  {selectedUser.plan} TIER
                </span>
              </div>

              <div className="flex items-center justify-between p-3 rounded-xl bg-slate-950 border border-slate-850">
                <span className="text-slate-400">Target Industry:</span>
                <span className="text-white font-bold">{selectedUser.industry || 'Not Specified'}</span>
              </div>

              <div className="flex items-center justify-between p-3 rounded-xl bg-slate-950 border border-slate-850">
                <span className="text-slate-400">Account Status:</span>
                <span className={selectedUser.is_active ? 'text-emerald-400 font-bold' : 'text-rose-400 font-bold'}>
                  {selectedUser.is_active ? 'ACTIVE & VERIFIED' : 'DEACTIVATED'}
                </span>
              </div>

              <div className="flex items-center justify-between p-3 rounded-xl bg-slate-950 border border-slate-850">
                <span className="text-slate-400">Registration Date:</span>
                <span className="text-slate-300 font-bold">{new Date(selectedUser.created_at).toLocaleString()}</span>
              </div>

              <div className="p-3 rounded-xl bg-slate-950 border border-slate-850 flex items-center justify-between">
                <span className="text-slate-400">Password Storage:</span>
                <span className="text-emerald-400 text-[11px] font-bold flex items-center gap-1">
                  <Shield className="w-3.5 h-3.5" />
                  Bcrypt Hash (Plaintext Redacted)
                </span>
              </div>
            </div>

            <div className="pt-2 flex items-center justify-end gap-3 border-t border-slate-800">
              <button
                onClick={() => setSelectedUser(null)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-xl text-xs font-semibold"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
};
