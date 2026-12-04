import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  RotateCcw,
  Plus,
  Search,
  Filter,
  Monitor,
  User,
  Radio,
  FileArchive,
  AlertTriangle,
  CheckCircle2,
  Clock,
  ExternalLink,
  Info,
  X,
  Zap,
  Terminal
} from 'lucide-react';
import { Link } from 'react-router-dom';
import api from '../services/api';

export const ResponsePage = () => {
  const [data, setData] = useState({
    total: 0,
    items: [],
    active_containments_count: 0,
    active_isolated_hosts: [],
    active_disabled_users: [],
    active_blocked_ips: [],
  });
  const [loading, setLoading] = useState(true);
  const [actionFilter, setActionFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  // Dispatch Action Modal State
  const [showDispatchModal, setShowDispatchModal] = useState(false);
  const [dispatchType, setDispatchType] = useState('ISOLATE_HOST');
  const [targetId, setTargetId] = useState('');
  const [incidentId, setIncidentId] = useState('');
  const [notes, setNotes] = useState('');
  const [dispatching, setDispatching] = useState(false);
  const [dispatchError, setDispatchError] = useState(null);

  // Rollback Modal State
  const [rollbackAction, setRollbackAction] = useState(null);
  const [rollbackReason, setRollbackReason] = useState('Host confirmed sanitized and rebooted');
  const [rollingBack, setRollingBack] = useState(false);

  const fetchActions = useCallback(async () => {
    try {
      const res = await api.get('/response/actions');
      setData(res.data);
    } catch (err) {
      console.error('Failed to load response actions:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchActions();
  }, [fetchActions]);

  const handleDispatchAction = async (e) => {
    e.preventDefault();
    if (!targetId.trim()) return;
    setDispatching(true);
    setDispatchError(null);
    try {
      await api.post('/response/actions', {
        action_type: dispatchType,
        target_identifier: targetId.trim(),
        incident_id: incidentId ? parseInt(incidentId, 10) : null,
        execution_notes: notes.trim() || undefined,
      });
      setShowDispatchModal(false);
      setTargetId('');
      setIncidentId('');
      setNotes('');
      fetchActions();
    } catch (err) {
      setDispatchError(err.response?.data?.detail || err.message);
    } finally {
      setDispatching(false);
    }
  };

  const handleConfirmRollback = async () => {
    if (!rollbackAction) return;
    setRollingBack(true);
    try {
      await api.post(`/response/actions/${rollbackAction.id}/rollback`, {
        reason: rollbackReason.trim(),
      });
      setRollbackAction(null);
      fetchActions();
    } catch (err) {
      console.error('Failed to roll back action:', err);
    } finally {
      setRollingBack(false);
    }
  };

  const filteredItems = data.items.filter((item) => {
    const q = search.toLowerCase().trim();
    const matchesSearch =
      !q ||
      item.target_identifier.toLowerCase().includes(q) ||
      item.action_type.toLowerCase().includes(q) ||
      (item.incident_code && item.incident_code.toLowerCase().includes(q)) ||
      item.result_message.toLowerCase().includes(q);

    const matchesAction = actionFilter === 'ALL' || item.action_type === actionFilter;
    const matchesStatus = statusFilter === 'ALL' || item.status === statusFilter;

    return matchesSearch && matchesAction && matchesStatus;
  });

  const getActionBadge = (type) => {
    switch (type) {
      case 'ISOLATE_HOST':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-red-500/10 border border-red-500/30 text-red-400">
            <Monitor className="w-3 h-3" /> Host Isolation
          </span>
        );
      case 'DISABLE_ACCOUNT':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-500/10 border border-amber-500/30 text-amber-400">
            <User className="w-3 h-3" /> Disable Account
          </span>
        );
      case 'REVOKE_SESSIONS':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-purple-500/10 border border-purple-500/30 text-purple-400">
            <RotateCcw className="w-3 h-3" /> Revoke Tokens
          </span>
        );
      case 'BLOCK_IP':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-rose-500/10 border border-rose-500/30 text-rose-400">
            <Radio className="w-3 h-3" /> Perimeter Block
          </span>
        );
      case 'COLLECT_FORENSICS':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-soc-cyan/10 border border-soc-cyan/30 text-soc-cyan">
            <FileArchive className="w-3 h-3" /> Forensic Triage
          </span>
        );
      default:
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300">
            {type}
          </span>
        );
    }
  };

  if (loading) {
    return (
      <div className="py-24 text-center text-slate-400 font-mono text-xs">
        Loading Incident Response Center & Active Containments...
      </div>
    );
  }

  return (
    <div className="space-y-6 pb-12">
      {/* Simulation Lab Disclaimer */}
      <div className="flex items-center justify-between px-4 py-2.5 rounded-xl bg-soc-card border border-soc-border text-xs font-mono">
        <div className="flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-soc-cyan animate-pulse" />
          <span className="font-semibold text-white uppercase tracking-wider">
            Simulated SOC Containment Boundary:
          </span>
          <span className="text-slate-400">
            Remediation commands run within the AttackTrace sandbox. Live production EDR or firewalls are not altered.
          </span>
        </div>
        <span className="text-[10px] text-soc-cyan font-bold bg-soc-cyan/10 px-2 py-0.5 rounded border border-soc-cyan/20">
          EDR / Firewall Simulator
        </span>
      </div>

      {/* Header and Quick Dispatch Trigger */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-soc-cyan" />
            Incident Response Center
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Simulated host network isolation, account revocation, firewall drops, and forensic artifact collection
          </p>
        </div>

        <button
          onClick={() => setShowDispatchModal(true)}
          className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 transition-colors shadow-md shadow-soc-cyan/10"
        >
          <Plus className="w-4 h-4" />
          <span>Dispatch Containment Action</span>
        </button>
      </div>

      {/* Active Containments KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 bg-soc-card p-4 rounded-xl border border-soc-border">
        {/* Active Isolated Hosts */}
        <div>
          <span className="text-[10px] text-slate-500 block uppercase font-mono flex items-center gap-1">
            <Monitor className="w-3 h-3 text-red-400" /> Isolated Hosts
          </span>
          <span className="text-2xl font-bold font-mono text-red-400 mt-0.5 block">
            {data.active_isolated_hosts.length}
          </span>
          <div className="mt-1 flex flex-wrap gap-1">
            {data.active_isolated_hosts.length > 0 ? (
              data.active_isolated_hosts.map((h) => (
                <span key={h} className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-red-500/10 text-red-300 border border-red-500/20">
                  {h}
                </span>
              ))
            ) : (
              <span className="text-[11px] text-slate-500">None currently isolated</span>
            )}
          </div>
        </div>

        {/* Active Disabled Users */}
        <div>
          <span className="text-[10px] text-slate-500 block uppercase font-mono flex items-center gap-1">
            <User className="w-3 h-3 text-amber-400" /> Disabled Accounts
          </span>
          <span className="text-2xl font-bold font-mono text-amber-400 mt-0.5 block">
            {data.active_disabled_users.length}
          </span>
          <div className="mt-1 flex flex-wrap gap-1">
            {data.active_disabled_users.length > 0 ? (
              data.active_disabled_users.map((u) => (
                <span key={u} className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-amber-500/10 text-amber-300 border border-amber-500/20">
                  {u}
                </span>
              ))
            ) : (
              <span className="text-[11px] text-slate-500">None currently locked</span>
            )}
          </div>
        </div>

        {/* Active Blocked IPs */}
        <div>
          <span className="text-[10px] text-slate-500 block uppercase font-mono flex items-center gap-1">
            <Radio className="w-3 h-3 text-rose-400" /> Blocked C2 IPs
          </span>
          <span className="text-2xl font-bold font-mono text-rose-400 mt-0.5 block">
            {data.active_blocked_ips.length}
          </span>
          <div className="mt-1 flex flex-wrap gap-1">
            {data.active_blocked_ips.length > 0 ? (
              data.active_blocked_ips.map((ip) => (
                <span key={ip} className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-rose-500/10 text-rose-300 border border-rose-500/20">
                  {ip}
                </span>
              ))
            ) : (
              <span className="text-[11px] text-slate-500">None on firewall drop</span>
            )}
          </div>
        </div>

        {/* Total Historical Actions */}
        <div>
          <span className="text-[10px] text-slate-500 block uppercase font-mono flex items-center gap-1">
            <ShieldCheck className="w-3 h-3 text-soc-cyan" /> Total Operations
          </span>
          <span className="text-2xl font-bold font-mono text-white mt-0.5 block">
            {data.total}
          </span>
          <span className="text-[11px] text-slate-400 mt-1 block">
            {data.active_containments_count} Active Containments
          </span>
        </div>
      </div>

      {/* Filter and Search Ribbon */}
      <div className="p-3.5 rounded-xl bg-soc-card border border-soc-border flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-sm">
          <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-400" />
          <input
            type="text"
            placeholder="Search target host, user, IP, or result..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-soc-bg border border-soc-border rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-cyan"
          />
        </div>

        <div className="flex items-center gap-3 text-xs">
          {/* Action Type filter */}
          <div className="flex items-center gap-1.5">
            <span className="text-slate-400">Action:</span>
            <select
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              className="bg-soc-bg border border-soc-border rounded-lg px-2.5 py-1 text-slate-200 font-mono text-xs focus:outline-none focus:border-soc-cyan"
            >
              <option value="ALL">All Actions</option>
              <option value="ISOLATE_HOST">Host Isolation</option>
              <option value="DISABLE_ACCOUNT">Disable Account</option>
              <option value="REVOKE_SESSIONS">Revoke Sessions</option>
              <option value="BLOCK_IP">Block IP</option>
              <option value="COLLECT_FORENSICS">Collect Forensics</option>
            </select>
          </div>

          {/* Status filter */}
          <div className="flex items-center gap-1.5">
            <span className="text-slate-400">Status:</span>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="bg-soc-bg border border-soc-border rounded-lg px-2.5 py-1 text-slate-200 font-mono text-xs focus:outline-none focus:border-soc-cyan"
            >
              <option value="ALL">All Status</option>
              <option value="EXECUTED">EXECUTED</option>
              <option value="ROLLED_BACK">ROLLED_BACK</option>
            </select>
          </div>
        </div>
      </div>

      {/* Response Actions History Table */}
      <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden shadow-lg">
        <table className="w-full text-left text-xs">
          <thead className="bg-soc-bg/80 border-b border-soc-border text-slate-400 font-mono text-[11px] uppercase">
            <tr>
              <th className="py-2.5 px-3">Timestamp (UTC)</th>
              <th className="py-2.5 px-3">Action Type</th>
              <th className="py-2.5 px-3">Target</th>
              <th className="py-2.5 px-3">Incident</th>
              <th className="py-2.5 px-3">Analyst</th>
              <th className="py-2.5 px-3">Status</th>
              <th className="py-2.5 px-3">Simulated Result Message</th>
              <th className="py-2.5 px-3 text-center">Controls</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-soc-border">
            {filteredItems.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-8 text-center text-slate-500 font-mono">
                  No response actions found matching filters.
                </td>
              </tr>
            ) : (
              filteredItems.map((item) => {
                const isExecuted = item.status === 'EXECUTED';
                const canRollback = isExecuted && ['ISOLATE_HOST', 'DISABLE_ACCOUNT', 'BLOCK_IP'].includes(item.action_type);

                return (
                  <tr key={item.id} className="hover:bg-soc-hover/50 transition-colors">
                    <td className="py-2.5 px-3 font-mono text-slate-400 whitespace-nowrap">
                      {new Date(item.executed_at).toISOString().slice(11, 19)}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      {getActionBadge(item.action_type)}
                    </td>
                    <td className="py-2.5 px-3 font-mono font-bold text-white whitespace-nowrap">
                      {item.target_identifier}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">
                      {item.incident_code ? (
                        <Link
                          to={`/incidents/${item.incident_id}`}
                          className="text-soc-cyan hover:underline inline-flex items-center gap-1"
                        >
                          {item.incident_code}
                          <ExternalLink className="w-2.5 h-2.5 opacity-70" />
                        </Link>
                      ) : (
                        <span className="text-slate-500">-</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">
                      {item.executed_by_name}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      {item.status === 'EXECUTED' ? (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
                          ACTIVE
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-400">
                          ROLLED_BACK
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 font-sans max-w-md truncate" title={item.result_message}>
                      {item.result_message}
                    </td>
                    <td className="py-2.5 px-3 text-center whitespace-nowrap">
                      {canRollback ? (
                        <button
                          onClick={() => setRollbackAction(item)}
                          className="px-2.5 py-1 rounded-md bg-amber-500/10 hover:bg-amber-500/20 text-amber-400 border border-amber-500/30 text-[11px] font-semibold transition-colors inline-flex items-center gap-1"
                          title="Undo and reverse containment"
                        >
                          <RotateCcw className="w-3 h-3" />
                          <span>Rollback</span>
                        </button>
                      ) : (
                        <span className="text-[11px] text-slate-600 font-mono">-</span>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* DISPATCH CONTAINMENT ACTION MODAL */}
      {showDispatchModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-soc-card border border-soc-border rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-soc-border">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-soc-cyan" />
                Dispatch Containment Action
              </h3>
              <button
                onClick={() => setShowDispatchModal(false)}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleDispatchAction} className="space-y-4 text-xs">
              {dispatchError && (
                <div className="p-2.5 rounded-lg bg-red-500/10 border border-red-500/30 text-red-300 text-xs">
                  {dispatchError}
                </div>
              )}

              {/* Action Type */}
              <div className="space-y-1">
                <label className="text-slate-300 font-medium block">Remediation Action Type</label>
                <select
                  value={dispatchType}
                  onChange={(e) => setDispatchType(e.target.value)}
                  className="w-full bg-soc-bg border border-soc-border rounded-lg px-3 py-2 text-slate-200 font-mono text-xs focus:outline-none focus:border-soc-cyan"
                >
                  <option value="ISOLATE_HOST">ISOLATE_HOST — Network isolate workstation via EDR</option>
                  <option value="DISABLE_ACCOUNT">DISABLE_ACCOUNT — Lock compromised Active Directory user</option>
                  <option value="REVOKE_SESSIONS">REVOKE_SESSIONS — Revoke OAuth & Kerberos session tokens</option>
                  <option value="BLOCK_IP">BLOCK_IP — Deploy perimeter firewall egress block</option>
                  <option value="COLLECT_FORENSICS">COLLECT_FORENSICS — Dispatch memory & disk triage collector</option>
                </select>
              </div>

              {/* Target Identifier */}
              <div className="space-y-1">
                <label className="text-slate-300 font-medium block">
                  Target Identifier (Host, Username, or IP)
                </label>
                <input
                  type="text"
                  required
                  placeholder={
                    dispatchType === 'ISOLATE_HOST' || dispatchType === 'COLLECT_FORENSICS'
                      ? 'e.g. WKSTN-FIN-04'
                      : dispatchType === 'BLOCK_IP'
                      ? 'e.g. 185.220.101.45'
                      : 'e.g. jdoe'
                  }
                  value={targetId}
                  onChange={(e) => setTargetId(e.target.value)}
                  className="w-full bg-soc-bg border border-soc-border rounded-lg px-3 py-2 text-slate-200 font-mono text-xs focus:outline-none focus:border-soc-cyan"
                />
              </div>

              {/* Optional Incident ID */}
              <div className="space-y-1">
                <label className="text-slate-300 font-medium block">
                  Associated Incident ID (Optional)
                </label>
                <input
                  type="number"
                  placeholder="e.g. 1"
                  value={incidentId}
                  onChange={(e) => setIncidentId(e.target.value)}
                  className="w-full bg-soc-bg border border-soc-border rounded-lg px-3 py-2 text-slate-200 font-mono text-xs focus:outline-none focus:border-soc-cyan"
                />
              </div>

              {/* Notes */}
              <div className="space-y-1">
                <label className="text-slate-300 font-medium block">Analyst Justification / Notes</label>
                <textarea
                  rows={2}
                  placeholder="Reason for containment and forensic rationale..."
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  className="w-full bg-soc-bg border border-soc-border rounded-lg p-2 text-slate-200 text-xs focus:outline-none focus:border-soc-cyan"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-2 border-t border-soc-border">
                <button
                  type="button"
                  onClick={() => setShowDispatchModal(false)}
                  className="px-3 py-1.5 rounded-lg text-slate-400 hover:text-white"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={dispatching || !targetId.trim()}
                  className="px-4 py-2 rounded-lg bg-soc-cyan text-slate-950 font-bold hover:bg-cyan-400 transition-colors disabled:opacity-40"
                >
                  {dispatching ? 'Executing...' : 'Dispatch Action'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ROLLBACK CONFIRMATION MODAL */}
      {rollbackAction && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-soc-card border border-soc-border rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="flex items-center gap-2 text-amber-400">
              <RotateCcw className="w-5 h-5" />
              <h3 className="text-sm font-bold text-white">
                Confirm Remediation Rollback
              </h3>
            </div>

            <p className="text-xs text-slate-300">
              Are you sure you want to reverse <span className="font-mono font-bold text-white">{rollbackAction.action_type}</span> for target <span className="font-mono font-bold text-soc-cyan">{rollbackAction.target_identifier}</span>?
            </p>

            <div className="space-y-1">
              <label className="text-slate-400 text-xs block">Rollback Justification</label>
              <input
                type="text"
                value={rollbackReason}
                onChange={(e) => setRollbackReason(e.target.value)}
                className="w-full bg-soc-bg border border-soc-border rounded-lg px-3 py-2 text-slate-200 text-xs focus:outline-none focus:border-soc-cyan"
              />
            </div>

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-soc-border text-xs">
              <button
                onClick={() => setRollbackAction(null)}
                className="px-3 py-1.5 rounded-lg text-slate-400 hover:text-white"
              >
                Cancel
              </button>
              <button
                onClick={handleConfirmRollback}
                disabled={rollingBack}
                className="px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold transition-colors disabled:opacity-50"
              >
                {rollingBack ? 'Reversing...' : 'Confirm Rollback'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
export default ResponsePage;
