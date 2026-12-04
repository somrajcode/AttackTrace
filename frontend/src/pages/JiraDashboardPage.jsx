import React, { useState, useEffect, useCallback } from 'react';
import { Link } from 'react-router-dom';
import {
  Kanban,
  List,
  RefreshCw,
  Search,
  ExternalLink,
  Clock,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Plus,
  Send,
  User,
  ArrowRight,
  SlidersHorizontal,
  X,
  MessageSquare,
  ShieldAlert,
  ChevronLeft,
  ChevronRight,
  Link2Off
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  Legend
} from 'recharts';
import api from '../services/api';

const KANBAN_COLUMNS = [
  { id: 'TO_DO', label: 'To Do / Triage', accent: 'border-t-slate-400' },
  { id: 'IN_PROGRESS', label: 'In Progress', accent: 'border-t-soc-cyan' },
  { id: 'ESCALATED', label: 'Escalated Tier 2', accent: 'border-t-amber-500' },
  { id: 'CONTAINMENT', label: 'Containment', accent: 'border-t-purple-500' },
  { id: 'DONE', label: 'Resolved / Done', accent: 'border-t-emerald-500' },
];

export const JiraDashboardPage = () => {
  const [configStatus, setConfigStatus] = useState(null);
  const [dashboard, setDashboard] = useState(null);
  const [ticketsData, setTicketsData] = useState({ items: [], total: 0, limit: 25, offset: 0 });
  const [viewMode, setViewMode] = useState('kanban'); // kanban | list
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [syncMessage, setSyncMessage] = useState(null);

  // Filters & Pagination
  const [search, setSearch] = useState('');
  const [columnFilter, setColumnFilter] = useState('');
  const [priorityFilter, setPriorityFilter] = useState('');
  const [assigneeFilter, setAssigneeFilter] = useState('');
  const [offset, setOffset] = useState(0);
  const limit = 25;

  // Ticket Detail Drawer
  const [selectedTicketKey, setSelectedTicketKey] = useState(null);
  const [ticketDetail, setTicketDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [assignableUsers, setAssignableUsers] = useState([]);
  const [selectedTransitionId, setSelectedTransitionId] = useState('');
  const [transitionComment, setTransitionComment] = useState('');
  const [transitioning, setTransitioning] = useState(false);
  const [newComment, setNewComment] = useState('');
  const [postingComment, setPostingComment] = useState(false);
  const [assigning, setAssigning] = useState(false);

  // One-Click Escalate Modal
  const [showEscalateModal, setShowEscalateModal] = useState(false);
  const [unlinkedIncidents, setUnlinkedIncidents] = useState([]);
  const [escalateIncidentId, setEscalateIncidentId] = useState('');
  const [escalateIssueType, setEscalateIssueType] = useState('Task');
  const [escalatePriority, setEscalatePriority] = useState('');
  const [escalateNotes, setEscalateNotes] = useState('');
  const [escalating, setEscalating] = useState(false);
  const [escalateError, setEscalateError] = useState(null);

  const fetchAll = useCallback(async () => {
    try {
      const params = { limit, offset };
      if (search.trim()) params.search = search.trim();
      if (columnFilter) params.board_column = columnFilter;
      if (priorityFilter) params.priority = priorityFilter;
      if (assigneeFilter.trim()) params.assignee = assigneeFilter.trim();

      const [cfgRes, dashRes, tktRes] = await Promise.all([
        api.get('/jira/config-status'),
        api.get('/jira/dashboard'),
        api.get('/jira/tickets', { params }),
      ]);
      setConfigStatus(cfgRes.data);
      setDashboard(dashRes.data);
      setTicketsData(tktRes.data);
    } catch (err) {
      console.error('Failed to load Jira dashboard:', err);
    } finally {
      setLoading(false);
    }
  }, [limit, offset, search, columnFilter, priorityFilter, assigneeFilter]);

  useEffect(() => {
    fetchAll();
  }, [fetchAll]);

  const handleManualSync = async () => {
    setSyncing(true);
    setSyncMessage(null);
    try {
      const res = await api.post('/jira/sync');
      const d = res.data;
      setSyncMessage({
        type: d.success ? 'success' : 'warning',
        text: `${d.message} Updated ${d.incidents_updated} linked incident(s). Retried ${d.pending_comments_retried} pending comment(s).`,
      });
      fetchAll();
    } catch (err) {
      setSyncMessage({
        type: 'error',
        text: err.response?.data?.detail || 'Failed to synchronize with Jira Cloud.',
      });
    } finally {
      setSyncing(false);
    }
  };

  const openTicketDrawer = async (ticketKey, refresh = false) => {
    setSelectedTicketKey(ticketKey);
    setDetailLoading(true);
    setSelectedTransitionId('');
    setTransitionComment('');
    try {
      const res = await api.get(`/jira/tickets/${ticketKey}`, {
        params: { refresh },
      });
      setTicketDetail(res.data);
      if (res.data.available_transitions?.length > 0) {
        setSelectedTransitionId(res.data.available_transitions[0].id);
      }
      if (configStatus?.configured) {
        api.get('/jira/assignable-users')
          .then((uRes) => setAssignableUsers(uRes.data || []))
          .catch(() => setAssignableUsers([]));
      }
    } catch (err) {
      setSyncMessage({
        type: 'error',
        text: err.response?.data?.detail || `Failed to load Jira ticket ${ticketKey}.`,
      });
    } finally {
      setDetailLoading(false);
    }
  };

  const handleExecuteTransition = async (e) => {
    e.preventDefault();
    if (!selectedTicketKey || !selectedTransitionId) return;
    setTransitioning(true);
    try {
      await api.post(`/jira/tickets/${selectedTicketKey}/transition`, {
        transition_id: selectedTransitionId,
        comment: transitionComment.trim() || null,
      });
      await openTicketDrawer(selectedTicketKey, false);
      fetchAll();
    } catch (err) {
      setSyncMessage({
        type: 'error',
        text: err.response?.data?.detail || 'Failed to transition Jira issue.',
      });
    } finally {
      setTransitioning(false);
    }
  };

  const handleAssignUser = async (accountId) => {
    if (!selectedTicketKey) return;
    setAssigning(true);
    try {
      await api.post(`/jira/tickets/${selectedTicketKey}/assign`, {
        account_id: accountId || null,
      });
      await openTicketDrawer(selectedTicketKey, false);
      fetchAll();
    } catch (err) {
      setSyncMessage({
        type: 'error',
        text: err.response?.data?.detail || 'Failed to assign Jira ticket.',
      });
    } finally {
      setAssigning(false);
    }
  };

  const handlePostComment = async (e) => {
    e.preventDefault();
    if (!selectedTicketKey || !newComment.trim()) return;
    setPostingComment(true);
    try {
      await api.post(`/jira/tickets/${selectedTicketKey}/comments`, {
        body: newComment.trim(),
      });
      setNewComment('');
      await openTicketDrawer(selectedTicketKey, false);
      fetchAll();
    } catch (err) {
      setSyncMessage({
        type: 'error',
        text: err.response?.data?.detail || 'Failed to post comment.',
      });
    } finally {
      setPostingComment(false);
    }
  };

  const openEscalateModal = async () => {
    setShowEscalateModal(true);
    setEscalateError(null);
    try {
      const res = await api.get('/incidents', { params: { limit: 50 } });
      const candidates = (res.data.items || []).filter((inc) => !inc.jira_issue_key);
      setUnlinkedIncidents(candidates);
      if (candidates.length > 0) {
        setEscalateIncidentId(String(candidates[0].id));
      }
    } catch (err) {
      console.error('Failed to load incidents for escalation:', err);
    }
  };

  const handleEscalateSubmit = async (e) => {
    e.preventDefault();
    if (!escalateIncidentId) return;
    setEscalating(true);
    setEscalateError(null);
    try {
      const res = await api.post('/jira/escalate', {
        incident_id: parseInt(escalateIncidentId, 10),
        issue_type: escalateIssueType.trim() || 'Task',
        priority: escalatePriority || null,
        additional_notes: escalateNotes.trim() || null,
      });
      setShowEscalateModal(false);
      setEscalateNotes('');
      setSyncMessage({ type: 'success', text: res.data.message });
      fetchAll();
    } catch (err) {
      setEscalateError(err.response?.data?.detail || 'Failed to escalate incident to Jira Cloud.');
    } finally {
      setEscalating(false);
    }
  };

  const formatTimestamp = (ts) => {
    if (!ts) return 'Never synced';
    const d = new Date(ts);
    return isNaN(d.getTime()) ? String(ts) : d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  };

  const getSlaBadge = (slaStatus) => {
    switch (slaStatus) {
      case 'BREACHED':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-red-500/15 border border-red-500/30 text-red-400">SLA BREACHED</span>;
      case 'AT_RISK':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-500/15 border border-amber-500/30 text-amber-400">SLA AT RISK</span>;
      case 'MET':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-500/15 border border-emerald-500/30 text-emerald-400">SLA MET</span>;
      default:
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-soc-cyan/10 border border-soc-cyan/30 text-soc-cyan">ON TRACK</span>;
    }
  };

  const getPriorityBadge = (prio) => {
    const p = (prio || 'Medium').toLowerCase();
    if (p.includes('highest') || p.includes('critical')) {
      return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-red-500/15 text-red-400 border border-red-500/30">{prio}</span>;
    }
    if (p.includes('high')) {
      return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-orange-500/15 text-orange-400 border border-orange-500/30">{prio}</span>;
    }
    if (p.includes('medium')) {
      return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-500/15 text-amber-400 border border-amber-500/30">{prio}</span>;
    }
    return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-blue-500/15 text-blue-400 border border-blue-500/30">{prio}</span>;
  };

  if (loading) {
    return (
      <div className="py-24 text-center text-slate-400 font-mono text-xs">
        <RefreshCw className="w-6 h-6 animate-spin mx-auto mb-2 text-soc-cyan" />
        Loading Live Jira Operations Dashboard...
      </div>
    );
  }

  const isConfigured = !!configStatus?.configured;
  const tickets = ticketsData.items || [];
  const totalPages = Math.max(1, Math.ceil((ticketsData.total || 0) / limit));
  const currentPage = Math.floor(offset / limit) + 1;

  return (
    <div className="space-y-6 pb-12">
      {/* Live Integration & Last Sync Banner */}
      <div
        className={`flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-4 py-2.5 rounded-xl border text-xs font-mono ${
          isConfigured
            ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
            : 'bg-red-500/10 border-red-500/30 text-red-300'
        }`}
      >
        <div className="flex items-center gap-2">
          {isConfigured ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          ) : (
            <Link2Off className="w-4 h-4 text-red-400 shrink-0" />
          )}
          <span className="font-bold uppercase">
            {isConfigured
              ? `Live Jira Cloud Connected (${configStatus.project_key})`
              : 'Jira Cloud Disconnected — Configuration Required'}
          </span>
          {configStatus?.base_url && (
            <span className="text-slate-300 hidden md:inline">• {configStatus.base_url}</span>
          )}
        </div>
        <div className="flex items-center gap-2 text-[11px] text-slate-300">
          <Clock className="w-3.5 h-3.5" />
          <span>Last Synchronized: {formatTimestamp(dashboard?.last_synced_at)}</span>
        </div>
      </div>

      {/* Header & Controls */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Kanban className="w-5 h-5 text-soc-cyan" />
            Jira SecOps Operations Dashboard
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Live Atlassian Jira Cloud incident ticketing, SLA compliance, workflow transitions, and Tier 1/Tier 2 escalation queue
          </p>
        </div>

        <div className="flex items-center flex-wrap gap-2.5">
          {/* Kanban / List Toggle */}
          <div className="inline-flex rounded-lg border border-soc-border bg-soc-card p-0.5 text-xs">
            <button
              onClick={() => setViewMode('kanban')}
              className={`flex items-center gap-1.5 px-3 py-1 rounded-md font-medium transition-colors ${
                viewMode === 'kanban'
                  ? 'bg-soc-cyan text-slate-950 font-bold'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <Kanban className="w-3.5 h-3.5" />
              Kanban
            </button>
            <button
              onClick={() => setViewMode('list')}
              className={`flex items-center gap-1.5 px-3 py-1 rounded-md font-medium transition-colors ${
                viewMode === 'list'
                  ? 'bg-soc-cyan text-slate-950 font-bold'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <List className="w-3.5 h-3.5" />
              List
            </button>
          </div>

          <button
            onClick={openEscalateModal}
            disabled={!isConfigured}
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 transition-colors disabled:opacity-40"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Escalate Incident</span>
          </button>

          <button
            onClick={handleManualSync}
            disabled={!isConfigured || syncing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-card hover:bg-soc-hover border border-soc-border text-xs font-medium text-slate-200 transition-colors disabled:opacity-40"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-soc-cyan ${syncing ? 'animate-spin' : ''}`} />
            <span>{syncing ? 'Syncing Jira...' : 'Sync from Jira'}</span>
          </button>
        </div>
      </div>

      {/* Sync / Error Alert Banner */}
      {syncMessage && (
        <div
          className={`p-3 rounded-lg text-xs font-medium flex items-center justify-between border ${
            syncMessage.type === 'success'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              : syncMessage.type === 'warning'
              ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
              : 'bg-red-500/10 border-red-500/30 text-red-300'
          }`}
        >
          <span>{syncMessage.text}</span>
          <button onClick={() => setSyncMessage(null)} className="ml-3 text-slate-400 hover:text-white">
            ✕
          </button>
        </div>
      )}

      {/* Disconnected State Callout when Jira credentials are missing */}
      {!isConfigured && (
        <div className="p-8 rounded-2xl bg-soc-card border border-soc-border text-center space-y-4">
          <div className="w-12 h-12 rounded-xl bg-red-500/10 border border-red-500/30 flex items-center justify-center mx-auto text-red-400">
            <Link2Off className="w-6 h-6" />
          </div>
          <h2 className="text-base font-bold text-white">Atlassian Jira Cloud Not Configured</h2>
          <p className="text-xs text-slate-400 max-w-xl mx-auto leading-relaxed">
            AttackTrace connects exclusively to a real Atlassian Jira Cloud project and never substitutes simulated Jira data.
            Configure <code className="text-soc-cyan font-mono">JIRA_BASE_URL</code>, <code className="text-soc-cyan font-mono">JIRA_USER_EMAIL</code>,{' '}
            <code className="text-soc-cyan font-mono">JIRA_API_TOKEN</code>, and <code className="text-soc-cyan font-mono">JIRA_PROJECT_KEY</code> in{' '}
            <code className="text-slate-300 font-mono">backend/.env</code> to enable ticketing.
          </p>
          {configStatus?.missing_fields?.length > 0 && (
            <div className="flex flex-wrap justify-center gap-2 pt-1">
              {configStatus.missing_fields.map((f) => (
                <span key={f} className="px-2.5 py-1 rounded bg-red-500/10 border border-red-500/20 text-[11px] font-mono text-red-300">
                  Missing: {f}
                </span>
              ))}
            </div>
          )}
          {configStatus?.configuration_error && (
            <p className="text-xs text-red-400 font-mono">{configStatus.configuration_error}</p>
          )}
          <div className="pt-2">
            <Link
              to="/settings"
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-soc-hover border border-soc-border text-xs font-semibold text-slate-200 hover:border-soc-cyan"
            >
              Inspect Integration Settings
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        </div>
      )}

      {/* Jira Dashboard Gadgets Row */}
      {dashboard && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            {/* Gadget 1: SLA Compliance & Breach Tracker */}
            <div className="p-4 rounded-xl bg-soc-card border border-soc-border space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold text-white flex items-center gap-1.5">
                  <Clock className="w-4 h-4 text-soc-cyan" />
                  SLA Compliance Tracker
                </h3>
                <span className="font-mono text-xs font-bold text-soc-cyan">
                  {dashboard.sla_summary.compliance_percentage !== null
                    ? `${dashboard.sla_summary.compliance_percentage}%`
                    : 'N/A'}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                <div className="p-2 rounded bg-soc-bg border border-soc-border">
                  <span className="text-[10px] text-slate-400 block">On Track</span>
                  <span className="text-base font-bold text-soc-cyan">{dashboard.sla_summary.on_track}</span>
                </div>
                <div className="p-2 rounded bg-soc-bg border border-soc-border">
                  <span className="text-[10px] text-slate-400 block">At Risk (&lt;1h)</span>
                  <span className="text-base font-bold text-amber-400">{dashboard.sla_summary.at_risk}</span>
                </div>
                <div className="p-2 rounded bg-soc-bg border border-soc-border">
                  <span className="text-[10px] text-slate-400 block">Breached</span>
                  <span className="text-base font-bold text-red-400">{dashboard.sla_summary.breached}</span>
                </div>
                <div className="p-2 rounded bg-soc-bg border border-soc-border">
                  <span className="text-[10px] text-slate-400 block">Met &amp; Resolved</span>
                  <span className="text-base font-bold text-emerald-400">{dashboard.sla_summary.met_resolved}</span>
                </div>
              </div>
            </div>

            {/* Gadget 2: Created vs Resolved Chart */}
            <div className="p-4 rounded-xl bg-soc-card border border-soc-border space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold text-white">Created vs. Resolved (7d)</h3>
                <span className="text-[10px] font-mono text-slate-400">
                  {dashboard.open_tickets} Open / {dashboard.resolved_tickets} Done
                </span>
              </div>
              <div className="h-36 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={dashboard.created_vs_resolved || []} margin={{ top: 5, right: 5, left: -25, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" vertical={false} />
                    <XAxis dataKey="date" tickFormatter={(v) => v.slice(5)} stroke="#64748b" fontSize={10} />
                    <YAxis allowDecimals={false} stroke="#64748b" fontSize={10} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#111827',
                        borderColor: '#1f2937',
                        borderRadius: '8px',
                        fontSize: '11px',
                        color: '#f8fafc',
                      }}
                    />
                    <Bar dataKey="created" name="Created" fill="#06b6d4" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="resolved" name="Resolved" fill="#10b981" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Gadget 3: Priority Breakdown */}
            <div className="p-4 rounded-xl bg-soc-card border border-soc-border space-y-2.5">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold text-white flex items-center gap-1.5">
                  <AlertTriangle className="w-4 h-4 text-amber-400" />
                  Priority Breakdown
                </h3>
                <span className="text-[10px] font-mono text-slate-400">
                  Total: {dashboard.total_tickets}
                </span>
              </div>
              {dashboard.priority_breakdown?.length > 0 ? (
                <div className="space-y-2 pt-1">
                  {dashboard.priority_breakdown.map((p) => {
                    const pct = Math.round((p.count / (dashboard.total_tickets || 1)) * 100);
                    return (
                      <div key={p.name} className="space-y-1">
                        <div className="flex justify-between text-xs">
                          <span className="text-slate-300 font-medium">{p.name}</span>
                          <span className="font-mono text-slate-400 text-[11px]">{p.count} ({pct}%)</span>
                        </div>
                        <div className="w-full bg-slate-800 rounded-full h-1.5">
                          <div className="h-full rounded-full bg-soc-cyan" style={{ width: `${Math.max(pct, 6)}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p className="text-xs text-slate-500 font-mono py-8 text-center">No synchronized issues yet.</p>
              )}
            </div>

            {/* Gadget 4: Assignee Workload */}
            <div className="p-4 rounded-xl bg-soc-card border border-soc-border space-y-2.5">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold text-white flex items-center gap-1.5">
                  <User className="w-4 h-4 text-purple-400" />
                  Assignee Workload
                </h3>
                {dashboard.partial_failure_count > 0 && (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                    {dashboard.partial_failure_count} Retry Pending
                  </span>
                )}
              </div>
              {dashboard.assignee_workload?.length > 0 ? (
                <div className="space-y-2 pt-1 max-h-36 overflow-y-auto pr-1">
                  {dashboard.assignee_workload.map((a) => (
                    <div
                      key={a.name}
                      className="flex items-center justify-between p-2 rounded-lg bg-soc-bg border border-soc-border text-xs"
                    >
                      <span className="text-slate-200 truncate font-medium">{a.name}</span>
                      <span className="font-mono text-soc-cyan font-bold">{a.count}</span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-500 font-mono py-8 text-center">No assignees synchronized.</p>
              )}
            </div>
          </div>

          {/* Search & Filters Ribbon */}
          <div className="p-3.5 rounded-xl bg-soc-card border border-soc-border flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-400" />
              <input
                type="text"
                placeholder="Search Jira key (e.g. SEC-12), summary, status, or assignee..."
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setOffset(0);
                }}
                className="w-full bg-soc-bg border border-soc-border rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-cyan"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2.5 text-xs">
              <SlidersHorizontal className="w-3.5 h-3.5 text-slate-400" />
              <select
                value={columnFilter}
                onChange={(e) => {
                  setColumnFilter(e.target.value);
                  setOffset(0);
                }}
                className="bg-soc-bg border border-soc-border rounded-lg px-2.5 py-1.5 text-slate-200 font-mono text-xs"
              >
                <option value="">All Columns</option>
                {KANBAN_COLUMNS.map((c) => (
                  <option key={c.id} value={c.id}>{c.label}</option>
                ))}
              </select>

              <select
                value={priorityFilter}
                onChange={(e) => {
                  setPriorityFilter(e.target.value);
                  setOffset(0);
                }}
                className="bg-soc-bg border border-soc-border rounded-lg px-2.5 py-1.5 text-slate-200 font-mono text-xs"
              >
                <option value="">All Priorities</option>
                <option value="Highest">Highest</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>

              <input
                type="text"
                placeholder="Assignee filter..."
                value={assigneeFilter}
                onChange={(e) => {
                  setAssigneeFilter(e.target.value);
                  setOffset(0);
                }}
                className="bg-soc-bg border border-soc-border rounded-lg px-2.5 py-1.5 text-xs text-slate-200 w-36"
              />
            </div>
          </div>

          {/* VIEW 1: INTERACTIVE 5-COLUMN KANBAN BOARD */}
          {viewMode === 'kanban' ? (
            <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-5 gap-3.5">
              {KANBAN_COLUMNS.map((col) => {
                const colTickets = tickets.filter((t) => t.board_column === col.id);
                return (
                  <div
                    key={col.id}
                    className={`rounded-xl bg-soc-card border border-soc-border border-t-4 ${col.accent} flex flex-col min-h-[420px]`}
                  >
                    <div className="p-3 border-b border-soc-border flex items-center justify-between">
                      <span className="text-xs font-bold text-white uppercase tracking-wide">
                        {col.label}
                      </span>
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-soc-bg border border-soc-border text-slate-300">
                        {colTickets.length}
                      </span>
                    </div>

                    <div className="p-2.5 space-y-2.5 flex-1 overflow-y-auto max-h-[560px]">
                      {colTickets.length === 0 ? (
                        <p className="text-[11px] text-slate-500 font-mono text-center py-8">
                          No tickets in column
                        </p>
                      ) : (
                        colTickets.map((t) => (
                          <div
                            key={t.jira_issue_key}
                            onClick={() => openTicketDrawer(t.jira_issue_key, false)}
                            className="p-3 rounded-lg bg-soc-bg/80 border border-soc-border hover:border-soc-cyan cursor-pointer transition-all space-y-2"
                          >
                            <div className="flex items-center justify-between gap-1">
                              <span className="font-mono text-xs font-bold text-soc-cyan">
                                {t.jira_issue_key}
                              </span>
                              {getPriorityBadge(t.priority_name)}
                            </div>

                            <p className="text-xs font-semibold text-slate-200 line-clamp-2 leading-snug">
                              {t.summary}
                            </p>

                            <div className="flex flex-wrap items-center gap-1.5">
                              {getSlaBadge(t.sla_status)}
                              {t.incident_code && (
                                <Link
                                  to={`/incidents/${t.incident_id}`}
                                  onClick={(e) => e.stopPropagation()}
                                  className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-purple-500/10 border border-purple-500/30 text-purple-300 hover:underline"
                                >
                                  {t.incident_code}
                                </Link>
                              )}
                            </div>

                            <div className="pt-1.5 border-t border-soc-border/60 flex items-center justify-between text-[10px] font-mono text-slate-400">
                              <span className="truncate">{t.assignee_display_name || 'Unassigned'}</span>
                              <span>{t.status_name}</span>
                            </div>

                            {t.sync_status !== 'SYNCED' && (
                              <div className="text-[10px] font-mono text-amber-400">
                                ⚠ {t.pending_comments_count} comment(s) pending sync
                              </div>
                            )}
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            /* VIEW 2: LIST VIEW WITH PAGINATION */
            <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden shadow-lg">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-soc-bg/80 border-b border-soc-border text-slate-400 font-mono text-[11px] uppercase">
                    <tr>
                      <th className="py-2.5 px-3">Jira Key</th>
                      <th className="py-2.5 px-3">Summary</th>
                      <th className="py-2.5 px-3">Jira Status</th>
                      <th className="py-2.5 px-3">Priority</th>
                      <th className="py-2.5 px-3">SLA</th>
                      <th className="py-2.5 px-3">Assignee</th>
                      <th className="py-2.5 px-3">Linked Incident</th>
                      <th className="py-2.5 px-3 text-right">Sync</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-soc-border">
                    {tickets.length === 0 ? (
                      <tr>
                        <td colSpan={8} className="py-12 text-center text-slate-500 font-mono">
                          {isConfigured
                            ? 'No Jira issues synchronized yet. Click "Sync from Jira" or escalate an incident.'
                            : 'Configure Jira Cloud environment variables to synchronize live tickets.'}
                        </td>
                      </tr>
                    ) : (
                      tickets.map((t) => (
                        <tr
                          key={t.jira_issue_key}
                          onClick={() => openTicketDrawer(t.jira_issue_key, false)}
                          className="hover:bg-soc-hover/50 cursor-pointer"
                        >
                          <td className="py-2.5 px-3 font-mono font-bold text-soc-cyan whitespace-nowrap">
                            {t.jira_issue_key}
                          </td>
                          <td className="py-2.5 px-3 text-slate-200 font-medium max-w-md truncate">
                            {t.summary}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">
                            {t.status_name}
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            {getPriorityBadge(t.priority_name)}
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            {getSlaBadge(t.sla_status)}
                          </td>
                          <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                            {t.assignee_display_name || 'Unassigned'}
                          </td>
                          <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                            {t.incident_code ? (
                              <Link
                                to={`/incidents/${t.incident_id}`}
                                onClick={(e) => e.stopPropagation()}
                                className="text-purple-300 hover:underline"
                              >
                                {t.incident_code}
                              </Link>
                            ) : (
                              <span className="text-slate-500">-</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3 text-right font-mono text-[11px] whitespace-nowrap">
                            <span className={t.sync_status === 'SYNCED' ? 'text-emerald-400' : 'text-amber-400'}>
                              {t.sync_status}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Pagination Footer */}
          {ticketsData.total > limit && (
            <div className="flex items-center justify-between text-xs font-mono text-slate-400">
              <span>
                Showing {offset + 1}–{Math.min(offset + limit, ticketsData.total)} of {ticketsData.total} tickets
              </span>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setOffset(Math.max(0, offset - limit))}
                  disabled={offset === 0}
                  className="px-2.5 py-1 rounded bg-soc-card border border-soc-border disabled:opacity-40 flex items-center gap-1"
                >
                  <ChevronLeft className="w-3.5 h-3.5" /> Prev
                </button>
                <span>Page {currentPage} / {totalPages}</span>
                <button
                  onClick={() => setOffset(offset + limit)}
                  disabled={offset + limit >= ticketsData.total}
                  className="px-2.5 py-1 rounded bg-soc-card border border-soc-border disabled:opacity-40 flex items-center gap-1"
                >
                  Next <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}
        </>
      )}

      {/* TICKET DETAIL SLIDE-OVER DRAWER */}
      {selectedTicketKey && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex justify-end">
          <div className="w-full max-w-2xl bg-soc-card border-l border-soc-border h-full flex flex-col p-6 overflow-y-auto space-y-5 shadow-2xl">
            <div className="flex items-start justify-between pb-4 border-b border-soc-border">
              <div>
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-mono text-sm font-bold text-soc-cyan">{selectedTicketKey}</span>
                  {ticketDetail?.ticket && getPriorityBadge(ticketDetail.ticket.priority_name)}
                  {ticketDetail?.ticket && getSlaBadge(ticketDetail.ticket.sla_status)}
                  {ticketDetail?.ticket?.jira_url && (
                    <a
                      href={ticketDetail.ticket.jira_url}
                      target="_blank"
                      rel="noreferrer"
                      className="text-xs font-mono text-slate-300 hover:text-soc-cyan inline-flex items-center gap-1"
                    >
                      Open in Jira <ExternalLink className="w-3 h-3" />
                    </a>
                  )}
                </div>
                <h2 className="text-base font-bold text-white mt-1.5">
                  {ticketDetail?.ticket?.summary || 'Loading ticket...'}
                </h2>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => openTicketDrawer(selectedTicketKey, true)}
                  disabled={!isConfigured || detailLoading}
                  className="p-1.5 rounded-lg bg-soc-bg border border-soc-border text-slate-300 hover:text-soc-cyan disabled:opacity-40"
                  title="Refresh directly from Jira Cloud"
                >
                  <RefreshCw className={`w-4 h-4 ${detailLoading ? 'animate-spin' : ''}`} />
                </button>
                <button
                  onClick={() => setSelectedTicketKey(null)}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-white"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>
            </div>

            {detailLoading ? (
              <div className="py-20 text-center text-xs font-mono text-slate-400">
                Fetching live Jira Cloud issue details &amp; transitions...
              </div>
            ) : ticketDetail?.ticket ? (
              <div className="space-y-5 text-xs">
                {/* Metadata Grid */}
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 p-3.5 rounded-xl bg-soc-bg border border-soc-border font-mono">
                  <div>
                    <span className="text-[10px] text-slate-500 block uppercase">Current Jira Status</span>
                    <span className="font-bold text-white">{ticketDetail.ticket.status_name}</span>
                  </div>
                  <div>
                    <span className="text-[10px] text-slate-500 block uppercase">Linked Incident</span>
                    {ticketDetail.ticket.incident_code ? (
                      <Link
                        to={`/incidents/${ticketDetail.ticket.incident_id}`}
                        className="font-bold text-soc-cyan hover:underline"
                      >
                        {ticketDetail.ticket.incident_code} ({ticketDetail.ticket.incident_status})
                      </Link>
                    ) : (
                      <span className="text-slate-500">Unlinked</span>
                    )}
                  </div>
                  <div>
                    <span className="text-[10px] text-slate-500 block uppercase">Last Synced</span>
                    <span className="text-slate-300">{formatTimestamp(ticketDetail.ticket.last_synced_at)}</span>
                  </div>
                </div>

                {/* Live Jira Transitions */}
                <form onSubmit={handleExecuteTransition} className="p-4 rounded-xl bg-soc-bg/70 border border-soc-border space-y-3">
                  <h3 className="font-bold text-white flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4 text-soc-cyan" />
                    Execute Jira Workflow Transition (Two-Way Sync)
                  </h3>
                  {ticketDetail.available_transitions?.length > 0 ? (
                    <>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        <select
                          value={selectedTransitionId}
                          onChange={(e) => setSelectedTransitionId(e.target.value)}
                          className="bg-soc-card border border-soc-border rounded-lg px-2.5 py-2 text-slate-200 font-mono"
                        >
                          {ticketDetail.available_transitions.map((tr) => (
                            <option key={tr.id} value={tr.id}>
                              {tr.name} → {tr.to_status_name}
                            </option>
                          ))}
                        </select>
                        <input
                          type="text"
                          placeholder="Optional transition comment..."
                          value={transitionComment}
                          onChange={(e) => setTransitionComment(e.target.value)}
                          className="bg-soc-card border border-soc-border rounded-lg px-2.5 py-2 text-slate-200"
                        />
                      </div>
                      <button
                        type="submit"
                        disabled={transitioning}
                        className="px-4 py-1.5 rounded-lg bg-soc-cyan text-slate-950 font-bold hover:bg-cyan-400 disabled:opacity-50"
                      >
                        {transitioning ? 'Transitioning...' : 'Apply Jira Transition'}
                      </button>
                    </>
                  ) : (
                    <p className="text-slate-400 font-mono text-[11px]">
                      {isConfigured
                        ? 'No transitions returned by Jira workflow for this status.'
                        : 'Connect Jira Cloud credentials to retrieve live transitions.'}
                    </p>
                  )}
                </form>

                {/* Ticket Assignment */}
                <div className="p-4 rounded-xl bg-soc-bg/70 border border-soc-border flex items-center justify-between gap-3">
                  <div>
                    <span className="text-[11px] font-bold text-white block">Assignee</span>
                    <span className="text-slate-400 font-mono">
                      Current: {ticketDetail.ticket.assignee_display_name || 'Unassigned'}
                    </span>
                  </div>
                  <select
                    disabled={!isConfigured || assigning}
                    value={ticketDetail.ticket.assignee_account_id || ''}
                    onChange={(e) => handleAssignUser(e.target.value)}
                    className="bg-soc-card border border-soc-border rounded-lg px-2.5 py-1.5 text-slate-200 font-mono max-w-xs disabled:opacity-40"
                  >
                    <option value="">Unassigned</option>
                    {assignableUsers.map((u) => (
                      <option key={u.account_id} value={u.account_id}>
                        {u.display_name}
                      </option>
                    ))}
                  </select>
                </div>

                {/* Issue Description */}
                <div className="space-y-1.5">
                  <h4 className="font-bold text-slate-300 uppercase font-mono text-[11px]">Description</h4>
                  <pre className="p-3 rounded-xl bg-soc-bg border border-soc-border text-slate-300 whitespace-pre-wrap font-sans leading-relaxed max-h-48 overflow-y-auto">
                    {ticketDetail.ticket.description || 'No description.'}
                  </pre>
                </div>

                {/* Comments Stream & Composer */}
                <div className="space-y-3">
                  <h4 className="font-bold text-slate-300 uppercase font-mono text-[11px] flex items-center gap-1.5">
                    <MessageSquare className="w-3.5 h-3.5 text-soc-cyan" />
                    Jira Comments ({ticketDetail.comments?.length || 0})
                  </h4>

                  <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
                    {(ticketDetail.comments || []).length === 0 ? (
                      <p className="text-slate-500 font-mono text-center py-4">No comments on this Jira issue yet.</p>
                    ) : (
                      ticketDetail.comments.map((c) => (
                        <div key={c.id} className="p-3 rounded-lg bg-soc-bg border border-soc-border space-y-1">
                          <div className="flex items-center justify-between text-[10px] font-mono">
                            <span className="font-bold text-slate-200">
                              {c.author_display_name} ({c.source})
                            </span>
                            <span
                              className={
                                c.sync_state === 'SYNCED'
                                  ? 'text-emerald-400'
                                  : c.sync_state === 'PENDING_RETRY'
                                  ? 'text-amber-400'
                                  : 'text-red-400'
                              }
                            >
                              {c.sync_state}
                            </span>
                          </div>
                          <p className="text-slate-300 whitespace-pre-wrap">{c.body}</p>
                        </div>
                      ))
                    )}
                  </div>

                  <form onSubmit={handlePostComment} className="flex gap-2">
                    <input
                      type="text"
                      required
                      disabled={!isConfigured}
                      placeholder="Add a comment directly to Jira Cloud..."
                      value={newComment}
                      onChange={(e) => setNewComment(e.target.value)}
                      className="flex-1 bg-soc-bg border border-soc-border rounded-lg px-3 py-2 text-slate-200 disabled:opacity-40"
                    />
                    <button
                      type="submit"
                      disabled={!isConfigured || postingComment || !newComment.trim()}
                      className="px-4 py-2 rounded-lg bg-soc-cyan text-slate-950 font-bold flex items-center gap-1.5 disabled:opacity-40"
                    >
                      <Send className="w-3.5 h-3.5" />
                      <span>{postingComment ? 'Sending...' : 'Comment'}</span>
                    </button>
                  </form>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      )}

      {/* ONE-CLICK INCIDENT ESCALATION MODAL */}
      {showEscalateModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-soc-card border border-soc-border rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-soc-border">
              <h3 className="text-sm font-bold text-white">Escalate Incident to Jira Cloud</h3>
              <button onClick={() => setShowEscalateModal(false)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleEscalateSubmit} className="space-y-4 text-xs">
              {escalateError && (
                <div className="p-2.5 rounded-lg bg-red-500/10 border border-red-500/30 text-red-300">
                  {escalateError}
                </div>
              )}

              {unlinkedIncidents.length === 0 ? (
                <p className="text-slate-400 py-4 text-center font-mono">
                  All correlated AttackTrace incidents already have linked Jira tickets.
                </p>
              ) : (
                <>
                  <div className="space-y-1">
                    <label className="text-slate-300 font-medium block">Select Incident</label>
                    <select
                      value={escalateIncidentId}
                      onChange={(e) => setEscalateIncidentId(e.target.value)}
                      className="w-full bg-soc-bg border border-soc-border rounded-lg px-3 py-2 text-slate-200 font-mono"
                    >
                      {unlinkedIncidents.map((inc) => (
                        <option key={inc.id} value={inc.id}>
                          {inc.incident_code} [{inc.severity}] — {inc.title}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div className="space-y-1">
                      <label className="text-slate-300 font-medium block">Jira Issue Type</label>
                      <input
                        type="text"
                        value={escalateIssueType}
                        onChange={(e) => setEscalateIssueType(e.target.value)}
                        placeholder="Task / Incident / Bug"
                        className="w-full bg-soc-bg border border-soc-border rounded-lg px-3 py-2 text-slate-200 font-mono"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-slate-300 font-medium block">Priority Override</label>
                      <select
                        value={escalatePriority}
                        onChange={(e) => setEscalatePriority(e.target.value)}
                        className="w-full bg-soc-bg border border-soc-border rounded-lg px-3 py-2 text-slate-200 font-mono"
                      >
                        <option value="">Auto from Severity</option>
                        <option value="Highest">Highest</option>
                        <option value="High">High</option>
                        <option value="Medium">Medium</option>
                        <option value="Low">Low</option>
                      </select>
                    </div>
                  </div>

                  <div className="space-y-1">
                    <label className="text-slate-300 font-medium block">Additional Handoff Notes</label>
                    <textarea
                      rows={3}
                      value={escalateNotes}
                      onChange={(e) => setEscalateNotes(e.target.value)}
                      placeholder="Optional context for Tier 2 / Engineering..."
                      className="w-full bg-soc-bg border border-soc-border rounded-lg p-2 text-slate-200"
                    />
                  </div>

                  <div className="flex justify-end gap-2 pt-2 border-t border-soc-border">
                    <button
                      type="button"
                      onClick={() => setShowEscalateModal(false)}
                      className="px-3 py-1.5 text-slate-400 hover:text-white"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={escalating}
                      className="px-4 py-2 rounded-lg bg-soc-cyan text-slate-950 font-bold hover:bg-cyan-400 disabled:opacity-50"
                    >
                      {escalating ? 'Creating in Jira...' : 'Create Jira Issue'}
                    </button>
                  </div>
                </>
              )}
            </form>
          </div>
        </div>
      )}
    </div>
  );
};

export default JiraDashboardPage;
