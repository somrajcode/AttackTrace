import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertOctagon, GitMerge, Search, Filter, RefreshCw, ArrowRight, ExternalLink, Kanban, Radio } from 'lucide-react';
import api from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';

export const IncidentsPage = () => {
  const [incidents, setIncidents] = useState([]);
  const [total, setTotal] = useState(0);
  const [limit] = useState(25);
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [livePolling, setLivePolling] = useState(true);
  const [correlating, setCorrelating] = useState(false);
  const [corrResult, setCorrResult] = useState(null);
  const [escalatingId, setEscalatingId] = useState(null);
  const [jiraMsg, setJiraMsg] = useState(null);

  const navigate = useNavigate();

  const fetchIncidents = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const params = { limit, offset };
      if (search) params.search = search;
      if (severity) params.severity = severity;
      if (statusFilter) params.status = statusFilter;

      const res = await api.get('/incidents', { params });
      setIncidents(res.data.items);
      setTotal(res.data.total);
    } catch (err) {
      console.error('Failed to load incidents:', err);
    } finally {
      if (!silent) setLoading(false);
    }
  }, [limit, offset, search, severity, statusFilter]);

  useEffect(() => {
    fetchIncidents(false);
  }, [fetchIncidents]);

  useEffect(() => {
    if (!livePolling) return;
    const timer = setInterval(() => {
      fetchIncidents(true);
    }, 10000);
    return () => clearInterval(timer);
  }, [livePolling, fetchIncidents]);

  const handleRunCorrelation = async () => {
    setCorrelating(true);
    setCorrResult(null);
    try {
      const res = await api.post('/incidents/correlate');
      setCorrResult(res.data);
      fetchIncidents();
      setTimeout(() => setCorrResult(null), 5000);
    } catch (err) {
      console.error('Correlation error:', err);
    } finally {
      setCorrelating(false);
    }
  };

  const handleEscalateToJira = async (e, incId) => {
    e.stopPropagation();
    setEscalatingId(incId);
    setJiraMsg(null);
    try {
      const res = await api.post('/jira/escalate', { incident_id: incId });
      setJiraMsg({ type: 'success', text: res.data.message });
      fetchIncidents();
    } catch (err) {
      setJiraMsg({
        type: 'error',
        text: err.response?.data?.detail || 'Jira escalation failed. Verify Jira Cloud configuration.',
      });
    } finally {
      setEscalatingId(null);
    }
  };

  const getRiskColor = (score) => {
    if (score >= 80) return 'text-red-400 bg-red-500/10 border-red-500/30';
    if (score >= 60) return 'text-orange-400 bg-orange-500/10 border-orange-500/30';
    if (score >= 40) return 'text-amber-400 bg-amber-500/10 border-amber-500/30';
    return 'text-blue-400 bg-blue-500/10 border-blue-500/30';
  };

  const getStatusBadge = (st) => {
    const s = (st || 'NEW').toUpperCase();
    const colors = {
      NEW: 'bg-soc-cyan/10 border-soc-cyan/30 text-soc-cyan',
      INVESTIGATING: 'bg-amber-500/10 border-amber-500/30 text-amber-400',
      ESCALATED: 'bg-red-500/10 border-red-500/30 text-red-400',
      RESOLVED: 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400',
      CLOSED: 'bg-slate-500/10 border-slate-500/30 text-slate-400',
    };
    return (
      <span className={`px-2 py-0.5 rounded font-mono text-[10px] font-semibold border ${colors[s] || colors.NEW}`}>
        {s}
      </span>
    );
  };

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <AlertOctagon className="w-5 h-5 text-soc-red" />
            Security Incidents
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Correlated multi-stage attack threads clustered by entity pivots and time proximity
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            onClick={() => setLivePolling((v) => !v)}
            className={`px-3 py-2 rounded-lg border text-xs font-mono flex items-center gap-1.5 transition-colors ${
              livePolling
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                : 'bg-soc-card border-soc-border text-slate-400'
            }`}
            title="Toggle 10s live incident auto-refresh"
          >
            <Radio className={`w-3.5 h-3.5 ${livePolling ? 'animate-pulse' : ''}`} />
            <span>{livePolling ? 'LIVE STREAM' : 'PAUSED'}</span>
          </button>

          <button
            onClick={() => fetchIncidents()}
            className="p-2 rounded-lg bg-soc-card border border-soc-border text-slate-400 hover:text-white transition-colors"
            title="Refresh incidents"
          >
            <RefreshCw className="w-4 h-4" />
          </button>

          <button
            onClick={handleRunCorrelation}
            disabled={correlating}
            className="bg-soc-cyan hover:bg-soc-cyan/90 text-slate-950 font-semibold px-3.5 py-2 rounded-lg text-xs flex items-center gap-2 transition-colors disabled:opacity-50 shadow-sm"
          >
            <GitMerge className={`w-3.5 h-3.5 ${correlating ? 'animate-spin' : ''}`} />
            <span>{correlating ? 'Correlating Alerts...' : 'Run Correlation Engine'}</span>
          </button>
        </div>
      </div>

      {corrResult && (
        <div className="p-3 bg-soc-cyan/10 border border-soc-cyan/30 text-soc-cyan rounded-lg text-xs font-mono flex items-center justify-between">
          <span>
            Created {corrResult.incidents_created} new incidents, correlated {corrResult.alerts_correlated} alerts, linked {corrResult.events_linked} events.
          </span>
          <button onClick={() => setCorrResult(null)} className="text-slate-400 hover:text-white">
            Dismiss
          </button>
        </div>
      )}

      {jiraMsg && (
        <div
          className={`p-3 rounded-lg text-xs font-mono flex items-center justify-between border ${
            jiraMsg.type === 'success'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              : 'bg-red-500/10 border-red-500/30 text-red-300'
          }`}
        >
          <span>{jiraMsg.text}</span>
          <button onClick={() => setJiraMsg(null)} className="text-slate-400 hover:text-white">
            Dismiss
          </button>
        </div>
      )}

      {/* Filter and Search Bar */}
      <div className="bg-soc-card border border-soc-border rounded-xl p-4 space-y-3">
        <div className="flex gap-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search incident code, title, user, host, IP..."
              className="w-full bg-soc-bg border border-soc-border rounded-lg pl-9 pr-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-cyan"
            />
          </div>
          <button
            onClick={() => {
              setOffset(0);
              fetchIncidents();
            }}
            className="bg-soc-hover border border-soc-border text-slate-200 px-4 py-2 rounded-lg text-xs font-medium hover:border-slate-500 transition-colors"
          >
            Search
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs">
          <div className="flex items-center gap-1.5 text-slate-400">
            <Filter className="w-3.5 h-3.5" />
            <span>Filters:</span>
          </div>

          <select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setOffset(0);
            }}
            className="bg-soc-bg border border-soc-border rounded-md px-2.5 py-1 text-slate-300 focus:outline-none focus:border-soc-cyan"
          >
            <option value="">Severity: All</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setOffset(0);
            }}
            className="bg-soc-bg border border-soc-border rounded-md px-2.5 py-1 text-slate-300 focus:outline-none focus:border-soc-cyan"
          >
            <option value="">Status: All</option>
            <option value="NEW">New</option>
            <option value="INVESTIGATING">Investigating</option>
            <option value="ESCALATED">Escalated</option>
            <option value="RESOLVED">Resolved</option>
            <option value="CLOSED">Closed</option>
          </select>

          {(search || severity || statusFilter) && (
            <button
              onClick={() => {
                setSearch('');
                setSeverity('');
                setStatusFilter('');
                setOffset(0);
              }}
              className="text-[11px] text-soc-cyan hover:underline font-mono ml-auto"
            >
              Reset Filters
            </button>
          )}
        </div>
      </div>

      {/* Incidents Table */}
      <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden shadow-lg">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-soc-bg/80 border-b border-soc-border text-slate-400 font-mono text-[11px] uppercase tracking-wider">
              <tr>
                <th className="py-3 px-4">Incident ID</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Risk Score</th>
                <th className="py-3 px-4">Title & Attack Description</th>
                <th className="py-3 px-4">Primary Pivot</th>
                <th className="py-3 px-4">Correlated</th>
                <th className="py-3 px-4">Jira Ticket</th>
                <th className="py-3 px-4 text-center">Workbench</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {loading ? (
                <tr>
                  <td colSpan="9" className="text-center py-12 text-slate-500 font-mono">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-soc-cyan" />
                    Querying incident records...
                  </td>
                </tr>
              ) : incidents.length === 0 ? (
                <tr>
                  <td colSpan="9" className="text-center py-12 text-slate-400">
                    <AlertOctagon className="w-8 h-8 text-slate-600 mx-auto mb-2" />
                    <p className="font-semibold text-sm">No incidents correlated yet</p>
                    <p className="text-xs text-slate-500 mt-1">
                      Execute the correlation engine to cluster related alerts by entity pivots.
                    </p>
                    <button
                      onClick={handleRunCorrelation}
                      className="mt-3 px-3.5 py-1.5 bg-soc-cyan/10 border border-soc-cyan/30 text-soc-cyan rounded-lg text-xs font-semibold"
                    >
                      Run Correlation Engine
                    </button>
                  </td>
                </tr>
              ) : (
                incidents.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => navigate(`/incidents/${inc.id}`)}
                    className="hover:bg-soc-hover/60 transition-colors cursor-pointer group"
                  >
                    <td className="py-3 px-4 font-mono font-bold text-soc-cyan">
                      {inc.incident_code}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {getStatusBadge(inc.status)}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded font-mono font-bold text-xs border ${getRiskColor(inc.risk_score)}`}>
                        {inc.risk_score} / 100
                      </span>
                    </td>
                    <td className="py-3 px-4 max-w-sm">
                      <div className="font-semibold text-slate-200 truncate">{inc.title}</div>
                      <div className="font-mono text-[10px] text-slate-400 mt-0.5 truncate">
                        {inc.mitre_tactics?.join(' • ') || 'Multiple Tactics'}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px]">
                      {inc.primary_user && (
                        <span className="text-slate-200 block">user: {inc.primary_user}</span>
                      )}
                      {inc.primary_host && (
                        <span className="text-slate-400 block">host: {inc.primary_host}</span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300 whitespace-nowrap">
                      <span className="px-2 py-0.5 rounded bg-soc-bg border border-soc-border text-[11px]">
                        {inc.correlated_alert_count || 1} alerts &bull; {inc.correlated_event_count || 1} events
                      </span>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                      {inc.jira_issue_key ? (
                        <div className="flex items-center gap-1.5">
                          <a
                            href={inc.jira_url || '/jira'}
                            target={inc.jira_url ? '_blank' : undefined}
                            rel="noreferrer"
                            className="px-2 py-0.5 rounded font-mono text-[11px] font-bold bg-blue-500/10 border border-blue-500/30 text-blue-400 inline-flex items-center gap-1 hover:underline"
                          >
                            <Kanban className="w-3 h-3" />
                            {inc.jira_issue_key}
                            {inc.jira_url && <ExternalLink className="w-2.5 h-2.5" />}
                          </a>
                          {inc.jira_status_name && (
                            <span className="text-[10px] font-mono text-slate-400">{inc.jira_status_name}</span>
                          )}
                        </div>
                      ) : (
                        <button
                          onClick={(e) => handleEscalateToJira(e, inc.id)}
                          disabled={escalatingId === inc.id}
                          className="px-2.5 py-1 rounded-md bg-soc-bg hover:bg-soc-hover border border-soc-border hover:border-soc-cyan text-[11px] font-mono text-slate-300 hover:text-soc-cyan transition-colors disabled:opacity-50"
                        >
                          {escalatingId === inc.id ? 'Escalating...' : 'Escalate to Jira'}
                        </button>
                      )}
                    </td>
                    <td className="py-3 px-4 text-center">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          navigate(`/incidents/${inc.id}`);
                        }}
                        className="p-1 rounded text-slate-500 group-hover:text-soc-cyan hover:bg-soc-bg transition-colors flex items-center justify-center mx-auto gap-1 text-xs"
                      >
                        <span className="hidden sm:inline">Investigate</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
