import React, { useState, useEffect, useCallback } from 'react';
import { Link } from 'react-router-dom';
import {
  LayoutDashboard,
  ShieldAlert,
  Flame,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Activity,
  RefreshCw,
  Users,
  Globe,
  Radio,
  Zap,
  TrendingUp,
  Layers,
  ArrowRight,
  Database,
  Kanban
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid
} from 'recharts';
import api from '../services/api';

export const DashboardPage = () => {
  const [summary, setSummary] = useState(null);
  const [trends, setTrends] = useState([]);
  const [distributions, setDistributions] = useState(null);
  const [jiraSummary, setJiraSummary] = useState(null);
  const [integrationsHealth, setIntegrationsHealth] = useState(null);
  const [timeframe, setTimeframe] = useState('24h');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [actionMessage, setActionMessage] = useState(null);

  const fetchDashboardData = useCallback(async () => {
    try {
      const hours = timeframe === '7d' ? 72 : 24;
      const [sumRes, trendRes, distRes, jiraRes, intRes] = await Promise.all([
        api.get(`/dashboard/summary?timeframe=${timeframe}`),
        api.get(`/dashboard/trends?hours=${hours}`),
        api.get('/dashboard/distributions'),
        api.get('/jira/dashboard').catch(() => ({ data: null })),
        api.get('/dashboard/integrations').catch(() => ({ data: null })),
      ]);
      setSummary(sumRes.data);
      setTrends(Array.isArray(trendRes.data) ? trendRes.data : []);
      setDistributions(distRes.data);
      setJiraSummary(jiraRes.data);
      setIntegrationsHealth(intRes.data);
    } catch (err) {
      console.error('Failed to load dashboard data:', err);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [timeframe]);

  useEffect(() => {
    fetchDashboardData();
  }, [fetchDashboardData]);

  useEffect(() => {
    const timer = setInterval(() => {
      fetchDashboardData();
    }, 15000);
    return () => clearInterval(timer);
  }, [fetchDashboardData]);

  const handleRefresh = () => {
    setRefreshing(true);
    fetchDashboardData();
  };

  const handleRunDetections = async () => {
    setActionLoading(true);
    setActionMessage(null);
    try {
      const res = await api.post('/alerts/run-detections');
      setActionMessage({
        type: 'success',
        text: `Detection engine ran: ${res.data.alerts_generated} new alerts generated (${res.data.rules_evaluated} rules evaluated).`,
      });
      fetchDashboardData();
    } catch (err) {
      setActionMessage({
        type: 'error',
        text: 'Failed to run detection engine: ' + (err.response?.data?.detail || err.message),
      });
    } finally {
      setActionLoading(false);
    }
  };

  const handleCorrelate = async () => {
    setActionLoading(true);
    setActionMessage(null);
    try {
      const res = await api.post('/incidents/correlate');
      setActionMessage({
        type: 'success',
        text: `Correlation complete: ${res.data.incidents_created} incidents created (${res.data.alerts_correlated} alerts correlated).`,
      });
      fetchDashboardData();
    } catch (err) {
      setActionMessage({
        type: 'error',
        text: 'Failed to correlate incidents: ' + (err.response?.data?.detail || err.message),
      });
    } finally {
      setActionLoading(false);
    }
  };

  const handleSeedData = async () => {
    setActionLoading(true);
    setActionMessage(null);
    try {
      const res = await api.post('/events/seed-sample-data');
      setActionMessage({
        type: 'success',
        text: `Seeded ${res.data.count} synthetic SOC telemetry events successfully!`,
      });
      fetchDashboardData();
    } catch (err) {
      setActionMessage({
        type: 'error',
        text: 'Failed to seed sample data: ' + (err.response?.data?.detail || err.message),
      });
    } finally {
      setActionLoading(false);
    }
  };

  const formattedTrendData = trends.map((pt) => ({
    time: pt.time_label,
    events: pt.events,
    alerts: pt.alerts,
  }));

  const severityColors = {
    critical: '#ef4444',
    high: '#f97316',
    medium: '#eab308',
    low: '#3b82f6',
    informational: '#64748b',
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[500px] space-y-4">
        <RefreshCw className="w-8 h-8 text-soc-cyan animate-spin" />
        <p className="text-sm font-mono text-slate-400">Loading AttackTrace SOC Telemetry...</p>
      </div>
    );
  }

  const isEmptyState = !summary || summary.total_events === 0;
  const totalIncidentsCount = (summary?.open_incidents || 0) + (summary?.resolved_incidents || 0);

  return (
    <div className="space-y-6 pb-12">
      {/* Header with Title and Global Controls */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-bold text-white flex items-center gap-2">
              <LayoutDashboard className="w-6 h-6 text-soc-cyan" />
              SOC Overview Dashboard
            </h1>
            <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-soc-cyan/10 border border-soc-cyan/30 text-soc-cyan">
              Live Metrics
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Aggregate telemetry, alert trendlines, incident severity matrices, Jira SLA status, and MITRE ATT&amp;CK vectors
          </p>
        </div>

        <div className="flex items-center flex-wrap gap-2.5">
          <div className="inline-flex rounded-lg border border-soc-border bg-soc-card p-0.5">
            {[
              { id: '24h', label: '24 Hours' },
              { id: '7d', label: '7 Days' },
              { id: 'all', label: 'All Time' },
            ].map((tf) => (
              <button
                key={tf.id}
                onClick={() => setTimeframe(tf.id)}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                  timeframe === tf.id
                    ? 'bg-soc-cyan text-slate-950 font-bold shadow-sm'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {tf.label}
              </button>
            ))}
          </div>

          <button
            onClick={handleRunDetections}
            disabled={actionLoading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-card hover:bg-soc-hover border border-soc-border text-xs font-medium text-slate-200 transition-colors disabled:opacity-50"
          >
            <Zap className={`w-3.5 h-3.5 text-amber-400 ${actionLoading ? 'animate-spin' : ''}`} />
            Run Detections
          </button>

          <button
            onClick={handleCorrelate}
            disabled={actionLoading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-card hover:bg-soc-hover border border-soc-border text-xs font-medium text-slate-200 transition-colors disabled:opacity-50"
          >
            <Layers className="w-3.5 h-3.5 text-soc-cyan" />
            Correlate Incidents
          </button>

          <button
            onClick={handleRefresh}
            disabled={refreshing}
            className="p-1.5 rounded-lg bg-soc-card hover:bg-soc-hover border border-soc-border text-slate-400 hover:text-white transition-colors"
            title="Refresh dashboard metrics"
          >
            <RefreshCw className={`w-4 h-4 ${refreshing ? 'animate-spin text-soc-cyan' : ''}`} />
          </button>
        </div>
      </div>

      {actionMessage && (
        <div
          className={`p-3 rounded-lg text-xs font-medium flex items-center justify-between border ${
            actionMessage.type === 'success'
              ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-300'
              : 'bg-red-500/10 border-red-500/20 text-red-300'
          }`}
        >
          <span>{actionMessage.text}</span>
          <button onClick={() => setActionMessage(null)} className="text-slate-400 hover:text-white ml-3">
            ✕
          </button>
        </div>
      )}

      {isEmptyState ? (
        <div className="p-8 rounded-2xl bg-soc-card border border-soc-border text-center space-y-4 my-8">
          <div className="w-14 h-14 rounded-2xl bg-soc-cyan/10 border border-soc-cyan/20 flex items-center justify-center mx-auto text-soc-cyan">
            <Database className="w-7 h-7" />
          </div>
          <h2 className="text-lg font-bold text-white">No Telemetry Events Ingested Yet</h2>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            AttackTrace requires security events from Windows Security, Sysmon, Linux auth, or firewall flows to detect threats and correlate attack chains.
          </p>
          <div className="pt-2">
            <button
              onClick={handleSeedData}
              disabled={actionLoading}
              className="px-4 py-2 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 transition-colors shadow-lg shadow-soc-cyan/10"
            >
              Seed Pre-Packaged Threat Scenario Data
            </button>
          </div>
        </div>
      ) : (
        <>
          {/* Top Primary Metrics KPI Cards */}
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
            <div className="p-4 rounded-xl bg-soc-card border border-soc-border">
              <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
                <span>Total Events</span>
                <Activity className="w-4 h-4 text-soc-cyan" />
              </div>
              <p className="text-2xl font-bold text-white mt-2 font-mono">
                {summary?.total_events?.toLocaleString() || 0}
              </p>
              <div className="mt-1 flex items-center text-[11px] text-slate-400">
                <span className="text-soc-cyan font-mono font-medium">{summary?.events_last_24h || 0}</span>
                <span className="ml-1 text-slate-500">in last 24h</span>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-soc-card border border-soc-border">
              <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
                <span>Active Alerts</span>
                <ShieldAlert className="w-4 h-4 text-amber-400" />
              </div>
              <p className="text-2xl font-bold text-white mt-2 font-mono">{summary?.total_alerts || 0}</p>
              <div className="mt-1 flex items-center text-[11px] text-slate-400 font-mono">
                <span className="text-amber-400">Deterministic rules</span>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-soc-card border border-soc-border">
              <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
                <span>Open Incidents</span>
                <Flame className="w-4 h-4 text-red-500" />
              </div>
              <p className="text-2xl font-bold text-white mt-2 font-mono">{summary?.open_incidents || 0}</p>
              <div className="mt-1 flex items-center text-[11px] text-red-400 font-mono">
                <span>{summary?.critical_incidents || 0} Crit</span>
                <span className="mx-1 text-slate-600">/</span>
                <span className="text-amber-400">{summary?.high_incidents || 0} High</span>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-soc-card border border-soc-border">
              <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
                <span>Resolved</span>
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              </div>
              <p className="text-2xl font-bold text-white mt-2 font-mono">{summary?.resolved_incidents || 0}</p>
              <div className="mt-1 flex items-center text-[11px] text-slate-400">
                <span className="text-emerald-400 font-mono font-medium">
                  {totalIncidentsCount > 0
                    ? Math.round(((summary?.resolved_incidents || 0) / totalIncidentsCount) * 100)
                    : 0}%
                </span>
                <span className="ml-1 text-slate-500">resolution rate</span>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-soc-card border border-soc-border">
              <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
                <span>MTTA (Triage)</span>
                <Clock className="w-4 h-4 text-soc-cyan" />
              </div>
              <p className="text-2xl font-bold text-white mt-2 font-mono">
                {summary?.mtta_formatted || 'N/A'}
              </p>
              <div className="mt-1 flex items-center text-[11px] text-slate-500 font-mono">
                <span>Target &lt; 15 mins</span>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-soc-card border border-soc-border">
              <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
                <span>MTTR (Response)</span>
                <TrendingUp className="w-4 h-4 text-emerald-400" />
              </div>
              <p className="text-2xl font-bold text-white mt-2 font-mono">
                {summary?.mttr_formatted || 'N/A'}
              </p>
              <div className="mt-1 flex items-center text-[11px] text-slate-500 font-mono">
                <span>Target &lt; 60 mins</span>
              </div>
            </div>
          </div>

          {/* Live Jira SLA & Escalation Queue Strip */}
          {jiraSummary && (
            <div className="p-4 rounded-xl bg-soc-card border border-soc-border flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-lg bg-blue-500/10 border border-blue-500/30 flex items-center justify-center text-blue-400 shrink-0">
                  <Kanban className="w-5 h-5" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold text-white">
                      Jira Cloud Case Operations {jiraSummary.project_key ? `(${jiraSummary.project_key})` : ''}
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                        jiraSummary.configured
                          ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                          : 'bg-slate-800 border-soc-border text-slate-400'
                      }`}
                    >
                      {jiraSummary.configured ? 'LIVE CONNECTED' : 'NOT CONFIGURED'}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                    {jiraSummary.configured
                      ? `Open Tickets: ${jiraSummary.open_tickets} • Escalated Queue: ${jiraSummary.column_counts?.ESCALATED || 0} • SLA Breached: ${jiraSummary.sla_summary?.breached || 0} • Compliance: ${jiraSummary.sla_summary?.compliance_percentage !== null ? `${jiraSummary.sla_summary.compliance_percentage}%` : 'N/A'}`
                      : 'Configure Jira Cloud environment credentials in .env to track live SOC case SLAs.'}
                  </p>
                </div>
              </div>
              <Link
                to="/jira"
                className="px-3.5 py-2 rounded-lg bg-soc-bg hover:bg-soc-hover border border-soc-border text-xs font-semibold text-soc-cyan flex items-center gap-1.5 shrink-0"
              >
                Open Jira Dashboard
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          )}

          {/* AlienVault OTX & Threat Intelligence Integration Status Grid */}
          {integrationsHealth && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {/* AlienVault OTX Threat Intelligence Card */}
              <div className="p-4 rounded-xl bg-soc-card border border-soc-border space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-bold text-white flex items-center gap-2">
                    <Database className="w-4 h-4 text-soc-cyan" />
                    AlienVault OTX Threat Intelligence
                  </h3>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                      integrationsHealth.otx?.status === 'CONNECTED'
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                        : integrationsHealth.otx?.status === 'DEGRADED'
                        ? 'bg-amber-500/10 border-amber-500/30 text-amber-400'
                        : 'bg-slate-800 border-soc-border text-slate-400'
                    }`}
                  >
                    {integrationsHealth.otx?.status || 'UNCONFIGURED'}
                  </span>
                </div>
                <div className="grid grid-cols-3 gap-2 text-xs font-mono">
                  <div className="p-2 rounded bg-soc-bg border border-soc-border">
                    <span className="text-[10px] text-slate-400 block">OTX Pulses</span>
                    <span className="text-base font-bold text-emerald-400">
                      {integrationsHealth.otx?.total_pulses || 0}
                    </span>
                  </div>
                  <div className="p-2 rounded bg-soc-bg border border-soc-border">
                    <span className="text-[10px] text-slate-400 block">Live Host Events</span>
                    <span className="text-base font-bold text-soc-cyan">
                      {integrationsHealth.live_telemetry?.live_events_count || 0}
                    </span>
                  </div>
                  <div className="p-2 rounded bg-soc-bg border border-soc-border">
                    <span className="text-[10px] text-slate-400 block">Last Sync</span>
                    <span className="text-[11px] text-slate-200 block truncate">
                      {integrationsHealth.otx?.last_success_at
                        ? new Date(integrationsHealth.otx.last_success_at).toISOString().slice(11, 19) + 'Z'
                        : 'Never'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Threat Intelligence Providers & Matches Card */}
              <div className="p-4 rounded-xl bg-soc-card border border-soc-border space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-bold text-white flex items-center gap-2">
                    <Radio className="w-4 h-4 text-purple-400" />
                    Threat Intelligence Providers ({integrationsHealth.threat_intel?.malicious_or_suspicious_matches || 0} matches)
                  </h3>
                  <Link to="/threat-intel" className="text-[11px] font-mono text-soc-cyan hover:underline flex items-center gap-1">
                    Workbench <ArrowRight className="w-3 h-3" />
                  </Link>
                </div>
                <div className="flex flex-wrap gap-2">
                  {(integrationsHealth.threat_intel?.providers || []).map((p) => (
                    <span
                      key={p.provider_name}
                      className={`px-2.5 py-1 rounded text-[10px] font-mono border ${
                        p.status === 'CONNECTED'
                          ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                          : p.status === 'DEGRADED'
                          ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                          : 'bg-soc-bg border-soc-border text-slate-400'
                      }`}
                    >
                      {p.display_name}: {p.status}
                    </span>
                  ))}
                </div>
                {integrationsHealth.threat_intel?.recent_indicators?.length > 0 && (
                  <div className="text-[11px] font-mono text-slate-400 truncate">
                    Recent Indicator: <span className="text-soc-cyan">{integrationsHealth.threat_intel.recent_indicators[0].indicator_value}</span> ({integrationsHealth.threat_intel.recent_indicators[0].indicator_type})
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Visualizations Row */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 p-5 rounded-2xl bg-soc-card border border-soc-border space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-bold text-white flex items-center gap-2">
                    <Activity className="w-4 h-4 text-soc-cyan" />
                    Security Event Ingestion &amp; Threat Alert Trendline
                  </h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Temporal distribution of ingested logs vs. triggered security detections
                  </p>
                </div>
                <div className="flex items-center gap-4 text-xs font-mono">
                  <div className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-soc-cyan" />
                    <span className="text-slate-300">Events</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-red-500" />
                    <span className="text-slate-300">Alerts</span>
                  </div>
                </div>
              </div>

              <div className="h-64 w-full pt-2">
                {formattedTrendData.length > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={formattedTrendData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                      <defs>
                        <linearGradient id="eventGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4} />
                          <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.0} />
                        </linearGradient>
                        <linearGradient id="alertGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#ef4444" stopOpacity={0.5} />
                          <stop offset="95%" stopColor="#ef4444" stopOpacity={0.0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" vertical={false} />
                      <XAxis dataKey="time" stroke="#64748b" fontSize={11} tickLine={false} axisLine={{ stroke: '#1f2937' }} />
                      <YAxis stroke="#64748b" fontSize={11} tickLine={false} axisLine={{ stroke: '#1f2937' }} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#111827',
                          borderColor: '#1f2937',
                          borderRadius: '8px',
                          color: '#f8fafc',
                          fontSize: '12px',
                        }}
                      />
                      <Area type="monotone" dataKey="events" stroke="#06b6d4" strokeWidth={2} fillOpacity={1} fill="url(#eventGrad)" name="Ingested Events" />
                      <Area type="monotone" dataKey="alerts" stroke="#ef4444" strokeWidth={2} fillOpacity={1} fill="url(#alertGrad)" name="Triggered Alerts" />
                    </AreaChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">
                    No trend points available for the selected timeframe.
                  </div>
                )}
              </div>
            </div>

            <div className="p-5 rounded-2xl bg-soc-card border border-soc-border flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-bold text-white flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-400" />
                    Alert Severity Distribution
                  </h3>
                  <span className="text-[11px] font-mono text-slate-400">Total: {summary?.total_alerts || 0}</span>
                </div>
                <p className="text-xs text-slate-400 mt-0.5">Breakdown by incident risk tier</p>

                <div className="mt-5 space-y-3">
                  {(distributions?.severity_distribution || []).map((sev) => {
                    const color = severityColors[(sev.name || '').toLowerCase()] || '#94a3b8';
                    const pct = Math.round(sev.percentage || 0);
                    return (
                      <div key={sev.name} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="capitalize font-medium text-slate-300">{sev.name}</span>
                          <span className="font-mono text-slate-400 text-[11px]">
                            {sev.count} ({pct}%)
                          </span>
                        </div>
                        <div className="w-full bg-slate-800/80 rounded-full h-2 overflow-hidden">
                          <div
                            className="h-full rounded-full transition-all duration-500"
                            style={{ width: `${Math.max(pct, sev.count > 0 ? 5 : 0)}%`, backgroundColor: color }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="pt-4 border-t border-soc-border mt-4">
                <Link
                  to="/alerts"
                  className="w-full flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg bg-soc-hover hover:bg-slate-800 text-xs font-semibold text-slate-200 transition-colors"
                >
                  Inspect All Alerts
                  <ArrowRight className="w-3.5 h-3.5" />
                </Link>
              </div>
            </div>
          </div>

          {/* Deep Analytics Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-4 rounded-xl bg-soc-card border border-soc-border flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between mb-3">
                  <h4 className="text-xs font-bold text-white flex items-center gap-2">
                    <Users className="w-4 h-4 text-soc-cyan" />
                    Top Targeted Identities
                  </h4>
                  <span className="text-[10px] text-slate-500 font-mono">Accounts</span>
                </div>
                <div className="space-y-2">
                  {distributions?.top_targeted_users?.length > 0 ? (
                    distributions.top_targeted_users.slice(0, 4).map((u, i) => (
                      <div key={i} className="flex items-center justify-between p-2 rounded-lg bg-slate-800/40 border border-soc-border text-xs">
                        <div className="flex items-center gap-2 truncate">
                          <div className="w-6 h-6 rounded-md bg-soc-cyan/10 border border-soc-cyan/20 flex items-center justify-center text-[10px] font-mono text-soc-cyan font-bold">
                            {u.name.slice(0, 2).toUpperCase()}
                          </div>
                          <span className="font-mono text-slate-200 truncate">{u.name}</span>
                        </div>
                        <span className="text-red-400 font-mono font-bold text-[11px] bg-red-500/10 px-1.5 py-0.5 rounded border border-red-500/20">
                          {u.count} alrts
                        </span>
                      </div>
                    ))
                  ) : (
                    <p className="text-xs text-slate-500 py-4 text-center font-mono">No user telemetry recorded.</p>
                  )}
                </div>
              </div>
              <div className="pt-3 border-t border-soc-border mt-3 text-right">
                <Link to="/events" className="text-[11px] text-soc-cyan hover:underline inline-flex items-center gap-1 font-mono">
                  View Event Log <ArrowRight className="w-3 h-3" />
                </Link>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-soc-card border border-soc-border flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between mb-3">
                  <h4 className="text-xs font-bold text-white flex items-center gap-2">
                    <Globe className="w-4 h-4 text-red-400" />
                    Suspicious External IPs
                  </h4>
                  <span className="text-[10px] text-slate-500 font-mono">Network Pivots</span>
                </div>
                <div className="space-y-2">
                  {distributions?.top_suspicious_ips?.length > 0 ? (
                    distributions.top_suspicious_ips.slice(0, 4).map((ip, i) => (
                      <div key={i} className="flex items-center justify-between p-2 rounded-lg bg-slate-800/40 border border-soc-border text-xs">
                        <div className="flex items-center gap-1.5 truncate">
                          <Radio className="w-3 h-3 text-red-400 shrink-0" />
                          <span className="font-mono text-slate-200 truncate">{ip.name}</span>
                        </div>
                        <span className="text-red-400 font-mono font-bold text-[11px]">{ip.count} alrts</span>
                      </div>
                    ))
                  ) : (
                    <p className="text-xs text-slate-500 py-4 text-center font-mono">No suspicious IPs recorded.</p>
                  )}
                </div>
              </div>
              <div className="pt-3 border-t border-soc-border mt-3 text-right">
                <Link to="/events" className="text-[11px] text-soc-cyan hover:underline inline-flex items-center gap-1 font-mono">
                  Filter Network Flow <ArrowRight className="w-3 h-3" />
                </Link>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-soc-card border border-soc-border flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between mb-3">
                  <h4 className="text-xs font-bold text-white flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-amber-400" />
                    Top Detection Categories
                  </h4>
                  <span className="text-[10px] text-slate-500 font-mono">Rules</span>
                </div>
                <div className="space-y-2.5">
                  {distributions?.category_distribution?.length > 0 ? (
                    distributions.category_distribution.slice(0, 4).map((cat, i) => (
                      <div key={i} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="text-slate-300 font-medium">{cat.name}</span>
                          <span className="font-mono text-slate-400 text-[11px]">{cat.count} alerts</span>
                        </div>
                        <div className="w-full bg-slate-800 rounded-full h-1.5">
                          <div
                            className="h-full rounded-full bg-amber-400"
                            style={{ width: `${Math.min(100, Math.max(10, cat.percentage || 0))}%` }}
                          />
                        </div>
                      </div>
                    ))
                  ) : (
                    <p className="text-xs text-slate-500 py-4 text-center font-mono">No detections triggered.</p>
                  )}
                </div>
              </div>
              <div className="pt-3 border-t border-soc-border mt-3 text-right">
                <Link to="/alerts" className="text-[11px] text-soc-cyan hover:underline inline-flex items-center gap-1 font-mono">
                  Tune Detection Rules <ArrowRight className="w-3 h-3" />
                </Link>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-soc-card border border-soc-border flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between mb-3">
                  <h4 className="text-xs font-bold text-white flex items-center gap-2">
                    <Layers className="w-4 h-4 text-purple-400" />
                    MITRE ATT&amp;CK Tactics
                  </h4>
                  <span className="text-[10px] text-slate-500 font-mono">Coverage</span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {distributions?.mitre_tactics_distribution?.length > 0 ? (
                    distributions.mitre_tactics_distribution.map((tactic, i) => (
                      <span
                        key={i}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-mono bg-purple-500/10 border border-purple-500/20 text-purple-300"
                      >
                        <span>{tactic.name}</span>
                        <span className="px-1 rounded bg-purple-500/20 text-purple-200 text-[10px] font-bold">
                          {tactic.count}
                        </span>
                      </span>
                    ))
                  ) : (
                    <p className="text-xs text-slate-500 py-4 text-center font-mono w-full">No MITRE mappings active.</p>
                  )}
                </div>
              </div>
              <div className="pt-3 border-t border-soc-border mt-3 text-right">
                <Link to="/mitre" className="text-[11px] text-soc-cyan hover:underline inline-flex items-center gap-1 font-mono">
                  Open ATT&amp;CK Matrix <ArrowRight className="w-3 h-3" />
                </Link>
              </div>
            </div>
          </div>

          {/* Quick Pivot Footer Banner */}
          <div className="p-4 rounded-xl bg-gradient-to-r from-soc-card via-soc-card to-soc-hover border border-soc-border flex flex-col sm:flex-row items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-lg bg-red-500/10 border border-red-500/20 flex items-center justify-center text-red-400 shrink-0">
                <Flame className="w-5 h-5" />
              </div>
              <div>
                <p className="text-xs font-bold text-white">
                  Active Attack Investigations: {summary?.open_incidents || 0} Open Incidents
                </p>
                <p className="text-[11px] text-slate-400">
                  Correlated attack sequence reconstructions, evidence binders, and chronological timeline view
                </p>
              </div>
            </div>
            <Link
              to="/incidents"
              className="px-4 py-2 rounded-lg bg-soc-cyan hover:bg-cyan-400 text-slate-950 font-bold text-xs transition-colors flex items-center gap-1.5 shrink-0"
            >
              Open Incident Workbench
              <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </>
      )}
    </div>
  );
};

export default DashboardPage;
