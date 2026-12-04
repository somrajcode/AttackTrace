import React, { useState, useEffect, useCallback } from 'react';
import { BellRing, Play, Sliders, Search, Filter, RefreshCw, Eye, ShieldAlert, ArrowUpRight } from 'lucide-react';
import api from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { AlertDetailDrawer } from '../components/alerts/AlertDetailDrawer';
import { RuleTuningModal } from '../components/alerts/RuleTuningModal';

export const AlertsPage = () => {
  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);
  const [limit] = useState(25);
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [tactic, setTactic] = useState('');
  const [loading, setLoading] = useState(true);
  const [evaluating, setEvaluating] = useState(false);
  const [evalResult, setEvalResult] = useState(null);

  const [selectedAlertId, setSelectedAlertId] = useState(null);
  const [isRuleModalOpen, setIsRuleModalOpen] = useState(false);

  const fetchAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const params = { limit, offset };
      if (search) params.search = search;
      if (severity) params.severity = severity;
      if (tactic) params.mitre_tactic = tactic;

      const res = await api.get('/alerts', { params });
      setAlerts(res.data.items);
      setTotal(res.data.total);
    } catch (err) {
      console.error('Failed to load alerts:', err);
    } finally {
      setLoading(false);
    }
  }, [limit, offset, search, severity, tactic]);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  useEffect(() => {
    const timer = setInterval(() => {
      api.get('/alerts', { params: { limit, offset, ...(search ? { search } : {}), ...(severity ? { severity } : {}), ...(tactic ? { mitre_tactic: tactic } : {}) } })
        .then((res) => {
          setAlerts(res.data.items);
          setTotal(res.data.total);
        })
        .catch(() => {});
    }, 12000);
    return () => clearInterval(timer);
  }, [limit, offset, search, severity, tactic]);

  const handleRunDetections = async () => {
    setEvaluating(true);
    setEvalResult(null);
    try {
      const res = await api.post('/alerts/run-detections');
      setEvalResult(res.data);
      fetchAlerts();
      setTimeout(() => setEvalResult(null), 5000);
    } catch (err) {
      console.error('Detection evaluation error:', err);
    } finally {
      setEvaluating(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <BellRing className="w-5 h-5 text-soc-amber" />
            Detection Alerts
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Deterministic detections evaluated across normalized telemetry mapped to MITRE ATT&CK
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={() => setIsRuleModalOpen(true)}
            className="p-2 rounded-lg bg-soc-card border border-soc-border text-slate-300 hover:text-white hover:bg-soc-hover transition-colors flex items-center gap-2 text-xs"
          >
            <Sliders className="w-4 h-4 text-soc-cyan" />
            <span>Tune Rules</span>
          </button>

          <button
            onClick={handleRunDetections}
            disabled={evaluating}
            className="bg-soc-cyan hover:bg-soc-cyan/90 text-slate-950 font-semibold px-3.5 py-2 rounded-lg text-xs flex items-center gap-2 transition-colors disabled:opacity-50 shadow-sm"
          >
            <Play className={`w-3.5 h-3.5 ${evaluating ? 'animate-spin' : ''}`} />
            <span>{evaluating ? 'Evaluating Telemetry...' : 'Run Detection Engine'}</span>
          </button>
        </div>
      </div>

      {evalResult && (
        <div className="p-3 bg-soc-cyan/10 border border-soc-cyan/30 text-soc-cyan rounded-lg text-xs font-mono flex items-center justify-between">
          <span>
            Evaluated {evalResult.rules_evaluated} rules across {evalResult.events_scanned} events. Generated{' '}
            <strong className="underline">{evalResult.alerts_generated} new alerts</strong>.
          </span>
          <button onClick={() => setEvalResult(null)} className="text-slate-400 hover:text-white">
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
              placeholder="Search alert title, rule code, user, IP, or MITRE technique..."
              className="w-full bg-soc-bg border border-soc-border rounded-lg pl-9 pr-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-cyan"
            />
          </div>
          <button
            onClick={() => {
              setOffset(0);
              fetchAlerts();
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
            <option value="">Severity: All Levels</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <select
            value={tactic}
            onChange={(e) => {
              setTactic(e.target.value);
              setOffset(0);
            }}
            className="bg-soc-bg border border-soc-border rounded-md px-2.5 py-1 text-slate-300 focus:outline-none focus:border-soc-cyan"
          >
            <option value="">MITRE Tactic: All</option>
            <option value="Initial Access">Initial Access</option>
            <option value="Execution">Execution</option>
            <option value="Credential Access">Credential Access</option>
            <option value="Persistence">Persistence</option>
            <option value="Command and Control">Command and Control</option>
            <option value="Exfiltration">Exfiltration</option>
          </select>

          {(search || severity || tactic) && (
            <button
              onClick={() => {
                setSearch('');
                setSeverity('');
                setTactic('');
                setOffset(0);
              }}
              className="text-[11px] text-soc-cyan hover:underline font-mono ml-auto"
            >
              Reset Filters
            </button>
          )}
        </div>
      </div>

      {/* Alerts Table */}
      <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden shadow-lg">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-soc-bg/80 border-b border-soc-border text-slate-400 font-mono text-[11px] uppercase tracking-wider">
              <tr>
                <th className="py-3 px-4">Alert ID</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Rule & Title</th>
                <th className="py-3 px-4">MITRE Technique</th>
                <th className="py-3 px-4">Primary Entity Pivot</th>
                <th className="py-3 px-4">Evidence</th>
                <th className="py-3 px-4">Timestamp (UTC)</th>
                <th className="py-3 px-4 text-center">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {loading ? (
                <tr>
                  <td colSpan="8" className="text-center py-12 text-slate-500 font-mono">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-soc-cyan" />
                    Querying alerts store...
                  </td>
                </tr>
              ) : alerts.length === 0 ? (
                <tr>
                  <td colSpan="8" className="text-center py-12 text-slate-400">
                    <ShieldAlert className="w-8 h-8 text-slate-600 mx-auto mb-2" />
                    <p className="font-semibold text-sm">No active alerts generated</p>
                    <p className="text-xs text-slate-500 mt-1">
                      Execute the detection engine to evaluate stored events against active rules.
                    </p>
                    <button
                      onClick={handleRunDetections}
                      className="mt-3 px-3.5 py-1.5 bg-soc-cyan/10 border border-soc-cyan/30 text-soc-cyan rounded-lg text-xs font-semibold"
                    >
                      Run Detection Engine Now
                    </button>
                  </td>
                </tr>
              ) : (
                alerts.map((alt) => (
                  <tr
                    key={alt.id}
                    onClick={() => setSelectedAlertId(alt.id)}
                    className="hover:bg-soc-hover/60 transition-colors cursor-pointer group"
                  >
                    <td className="py-3 px-4 font-mono font-bold text-soc-cyan">
                      ALT-{alt.id}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <SeverityBadge severity={alt.severity} />
                    </td>
                    <td className="py-3 px-4 max-w-sm">
                      <div className="font-semibold text-slate-200 truncate">{alt.title}</div>
                      <div className="font-mono text-[10px] text-slate-400 mt-0.5">
                        {alt.rule_code}
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className="font-mono text-[11px] text-slate-300 bg-soc-bg px-2 py-0.5 rounded border border-soc-border">
                        {alt.mitre_technique_id}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px]">
                      {alt.primary_user && (
                        <span className="text-slate-200 block">user: {alt.primary_user}</span>
                      )}
                      {alt.primary_host && (
                        <span className="text-slate-400 block">host: {alt.primary_host}</span>
                      )}
                      {alt.primary_ip && (
                        <span className="text-amber-400 block">ip: {alt.primary_ip}</span>
                      )}
                      {!alt.primary_user && !alt.primary_host && !alt.primary_ip && (
                        <span className="text-slate-600">-</span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300">
                      <span className="px-2 py-0.5 rounded bg-soc-bg border border-soc-border text-[11px]">
                        {alt.triggering_event_ids?.length || 1} event(s)
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap text-[11px]">
                      {new Date(alt.timestamp).toISOString().slice(11, 19)}
                    </td>
                    <td className="py-3 px-4 text-center">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedAlertId(alt.id);
                        }}
                        className="p-1 rounded text-slate-500 group-hover:text-soc-cyan hover:bg-soc-bg transition-colors"
                      >
                        <Eye className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Alert Intelligence Drawer */}
      <AlertDetailDrawer alertId={selectedAlertId} onClose={() => setSelectedAlertId(null)} />

      {/* Rule Tuning Modal */}
      <RuleTuningModal
        isOpen={isRuleModalOpen}
        onClose={() => setIsRuleModalOpen(false)}
        onRuleUpdated={() => {
          fetchAlerts();
        }}
      />
    </div>
  );
};
