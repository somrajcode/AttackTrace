import React, { useState, useEffect } from 'react';
import { X, ShieldAlert, CheckCircle, ArrowRight, User, Monitor, Globe, Terminal, FileText, ChevronRight } from 'lucide-react';
import { SeverityBadge } from '../common/SeverityBadge';
import api from '../../services/api';

export const AlertDetailDrawer = ({ alertId, onClose, onSelectEvent }) => {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!alertId) return;
    setLoading(true);
    api.get(`/alerts/${alertId}`)
      .then((res) => {
        setData(res.data);
      })
      .catch((err) => {
        console.error('Failed to load alert details:', err);
      })
      .finally(() => {
        setLoading(false);
      });
  }, [alertId]);

  if (!alertId) return null;

  const alert = data?.alert;
  const triggeringEvents = data?.triggering_events || [];

  return (
    <div className="fixed inset-y-0 right-0 w-full max-w-2xl bg-soc-card border-l border-soc-border shadow-2xl z-50 flex flex-col">
      {/* Header */}
      <div className="p-5 border-b border-soc-border flex items-center justify-between bg-soc-bg/50">
        <div>
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs text-soc-cyan font-bold">
              ALT-{alert?.id || alertId}
            </span>
            {alert && <SeverityBadge severity={alert.severity} />}
            <span className="text-[10px] font-mono px-2 py-0.5 bg-soc-bg border border-soc-border text-slate-300 rounded">
              Confidence: {alert?.confidence || 'HIGH'}
            </span>
            <span className="text-[10px] font-mono px-2 py-0.5 bg-soc-cyan/10 border border-soc-cyan/30 text-soc-cyan rounded">
              {alert?.rule_code}
            </span>
          </div>
          <h2 className="text-base font-bold text-white mt-1.5">
            {alert?.title || 'Loading Alert Details...'}
          </h2>
        </div>
        <button
          onClick={onClose}
          className="p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-soc-hover transition-colors"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto p-5 space-y-6 text-xs">
        {loading ? (
          <div className="py-20 text-center text-slate-400 font-mono">
            Loading alert telemetry and investigation playbooks...
          </div>
        ) : alert ? (
          <>
            {/* MITRE ATT&CK Pill Card */}
            <div className="p-3.5 rounded-lg bg-soc-bg border border-soc-border flex items-center justify-between">
              <div>
                <span className="text-[10px] font-mono text-slate-500 uppercase block">
                  MITRE ATT&CK Mapping
                </span>
                <span className="text-sm font-bold text-slate-100 flex items-center gap-2 mt-0.5">
                  <span className="text-soc-cyan font-mono">{alert.mitre_technique_id}</span>
                  <span>{alert.mitre_technique_name}</span>
                </span>
              </div>
              <span className="text-xs px-2.5 py-1 rounded bg-soc-hover border border-soc-border text-slate-300 font-mono">
                {alert.mitre_tactic}
              </span>
            </div>

            {/* Description */}
            <div className="text-slate-300 leading-relaxed bg-soc-bg/50 p-3 rounded-lg border border-soc-border">
              {alert.description}
            </div>

            {/* Entity Pivots */}
            <div>
              <h3 className="text-xs font-semibold uppercase text-slate-400 tracking-wider mb-2 flex items-center gap-1.5">
                <Globe className="w-4 h-4 text-soc-cyan" />
                Primary Entity Pivots
              </h3>
              <div className="grid grid-cols-3 gap-2 bg-soc-bg p-3.5 rounded-lg border border-soc-border font-mono">
                <div>
                  <span className="text-slate-500 block text-[10px]">TARGET USER</span>
                  <span className={alert.primary_user ? 'text-amber-300 font-bold' : 'text-slate-500'}>
                    {alert.primary_user || 'None'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px]">AFFECTED HOST</span>
                  <span className={alert.primary_host ? 'text-slate-200 font-bold' : 'text-slate-500'}>
                    {alert.primary_host || 'None'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px]">SOURCE / PIVOT IP</span>
                  <span className={alert.primary_ip ? 'text-red-400 font-bold' : 'text-slate-500'}>
                    {alert.primary_ip || 'None'}
                  </span>
                </div>
              </div>
            </div>

            {/* Evidence Details */}
            {alert.evidence_details && Object.keys(alert.evidence_details).length > 0 && (
              <div>
                <h3 className="text-xs font-semibold uppercase text-slate-400 tracking-wider mb-2 flex items-center gap-1.5">
                  <Terminal className="w-4 h-4 text-soc-cyan" />
                  Deterministic Rule Evidence
                </h3>
                <div className="bg-soc-bg p-3 rounded-lg border border-soc-border font-mono text-[11px] space-y-1.5">
                  {Object.entries(alert.evidence_details).map(([k, v]) => (
                    <div key={k} className="flex justify-between py-1 border-b border-soc-border/50 last:border-0">
                      <span className="text-slate-500">{k}:</span>
                      <span className="text-slate-200 max-w-sm truncate text-right">{String(v)}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Triggering Events Section */}
            <div>
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-xs font-semibold uppercase text-slate-400 tracking-wider flex items-center gap-1.5">
                  <FileText className="w-4 h-4 text-soc-cyan" />
                  Triggering Security Events ({triggeringEvents.length})
                </h3>
              </div>
              <div className="bg-soc-bg border border-soc-border rounded-lg overflow-hidden">
                <table className="w-full text-left text-[11px]">
                  <thead className="bg-soc-card border-b border-soc-border text-slate-400 font-mono">
                    <tr>
                      <th className="py-2 px-3">Event ID</th>
                      <th className="py-2 px-3">Source</th>
                      <th className="py-2 px-3">Timestamp (UTC)</th>
                      <th className="py-2 px-3">Description</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-soc-border">
                    {triggeringEvents.map((evt) => (
                      <tr
                        key={evt.id}
                        onClick={() => onSelectEvent && onSelectEvent(evt)}
                        className="hover:bg-soc-hover/50 transition-colors cursor-pointer"
                      >
                        <td className="py-2 px-3 font-mono font-bold text-soc-cyan">
                          #{evt.id}
                        </td>
                        <td className="py-2 px-3 font-mono text-slate-300">
                          {evt.source_type} ({evt.event_id_code})
                        </td>
                        <td className="py-2 px-3 font-mono text-slate-400 whitespace-nowrap">
                          {new Date(evt.timestamp).toISOString().slice(11, 19)}
                        </td>
                        <td className="py-2 px-3 text-slate-300 truncate max-w-xs">
                          {evt.event_description}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        ) : null}
      </div>
    </div>
  );
};
