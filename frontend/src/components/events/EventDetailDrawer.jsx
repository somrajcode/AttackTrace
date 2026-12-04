import React, { useState, useEffect } from 'react';
import { X, Copy, Check, Terminal, Shield, FileJson, Radar, ExternalLink } from 'lucide-react';
import { SeverityBadge } from '../common/SeverityBadge';
import api from '../../services/api';

export const EventDetailDrawer = ({ event, onClose }) => {
  const [copied, setCopied] = useState(false);
  const [enrichments, setEnrichments] = useState([]);
  const [updatingLinkId, setUpdatingLinkId] = useState(null);

  const handleSetRelevance = async (linkId, relevance) => {
    if (!linkId) return;
    setUpdatingLinkId(linkId);
    try {
      await api.patch(`/threat-intel/event-matches/${linkId}`, { analyst_relevance: relevance });
      setEnrichments((prev) =>
        prev.map((item) => (item.link_id === linkId ? { ...item, analyst_relevance: relevance } : item))
      );
    } catch (err) {
      console.error('Failed to update indicator relevance:', err);
    } finally {
      setUpdatingLinkId(null);
    }
  };

  useEffect(() => {
    if (!event?.id) {
      setEnrichments([]);
      return;
    }
    if (Array.isArray(event.threat_intel_enrichments) && event.threat_intel_enrichments.length > 0) {
      setEnrichments(event.threat_intel_enrichments);
      return;
    }
    api.get(`/events/${event.id}`)
      .then((res) => setEnrichments(res.data?.threat_intel_enrichments || []))
      .catch(() => setEnrichments([]));
  }, [event]);

  if (!event) return null;

  const handleCopyJson = () => {
    navigator.clipboard.writeText(JSON.stringify(event.raw_payload, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="fixed inset-y-0 right-0 w-full max-w-xl bg-soc-card border-l border-soc-border shadow-2xl z-50 flex flex-col">
      {/* Header */}
      <div className="p-5 border-b border-soc-border flex items-center justify-between bg-soc-bg/50">
        <div>
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-mono text-xs text-soc-cyan font-semibold">
              EVENT #{event.id}
            </span>
            <SeverityBadge severity={event.severity} />
            {event.source_system === 'windows_host' ? (
              <span className="text-[10px] font-mono px-2 py-0.5 bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 rounded font-bold">
                LIVE WINDOWS HOST
              </span>
            ) : event.is_simulated ? (
              <span className="text-[10px] font-mono px-2 py-0.5 bg-soc-amber/10 border border-soc-amber/30 text-soc-amber rounded">
                LAB SIMULATED
              </span>
            ) : (
              <span className="text-[10px] font-mono px-2 py-0.5 bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 rounded">
                INGESTED TELEMETRY
              </span>
            )}
          </div>
          <h2 className="text-base font-bold text-white mt-1">
            {event.event_description || `Security Event ${event.event_id_code}`}
          </h2>
        </div>
        <button
          onClick={onClose}
          className="p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-soc-hover transition-colors"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      {/* Drawer Content */}
      <div className="flex-1 overflow-y-auto p-5 space-y-6 text-xs">
        {/* Normalized Entity Breakdown */}
        <div>
          <h3 className="text-xs font-semibold uppercase text-slate-400 tracking-wider mb-3 flex items-center gap-1.5">
            <Shield className="w-4 h-4 text-soc-cyan" />
            Normalized Entity Extraction
          </h3>
          <div className="grid grid-cols-2 gap-2 bg-soc-bg p-3.5 rounded-lg border border-soc-border font-mono">
            <div>
              <span className="text-slate-500 block text-[10px]">TIMESTAMP (UTC)</span>
              <span className="text-slate-200">{new Date(event.timestamp).toUTCString()}</span>
            </div>
            <div>
              <span className="text-slate-500 block text-[10px]">EVENT SOURCE</span>
              <span className="text-soc-cyan">{event.source_type} ({event.source_system || 'attacktrace'})</span>
            </div>
            <div>
              <span className="text-slate-500 block text-[10px]">CATEGORY</span>
              <span className="text-slate-200">{event.event_category}</span>
            </div>
            <div>
              <span className="text-slate-500 block text-[10px]">EVENT CODE / RULE ID</span>
              <span className="text-slate-200 font-bold">
                {event.event_id_code} {event.external_rule_id ? `(Rule ${event.external_rule_id})` : ''}
              </span>
            </div>
            <div>
              <span className="text-slate-500 block text-[10px]">TARGET USER</span>
              <span className={event.username ? 'text-amber-400 font-bold' : 'text-slate-500'}>
                {event.username || 'null'}
              </span>
            </div>
            <div>
              <span className="text-slate-500 block text-[10px]">HOST / AGENT</span>
              <span className={event.hostname ? 'text-slate-200 font-bold' : 'text-slate-500'}>
                {event.hostname || event.agent_name || 'null'}
              </span>
            </div>
            <div>
              <span className="text-slate-500 block text-[10px]">SOURCE IP</span>
              <span className={event.source_ip ? 'text-red-400 font-bold' : 'text-slate-500'}>
                {event.source_ip || 'null'}
              </span>
            </div>
            <div>
              <span className="text-slate-500 block text-[10px]">DESTINATION IP : PORT</span>
              <span className="text-slate-200">
                {event.destination_ip ? `${event.destination_ip}:${event.destination_port || '-'}` : 'null'}
              </span>
            </div>
          </div>
        </div>

        {/* External Threat Intelligence Context (Distinct from Raw Telemetry) */}
        {enrichments.length > 0 && (
          <div>
            <h3 className="text-xs font-semibold uppercase text-slate-400 tracking-wider mb-2 flex items-center gap-1.5">
              <Radar className="w-4 h-4 text-purple-400" />
              External Threat Intelligence Enrichment (Supporting Context)
            </h3>
            <div className="space-y-2">
              {enrichments.map((enr, idx) => (
                <div key={idx} className="p-3 rounded-lg bg-purple-500/5 border border-purple-500/20 space-y-1 font-mono text-[11px]">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-purple-300 uppercase">
                      {enr.provider_name} • {enr.indicator_type}: {enr.indicator_value}
                    </span>
                    <span className="px-1.5 py-0.5 rounded bg-soc-bg border border-soc-border text-amber-300">
                      {enr.provider_verdict}{enr.provider_score !== null ? ` (${enr.provider_score})` : ''}
                    </span>
                  </div>
                  {enr.reference_title && <div className="text-slate-300 font-sans">{enr.reference_title}</div>}
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-400 pt-1">
                    <span>Extracted from: {enr.extracted_field}</span>
                    {enr.reference_url && (
                      <a href={enr.reference_url} target="_blank" rel="noreferrer" className="text-soc-cyan hover:underline inline-flex items-center gap-1">
                        Source <ExternalLink className="w-2.5 h-2.5" />
                      </a>
                    )}
                  </div>
                  {enr.link_id && (
                    <div className="flex items-center justify-between gap-2 pt-1.5 mt-1 border-t border-purple-500/15">
                      <span className="text-[10px] text-slate-400">
                        Analyst Relevance: <strong className="text-slate-200">{enr.analyst_relevance || 'UNREVIEWED'}</strong>
                      </span>
                      <div className="flex items-center gap-1">
                        <button
                          onClick={() => handleSetRelevance(enr.link_id, 'RELEVANT')}
                          disabled={updatingLinkId === enr.link_id}
                          className={`px-2 py-0.5 rounded text-[10px] border transition-colors ${
                            enr.analyst_relevance === 'RELEVANT'
                              ? 'bg-emerald-500/20 border-emerald-500/40 text-emerald-300'
                              : 'bg-soc-bg border-soc-border text-slate-400 hover:text-white'
                          }`}
                        >
                          Relevant
                        </button>
                        <button
                          onClick={() => handleSetRelevance(enr.link_id, 'NOT_RELEVANT')}
                          disabled={updatingLinkId === enr.link_id}
                          className={`px-2 py-0.5 rounded text-[10px] border transition-colors ${
                            enr.analyst_relevance === 'NOT_RELEVANT'
                              ? 'bg-slate-600/30 border-slate-500/40 text-slate-200'
                              : 'bg-soc-bg border-soc-border text-slate-400 hover:text-white'
                          }`}
                        >
                          Not Relevant
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Process Lineage (if available) */}
        {(event.process_name || event.process_command_line) && (
          <div>
            <h3 className="text-xs font-semibold uppercase text-slate-400 tracking-wider mb-2 flex items-center gap-1.5">
              <Terminal className="w-4 h-4 text-soc-cyan" />
              Process Lineage
            </h3>
            <div className="bg-soc-bg p-3.5 rounded-lg border border-soc-border space-y-2 font-mono">
              {event.process_name && (
                <div>
                  <span className="text-slate-500 block text-[10px]">PROCESS IMAGE</span>
                  <span className="text-slate-200 break-all">{event.process_name}</span>
                </div>
              )}
              {event.process_command_line && (
                <div>
                  <span className="text-slate-500 block text-[10px]">COMMAND LINE</span>
                  <p className="text-amber-300 bg-soc-card p-2 rounded border border-soc-border break-all whitespace-pre-wrap">
                    {event.process_command_line}
                  </p>
                </div>
              )}
              {event.parent_process_name && (
                <div>
                  <span className="text-slate-500 block text-[10px]">PARENT PROCESS</span>
                  <span className="text-slate-400 break-all">{event.parent_process_name}</span>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Preserved Raw Payload */}
        <div>
          <div className="flex items-center justify-between mb-2">
            <h3 className="text-xs font-semibold uppercase text-slate-400 tracking-wider flex items-center gap-1.5">
              <FileJson className="w-4 h-4 text-soc-cyan" />
              Preserved Raw Telemetry Payload
            </h3>
            <button
              onClick={handleCopyJson}
              className="text-slate-400 hover:text-white flex items-center gap-1 text-[11px] px-2 py-0.5 bg-soc-bg border border-soc-border rounded hover:border-slate-500 transition-colors"
            >
              {copied ? (
                <>
                  <Check className="w-3 h-3 text-soc-emerald" />
                  <span className="text-soc-emerald">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3 h-3" />
                  <span>Copy JSON</span>
                </>
              )}
            </button>
          </div>
          <pre className="bg-soc-bg border border-soc-border p-3 rounded-lg overflow-x-auto text-[11px] font-mono text-slate-300 max-h-64 leading-relaxed">
            {JSON.stringify(event.raw_payload, null, 2)}
          </pre>
        </div>
      </div>
    </div>
  );
};
