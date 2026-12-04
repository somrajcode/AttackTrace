import React from 'react';
import {
  ShieldAlert,
  AlertTriangle,
  ArrowDown,
  Terminal,
  Globe,
  Lock,
  Key,
  Database,
  Eye,
  Clock,
  Sparkles,
} from 'lucide-react';
import { SeverityBadge } from '../common/SeverityBadge';

const stageIcons = {
  'Initial Access': Key,
  'Execution': Terminal,
  'Credential Access': Lock,
  'Persistence': Database,
  'Command and Control': Globe,
  'Exfiltration': ShieldAlert,
};

export const AttackStoryTimeline = ({ nodes = [], onSelectEvent }) => {
  if (!nodes || nodes.length === 0) {
    return (
      <div className="p-12 text-center text-slate-400 bg-soc-card rounded-xl border border-soc-border">
        <Sparkles className="w-8 h-8 mx-auto text-soc-cyan mb-2" />
        <p className="font-semibold text-sm">No Attack Story Chronology Available</p>
        <p className="text-xs text-slate-500 mt-1">
          Run the correlation engine to assemble correlated events into a chronological attack chain.
        </p>
      </div>
    );
  }

  return (
    <div className="relative pl-6 sm:pl-8 space-y-6 before:absolute before:left-3 sm:before:left-4 before:top-3 before:bottom-3 before:w-0.5 before:bg-soc-border">
      {nodes.map((node, index) => {
        if (node.is_telemetry_gap) {
          return (
            <div key={node.id} className="relative group">
              {/* Gap Node Bullet */}
              <div className="absolute -left-6 sm:-left-8 top-3 w-6 h-6 rounded-full bg-amber-500/20 border-2 border-amber-400 flex items-center justify-center text-amber-400 shadow-md">
                <AlertTriangle className="w-3.5 h-3.5" />
              </div>

              {/* Gap Warning Card */}
              <div className="p-4 rounded-xl bg-amber-500/10 border-2 border-dashed border-amber-500/40 text-amber-300 space-y-1.5 shadow-sm">
                <div className="flex items-center justify-between text-xs font-mono font-bold">
                  <span className="flex items-center gap-1.5">
                    <AlertTriangle className="w-4 h-4 text-amber-400" />
                    IDENTIFIED TELEMETRY GAP
                  </span>
                  <span className="text-[11px] text-amber-400/80">
                    {new Date(node.timestamp).toISOString().slice(11, 19)} UTC
                  </span>
                </div>
                <p className="text-xs text-amber-200/90 leading-relaxed font-sans">
                  {node.description}
                </p>
                <div className="text-[10px] font-mono text-amber-400/70 pt-1">
                  &bull; {node.gap_notice} &bull; (AttackTrace explicitly surfaces gaps rather than fabricating missing steps)
                </div>
              </div>
            </div>
          );
        }

        const StageIcon = stageIcons[node.mitre_tactic] || Terminal;

        return (
          <div key={node.id} className="relative group">
            {/* Stage Bullet */}
            <div className="absolute -left-6 sm:-left-8 top-3 w-6 h-6 rounded-full bg-soc-card border-2 border-soc-cyan flex items-center justify-center text-soc-cyan shadow-md group-hover:scale-110 transition-transform">
              <span className="font-mono text-[10px] font-bold">{node.stage_number}</span>
            </div>

            {/* Stage Card */}
            <div className="p-4 rounded-xl bg-soc-card border border-soc-border hover:border-soc-cyan/40 transition-all shadow-md space-y-3">
              {/* Header */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="px-2 py-0.5 rounded bg-soc-cyan/10 border border-soc-cyan/30 text-soc-cyan font-mono text-[10px] font-semibold">
                    STAGE {node.stage_number}
                  </span>
                  {node.mitre_tactic && (
                    <span className="px-2 py-0.5 rounded bg-soc-bg border border-soc-border font-mono text-[10px] text-slate-300">
                      {node.mitre_tactic}
                    </span>
                  )}
                  {node.mitre_technique_id && (
                    <span className="px-2 py-0.5 rounded bg-soc-hover border border-soc-border font-mono text-[10px] text-slate-200 font-semibold">
                      {node.mitre_technique_id} ({node.mitre_technique_name})
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <SeverityBadge severity={node.severity} />
                  <span className="font-mono text-[11px] text-slate-400 flex items-center gap-1">
                    <Clock className="w-3 h-3 text-slate-500" />
                    {new Date(node.timestamp).toISOString().slice(11, 19)} UTC
                  </span>
                </div>
              </div>

              {/* Title & Description */}
              <div>
                <h4 className="text-sm font-bold text-white flex items-center gap-2">
                  <StageIcon className="w-4 h-4 text-soc-cyan" />
                  {node.title}
                </h4>
                <p className="text-xs text-slate-300 mt-1 leading-relaxed">
                  {node.description}
                </p>
              </div>

              {/* Entities & Correlation Rationale */}
              <div className="pt-2 border-t border-soc-border/60 flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono">
                <div className="flex flex-wrap items-center gap-2 text-slate-400">
                  <span className="text-slate-500 font-sans">Correlation Link:</span>
                  <span className="text-soc-cyan">{node.correlation_reason}</span>
                </div>

                {node.event_id && (
                  <button
                    onClick={() => onSelectEvent && onSelectEvent({ id: node.event_id })}
                    className="text-xs text-slate-300 hover:text-white flex items-center gap-1 px-2.5 py-1 rounded bg-soc-bg border border-soc-border hover:border-slate-500 transition-colors font-sans"
                  >
                    <Eye className="w-3.5 h-3.5 text-soc-cyan" />
                    <span>View Event #{node.event_id}</span>
                  </button>
                )}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
};
