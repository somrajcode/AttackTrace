import React, { useState, useEffect } from 'react';
import { Sliders, X, CheckCircle2, Shield, Clock, AlertTriangle } from 'lucide-react';
import api from '../../services/api';
import { SeverityBadge } from '../common/SeverityBadge';

export const RuleTuningModal = ({ isOpen, onClose, onRuleUpdated }) => {
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [savingCode, setSavingCode] = useState(null);
  const [successMsg, setSuccessMsg] = useState('');

  useEffect(() => {
    if (!isOpen) return;
    setLoading(true);
    api.get('/rules')
      .then((res) => {
        setRules(res.data);
      })
      .catch((err) => {
        console.error('Failed to load detection rules:', err);
      })
      .finally(() => {
        setLoading(false);
      });
  }, [isOpen]);

  const handleUpdate = async (ruleCode, patchData) => {
    setSavingCode(ruleCode);
    setSuccessMsg('');
    try {
      const res = await api.patch(`/rules/${ruleCode}`, patchData);
      setRules((prev) =>
        prev.map((r) => (r.rule_code === ruleCode ? res.data : r))
      );
      setSuccessMsg(`Rule ${ruleCode} updated successfully.`);
      if (onRuleUpdated) onRuleUpdated();
      setTimeout(() => setSuccessMsg(''), 3000);
    } catch (err) {
      console.error('Failed to update rule:', err);
    } finally {
      setSavingCode(null);
    }
  };

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4 z-50">
      <div className="bg-soc-card border border-soc-border rounded-xl w-full max-w-4xl max-h-[85vh] flex flex-col shadow-2xl">
        {/* Header */}
        <div className="p-5 border-b border-soc-border flex items-center justify-between bg-soc-bg/50">
          <div className="flex items-center gap-2.5">
            <Sliders className="w-5 h-5 text-soc-cyan" />
            <div>
              <h2 className="text-base font-bold text-white">Detection Rules & Threshold Tuning</h2>
              <p className="text-xs text-slate-400">
                Adjust sliding-window intervals, threshold counts, and rule toggles
              </p>
            </div>
          </div>
          <button onClick={onClose} className="p-1 text-slate-400 hover:text-white rounded">
            <X className="w-5 h-5" />
          </button>
        </div>

        {successMsg && (
          <div className="mx-5 mt-4 p-3 bg-soc-emerald/10 border border-soc-emerald/30 text-emerald-400 rounded-lg text-xs flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4" />
            <span>{successMsg}</span>
          </div>
        )}

        {/* Rule List */}
        <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
          {loading ? (
            <div className="py-16 text-center text-slate-400 font-mono">
              Loading detection rules catalog...
            </div>
          ) : (
            rules.map((rule) => (
              <div
                key={rule.rule_code}
                className={`p-4 rounded-xl border transition-colors ${
                  rule.is_enabled
                    ? 'bg-soc-bg border-soc-border'
                    : 'bg-soc-bg/40 border-soc-border/40 opacity-60'
                }`}
              >
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-bold text-soc-cyan">
                        {rule.rule_code}
                      </span>
                      <SeverityBadge severity={rule.severity} />
                      <span className="text-[10px] font-mono text-slate-400 bg-soc-card px-2 py-0.5 rounded border border-soc-border">
                        {rule.mitre_technique_id} ({rule.mitre_technique_name})
                      </span>
                    </div>
                    <h3 className="text-sm font-semibold text-white mt-1">{rule.name}</h3>
                    <p className="text-slate-400 mt-1 text-[11px] leading-relaxed">
                      {rule.description}
                    </p>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      onClick={() =>
                        handleUpdate(rule.rule_code, { is_enabled: !rule.is_enabled })
                      }
                      disabled={savingCode === rule.rule_code}
                      className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                        rule.is_enabled
                          ? 'bg-soc-emerald/10 text-emerald-400 border-soc-emerald/30 hover:bg-soc-emerald/20'
                          : 'bg-slate-800 text-slate-400 border-soc-border hover:bg-slate-700'
                      }`}
                    >
                      {rule.is_enabled ? 'Enabled' : 'Disabled'}
                    </button>
                  </div>
                </div>

                {/* Tunable Parameters */}
                <div className="mt-4 pt-3 border-t border-soc-border/60 grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1">
                      Threshold Count
                    </label>
                    <input
                      type="number"
                      min="1"
                      max="100"
                      defaultValue={rule.threshold_count}
                      onBlur={(e) => {
                        const val = parseInt(e.target.value);
                        if (val && val !== rule.threshold_count) {
                          handleUpdate(rule.rule_code, { threshold_count: val });
                        }
                      }}
                      className="w-full bg-soc-card border border-soc-border rounded px-2.5 py-1 text-xs text-slate-200 font-mono focus:outline-none focus:border-soc-cyan"
                    />
                  </div>

                  <div>
                    <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1">
                      Time Window (Seconds)
                    </label>
                    <input
                      type="number"
                      min="10"
                      max="3600"
                      step="30"
                      defaultValue={rule.time_window_seconds}
                      onBlur={(e) => {
                        const val = parseInt(e.target.value);
                        if (val && val !== rule.time_window_seconds) {
                          handleUpdate(rule.rule_code, { time_window_seconds: val });
                        }
                      }}
                      className="w-full bg-soc-card border border-soc-border rounded px-2.5 py-1 text-xs text-slate-200 font-mono focus:outline-none focus:border-soc-cyan"
                    />
                  </div>

                  <div>
                    <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1">
                      Severity Rating
                    </label>
                    <select
                      value={rule.severity}
                      onChange={(e) =>
                        handleUpdate(rule.rule_code, { severity: e.target.value })
                      }
                      className="w-full bg-soc-card border border-soc-border rounded px-2.5 py-1 text-xs text-slate-200 font-mono focus:outline-none focus:border-soc-cyan"
                    >
                      <option value="LOW">LOW</option>
                      <option value="MEDIUM">MEDIUM</option>
                      <option value="HIGH">HIGH</option>
                      <option value="CRITICAL">CRITICAL</option>
                    </select>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
