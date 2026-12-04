import React, { useState, useEffect, useMemo } from 'react';
import {
  Terminal,
  Search,
  Copy,
  Check,
  Filter,
  ShieldAlert,
  Info,
  HelpCircle,
  Sliders,
  CheckCircle2,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Database
} from 'lucide-react';
import { Link } from 'react-router-dom';
import api from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';

export const KqlLibraryPage = () => {
  const [kqlData, setKqlData] = useState({ items: [], available_tables: [], available_tactics: [] });
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [selectedTable, setSelectedTable] = useState('ALL');
  const [selectedTactic, setSelectedTactic] = useState('ALL');
  const [selectedSeverity, setSelectedSeverity] = useState('ALL');
  const [copiedId, setCopiedId] = useState(null);
  const [expandedCards, setExpandedCards] = useState({});

  useEffect(() => {
    const fetchKql = async () => {
      try {
        const res = await api.get('/kql');
        setKqlData(res.data);
      } catch (err) {
        console.error('Failed to load Sentinel KQL repository:', err);
      } finally {
        setLoading(false);
      }
    };
    fetchKql();
  }, []);

  const handleCopyQuery = (kqlId, query) => {
    navigator.clipboard.writeText(query.trim());
    setCopiedId(kqlId);
    setTimeout(() => setCopiedId(null), 2500);
  };

  const toggleExpand = (kqlId) => {
    setExpandedCards((prev) => ({
      ...prev,
      [kqlId]: !prev[kqlId],
    }));
  };

  const filteredItems = useMemo(() => {
    return kqlData.items.filter((item) => {
      const q = search.toLowerCase().trim();
      const matchesSearch =
        !q ||
        item.rule_name.toLowerCase().includes(q) ||
        item.rule_code.toLowerCase().includes(q) ||
        item.mitre_technique_id.toLowerCase().includes(q) ||
        item.query.toLowerCase().includes(q);

      const matchesTable =
        selectedTable === 'ALL' || item.target_tables.includes(selectedTable);

      const matchesTactic =
        selectedTactic === 'ALL' || item.mitre_tactic === selectedTactic;

      const matchesSeverity =
        selectedSeverity === 'ALL' || item.severity.toUpperCase() === selectedSeverity;

      return matchesSearch && matchesTable && matchesTactic && matchesSeverity;
    });
  }, [kqlData, search, selectedTable, selectedTactic, selectedSeverity]);

  if (loading) {
    return (
      <div className="py-24 text-center text-slate-400 font-mono text-xs">
        Loading Microsoft Sentinel KQL Detection Repository...
      </div>
    );
  }

  return (
    <div className="space-y-6 pb-12">
      {/* Page Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-xl font-bold text-white flex items-center gap-2">
              <Terminal className="w-5 h-5 text-soc-cyan" />
              Microsoft Sentinel KQL Detection Repository
            </h1>
            <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-soc-cyan/10 border border-soc-cyan/30 text-soc-cyan font-mono">
              {kqlData.total} Production Queries
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Production-accurate Kusto Query Language detections matching AttackTrace rules with schemas, tuning, and analyst investigation guides
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Link
            to="/mitre"
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-card hover:bg-soc-hover border border-soc-border text-xs font-medium text-slate-200 transition-colors"
          >
            <ShieldAlert className="w-3.5 h-3.5 text-purple-400" />
            <span>Open ATT&CK Matrix</span>
          </Link>
        </div>
      </div>

      {/* Filter and Search Ribbon */}
      <div className="p-4 rounded-xl bg-soc-card border border-soc-border space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          {/* Keyword Search */}
          <div className="relative md:col-span-2">
            <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-400" />
            <input
              type="text"
              placeholder="Search KQL queries, rule codes, or techniques..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full bg-soc-bg border border-soc-border rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-cyan"
            />
          </div>

          {/* Table filter */}
          <div>
            <select
              value={selectedTable}
              onChange={(e) => setSelectedTable(e.target.value)}
              className="w-full bg-soc-bg border border-soc-border rounded-lg px-3 py-1.5 text-xs text-slate-300 font-mono focus:outline-none focus:border-soc-cyan"
            >
              <option value="ALL">All Tables ({kqlData.available_tables.length})</option>
              {kqlData.available_tables.map((tbl) => (
                <option key={tbl} value={tbl}>
                  Table: {tbl}
                </option>
              ))}
            </select>
          </div>

          {/* Tactic filter */}
          <div>
            <select
              value={selectedTactic}
              onChange={(e) => setSelectedTactic(e.target.value)}
              className="w-full bg-soc-bg border border-soc-border rounded-lg px-3 py-1.5 text-xs text-slate-300 font-mono focus:outline-none focus:border-soc-cyan"
            >
              <option value="ALL">All Tactics ({kqlData.available_tactics.length})</option>
              {kqlData.available_tactics.map((tac) => (
                <option key={tac} value={tac}>
                  Tactic: {tac}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Quick Filter Tag Chips */}
        <div className="flex items-center gap-2 pt-1 overflow-x-auto text-xs">
          <span className="text-[11px] text-slate-500 font-mono flex items-center gap-1 shrink-0">
            <Filter className="w-3 h-3" /> Target Tables:
          </span>
          <button
            onClick={() => setSelectedTable('ALL')}
            className={`px-2 py-0.5 rounded text-[11px] font-mono shrink-0 transition-colors ${
              selectedTable === 'ALL'
                ? 'bg-soc-cyan text-slate-950 font-bold'
                : 'bg-soc-bg text-slate-400 hover:text-white'
            }`}
          >
            All
          </button>
          {kqlData.available_tables.map((tbl) => (
            <button
              key={tbl}
              onClick={() => setSelectedTable(tbl)}
              className={`px-2 py-0.5 rounded text-[11px] font-mono shrink-0 transition-colors ${
                selectedTable === tbl
                  ? 'bg-soc-cyan text-slate-950 font-bold'
                  : 'bg-soc-bg text-slate-400 hover:text-white'
              }`}
            >
              {tbl}
            </button>
          ))}
        </div>
      </div>

      {/* Query Cards Stream */}
      <div className="space-y-4">
        {filteredItems.length === 0 ? (
          <div className="p-12 text-center rounded-xl bg-soc-card border border-soc-border text-slate-400 font-mono text-xs">
            No Sentinel KQL queries match your active filters.
          </div>
        ) : (
          filteredItems.map((item) => {
            const isExpanded = expandedCards[item.kql_id] !== false; // Default expanded
            const isCopied = copiedId === item.kql_id;

            return (
              <div
                key={item.kql_id}
                className="rounded-2xl bg-soc-card border border-soc-border overflow-hidden shadow-lg transition-all"
              >
                {/* Card Header Bar */}
                <div className="p-4 bg-soc-bg/80 border-b border-soc-border flex flex-col md:flex-row md:items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-mono text-xs font-bold text-soc-cyan">
                        {item.kql_id}
                      </span>
                      <span className="text-slate-500">•</span>
                      <span className="font-mono text-xs text-slate-300">
                        {item.rule_code}
                      </span>
                      <SeverityBadge severity={item.severity} />
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-purple-500/10 border border-purple-500/30 text-purple-300">
                        {item.mitre_technique_id} ({item.mitre_tactic})
                      </span>
                    </div>
                    <h3 className="text-sm font-bold text-white mt-1.5">{item.rule_name}</h3>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {/* Copy KQL Button */}
                    <button
                      onClick={() => handleCopyQuery(item.kql_id, item.query)}
                      className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold transition-all shadow-sm ${
                        isCopied
                          ? 'bg-emerald-500 text-slate-950'
                          : 'bg-soc-cyan hover:bg-cyan-400 text-slate-950'
                      }`}
                      title="Copy complete KQL query to clipboard"
                    >
                      {isCopied ? (
                        <>
                          <Check className="w-3.5 h-3.5" />
                          <span>Copied!</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>Copy KQL</span>
                        </>
                      )}
                    </button>

                    <button
                      onClick={() => toggleExpand(item.kql_id)}
                      className="p-1.5 rounded-lg bg-soc-card hover:bg-soc-hover border border-soc-border text-slate-400 hover:text-white"
                      title={isExpanded ? 'Collapse Analysis' : 'Expand Analysis'}
                    >
                      {isExpanded ? (
                        <ChevronUp className="w-4 h-4" />
                      ) : (
                        <ChevronDown className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                </div>

                {/* Target Tables Tag Strip */}
                <div className="px-4 py-2 bg-slate-950/60 border-b border-soc-border flex items-center gap-2 text-xs font-mono">
                  <span className="text-[11px] text-slate-500 flex items-center gap-1">
                    <Database className="w-3 h-3 text-soc-cyan" />
                    Target Tables:
                  </span>
                  {item.target_tables.map((t) => (
                    <span
                      key={t}
                      className="px-2 py-0.5 rounded text-[11px] bg-slate-800 border border-slate-700 text-slate-200"
                    >
                      {t}
                    </span>
                  ))}
                </div>

                {/* KQL Code Block */}
                <div className="p-4 bg-slate-950 text-slate-200 font-mono text-xs overflow-x-auto border-b border-soc-border">
                  <pre className="text-cyan-300 leading-relaxed font-mono selection:bg-cyan-900 selection:text-white">
                    {item.query.trim()}
                  </pre>
                </div>

                {/* Expanded Detailed Analysis */}
                {isExpanded && (
                  <div className="p-5 space-y-4 text-xs bg-soc-card">
                    {/* Explanation */}
                    <div className="space-y-1">
                      <h4 className="font-bold text-white flex items-center gap-1.5 uppercase font-mono text-[11px] text-soc-cyan">
                        <Info className="w-3.5 h-3.5" />
                        Query Detection Logic & Rationale
                      </h4>
                      <p className="text-slate-300 leading-relaxed font-sans bg-soc-bg/60 p-3 rounded-lg border border-soc-border">
                        {item.explanation}
                      </p>
                    </div>

                    {/* False Positives & Tuning Advice Grid */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      {/* Expected False Positives */}
                      <div className="space-y-1.5">
                        <h4 className="font-bold text-white flex items-center gap-1.5 uppercase font-mono text-[11px] text-amber-400">
                          <HelpCircle className="w-3.5 h-3.5" />
                          Expected False Positives (SOC Triage Context)
                        </h4>
                        <div className="p-3 rounded-lg bg-amber-500/5 border border-amber-500/20 text-slate-300 font-sans whitespace-pre-line leading-relaxed">
                          {item.expected_false_positives}
                        </div>
                      </div>

                      {/* Recommended Tuning Advice */}
                      <div className="space-y-1.5">
                        <h4 className="font-bold text-white flex items-center gap-1.5 uppercase font-mono text-[11px] text-purple-400">
                          <Sliders className="w-3.5 h-3.5" />
                          Recommended Rule Tuning & Exclusions
                        </h4>
                        <div className="p-3 rounded-lg bg-purple-500/5 border border-purple-500/20 text-slate-300 font-sans leading-relaxed">
                          {item.tuning_advice}
                        </div>
                      </div>
                    </div>

                    {/* Step-by-Step Analyst Investigation Checklist */}
                    <div className="space-y-2 pt-1">
                      <h4 className="font-bold text-white flex items-center gap-1.5 uppercase font-mono text-[11px] text-emerald-400">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        SOC Analyst Investigation Playbook (When Alert Fires)
                      </h4>
                      <div className="space-y-1.5">
                        {item.investigation_guidance.map((step, idx) => (
                          <div
                            key={idx}
                            className="p-2.5 rounded-lg bg-soc-bg/60 border border-soc-border text-slate-200 font-sans text-xs flex items-start gap-2.5"
                          >
                            <span className="w-5 h-5 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 font-mono font-bold text-[10px] flex items-center justify-center shrink-0 mt-0.5">
                              {idx + 1}
                            </span>
                            <span className="leading-relaxed">{step}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
export default KqlLibraryPage;
