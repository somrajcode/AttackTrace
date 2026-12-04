import React, { useState, useEffect, useMemo } from 'react';
import {
  Grid3X3,
  Search,
  ExternalLink,
  ShieldCheck,
  ShieldAlert,
  Info,
  X,
  Layers,
  ArrowRight,
  Database,
  Terminal,
  Activity
} from 'lucide-react';
import { Link } from 'react-router-dom';
import api from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';

export const MitrePage = () => {
  const [matrixData, setMatrixData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [filterMode, setFilterMode] = useState('all'); // all | covered
  const [selectedTechnique, setSelectedTechnique] = useState(null);
  const [techniqueDetail, setTechniqueDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);

  useEffect(() => {
    const fetchMatrix = async () => {
      try {
        const res = await api.get('/mitre/matrix');
        setMatrixData(res.data);
      } catch (err) {
        console.error('Failed to load MITRE matrix:', err);
      } finally {
        setLoading(false);
      }
    };
    fetchMatrix();
  }, []);

  const handleSelectTechnique = async (techId) => {
    setSelectedTechnique(techId);
    setDetailLoading(true);
    try {
      const res = await api.get(`/mitre/techniques/${techId}`);
      setTechniqueDetail(res.data);
    } catch (err) {
      console.error('Failed to load technique detail:', err);
    } finally {
      setDetailLoading(false);
    }
  };

  // Filter techniques by search query and coverage filter
  const filteredTactics = useMemo(() => {
    if (!matrixData?.tactics) return [];
    const q = search.toLowerCase().trim();

    return matrixData.tactics.map((tactic) => {
      const filteredTechs = tactic.techniques.filter((t) => {
        const matchesQuery =
          !q ||
          t.technique_id.toLowerCase().includes(q) ||
          t.name.toLowerCase().includes(q) ||
          (t.rule_code && t.rule_code.toLowerCase().includes(q));

        const matchesFilter = filterMode === 'all' || (filterMode === 'covered' && t.is_covered);

        return matchesQuery && matchesFilter;
      });

      return {
        ...tactic,
        filteredTechniques: filteredTechs,
      };
    });
  }, [matrixData, search, filterMode]);

  if (loading) {
    return (
      <div className="py-24 text-center text-slate-400 font-mono text-xs">
        Loading MITRE ATT&CK Enterprise Matrix...
      </div>
    );
  }

  return (
    <div className="space-y-6 pb-12">
      {/* Header and Controls */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-xl font-bold text-white flex items-center gap-2">
              <Grid3X3 className="w-5 h-5 text-soc-cyan" />
              MITRE ATT&CK Enterprise Matrix
            </h1>
            <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-purple-500/10 border border-purple-500/30 text-purple-300">
              v14 Enterprise
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Tactics and Enterprise technique mapping linked to active telemetry detections and Sentinel KQL queries
          </p>
        </div>

        <div className="flex items-center flex-wrap gap-2.5">
          {/* Search bar */}
          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-400" />
            <input
              type="text"
              placeholder="Search technique or ID (e.g. T1059)..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="bg-soc-card border border-soc-border rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-cyan w-64"
            />
          </div>

          {/* Filter toggle */}
          <div className="inline-flex rounded-lg border border-soc-border bg-soc-card p-0.5 text-xs">
            <button
              onClick={() => setFilterMode('all')}
              className={`px-3 py-1 font-medium rounded-md transition-colors ${
                filterMode === 'all'
                  ? 'bg-soc-cyan text-slate-950 font-bold'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              All Techniques
            </button>
            <button
              onClick={() => setFilterMode('covered')}
              className={`px-3 py-1 font-medium rounded-md transition-colors ${
                filterMode === 'covered'
                  ? 'bg-purple-600 text-white font-bold'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Covered ({matrixData?.covered_techniques || 0})
            </button>
          </div>
        </div>
      </div>

      {/* Coverage Banner Strip */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 bg-soc-card p-4 rounded-xl border border-soc-border">
        <div>
          <span className="text-[10px] text-slate-500 block uppercase font-mono">Enterprise Tactics</span>
          <span className="text-xl font-bold font-mono text-white mt-0.5 block">
            {matrixData?.total_tactics || 12} Tactics
          </span>
          <span className="text-[11px] text-slate-400">Standard attack lifecycle</span>
        </div>

        <div>
          <span className="text-[10px] text-slate-500 block uppercase font-mono">Cataloged Techniques</span>
          <span className="text-xl font-bold font-mono text-white mt-0.5 block">
            {matrixData?.total_techniques || 0} Techniques
          </span>
          <span className="text-[11px] text-slate-400">Core enterprise threats</span>
        </div>

        <div>
          <span className="text-[10px] text-slate-500 block uppercase font-mono">Platform Coverage</span>
          <span className="text-xl font-bold font-mono text-purple-400 mt-0.5 block">
            {matrixData?.covered_techniques || 0} Active ({matrixData?.coverage_percentage || 0}%)
          </span>
          <div className="w-full bg-slate-800 rounded-full h-1.5 mt-1.5">
            <div
              className="h-full rounded-full bg-purple-500 transition-all duration-500"
              style={{ width: `${matrixData?.coverage_percentage || 0}%` }}
            />
          </div>
        </div>

        <div>
          <span className="text-[10px] text-slate-500 block uppercase font-mono">Telemetry Correlation</span>
          <span className="text-xl font-bold font-mono text-soc-cyan mt-0.5 block">
            End-to-End
          </span>
          <span className="text-[11px] text-slate-400">Identity → Endpoint → C2</span>
        </div>
      </div>

      {/* Interactive Matrix Columns Stream */}
      <div className="overflow-x-auto pb-4">
        <div className="inline-flex gap-3 min-w-[1400px]">
          {filteredTactics.map((tactic) => (
            <div
              key={tactic.tactic_id}
              className="w-56 shrink-0 flex flex-col rounded-xl bg-soc-card border border-soc-border overflow-hidden"
            >
              {/* Tactic Header */}
              <div className="p-3 bg-soc-bg/90 border-b border-soc-border">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono text-slate-400">{tactic.tactic_id}</span>
                  <span className="text-[10px] font-mono font-bold px-1.5 py-0.2 rounded bg-purple-500/20 text-purple-300">
                    {tactic.covered_techniques}/{tactic.total_techniques}
                  </span>
                </div>
                <h3 className="text-xs font-bold text-white mt-1 leading-tight">
                  {tactic.tactic_name}
                </h3>
              </div>

              {/* Techniques List */}
              <div className="p-2 space-y-2 flex-1 overflow-y-auto max-h-[550px]">
                {tactic.filteredTechniques.length === 0 ? (
                  <div className="py-6 text-center text-[11px] text-slate-500 font-mono">
                    No matching techniques
                  </div>
                ) : (
                  tactic.filteredTechniques.map((tech) => (
                    <button
                      key={tech.technique_id}
                      onClick={() => handleSelectTechnique(tech.technique_id)}
                      className={`w-full text-left p-2.5 rounded-lg border text-xs transition-all ${
                        selectedTechnique === tech.technique_id
                          ? 'border-soc-cyan bg-soc-cyan/10 ring-1 ring-soc-cyan'
                          : tech.is_covered
                          ? 'bg-purple-950/20 border-purple-500/40 hover:border-purple-400'
                          : 'bg-soc-bg/40 border-soc-border hover:border-slate-600'
                      }`}
                    >
                      <div className="flex items-center justify-between mb-1">
                        <span className="font-mono text-[10px] font-bold text-slate-400">
                          {tech.technique_id}
                        </span>
                        {tech.is_covered ? (
                          <span className="w-2 h-2 rounded-full bg-emerald-400 shadow-sm shadow-emerald-400/50" title="Detected by AttackTrace" />
                        ) : (
                          <span className="w-1.5 h-1.5 rounded-full bg-slate-600" title="Baseline Reference" />
                        )}
                      </div>
                      <p className="font-semibold text-slate-200 line-clamp-2 leading-tight">
                        {tech.name}
                      </p>

                      {tech.rule_code && (
                        <div className="mt-2 pt-1.5 border-t border-purple-500/20 flex items-center justify-between text-[10px] font-mono">
                          <span className="text-soc-cyan truncate">{tech.rule_code}</span>
                          <span className="text-purple-300 capitalize">{tech.severity}</span>
                        </div>
                      )}
                    </button>
                  ))
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Technique Detail Slide-over / Modal */}
      {selectedTechnique && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex justify-end animate-fadeIn">
          <div className="w-full max-w-xl bg-soc-card border-l border-soc-border h-full flex flex-col p-6 overflow-y-auto space-y-6 shadow-2xl">
            {/* Drawer Header */}
            <div className="flex items-start justify-between pb-4 border-b border-soc-border">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-sm font-bold text-soc-cyan">
                    {selectedTechnique}
                  </span>
                  {techniqueDetail?.is_covered ? (
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
                      DETECTED BY ATTACKTRACE
                    </span>
                  ) : (
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-400">
                      REFERENCE CANDIDATE
                    </span>
                  )}
                </div>
                <h2 className="text-lg font-bold text-white mt-1">
                  {techniqueDetail?.name || 'Loading Technique...'}
                </h2>
                <p className="text-xs text-slate-400 font-mono mt-0.5">
                  Tactic: {techniqueDetail?.tactic_name} ({techniqueDetail?.tactic_id})
                </p>
              </div>

              <button
                onClick={() => setSelectedTechnique(null)}
                className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-soc-hover"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {detailLoading ? (
              <div className="py-24 text-center text-slate-400 font-mono text-xs">
                Fetching Technique Telemetry and SOC Significance...
              </div>
            ) : techniqueDetail ? (
              <div className="space-y-6 text-xs">
                {/* Description */}
                <div className="space-y-2">
                  <h4 className="font-bold text-white flex items-center gap-1.5 uppercase font-mono text-[11px] text-slate-400">
                    <Info className="w-3.5 h-3.5 text-soc-cyan" />
                    Technique Overview
                  </h4>
                  <p className="text-slate-300 leading-relaxed font-sans bg-soc-bg/60 p-3 rounded-lg border border-soc-border">
                    {techniqueDetail.description}
                  </p>
                </div>

                {/* Practical SOC Significance */}
                <div className="space-y-2">
                  <h4 className="font-bold text-white flex items-center gap-1.5 uppercase font-mono text-[11px] text-amber-400">
                    <Activity className="w-3.5 h-3.5" />
                    Why This Matters to a SOC Analyst
                  </h4>
                  <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/20 text-slate-200 leading-relaxed font-sans">
                    {techniqueDetail.soc_analyst_significance}
                  </div>
                </div>

                {/* AttackTrace Built-In Rule Link if covered */}
                {techniqueDetail.is_covered && (
                  <div className="space-y-2">
                    <h4 className="font-bold text-white flex items-center gap-1.5 uppercase font-mono text-[11px] text-soc-cyan">
                      <ShieldCheck className="w-3.5 h-3.5" />
                      AttackTrace Detection Engine Mapping
                    </h4>
                    <div className="p-3 rounded-xl bg-soc-bg/80 border border-soc-border space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-bold text-soc-cyan">
                          {techniqueDetail.rule_code}
                        </span>
                        <SeverityBadge severity={techniqueDetail.severity || 'HIGH'} />
                      </div>
                      <p className="text-slate-300 font-mono text-[11px]">
                        {techniqueDetail.detection_logic_summary}
                      </p>
                    </div>
                  </div>
                )}

                {/* Required Data Sources */}
                <div className="space-y-2">
                  <h4 className="font-bold text-white flex items-center gap-1.5 uppercase font-mono text-[11px] text-purple-400">
                    <Database className="w-3.5 h-3.5" />
                    Required Telemetry Sources
                  </h4>
                  <div className="space-y-1.5">
                    {techniqueDetail.data_sources_needed.map((src, i) => (
                      <div
                        key={i}
                        className="p-2 rounded-lg bg-soc-bg/60 border border-soc-border font-mono text-[11px] text-slate-300 flex items-center gap-2"
                      >
                        <span className="w-1.5 h-1.5 rounded-full bg-purple-400 shrink-0" />
                        <span>{src}</span>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Navigation Links */}
                <div className="pt-4 border-t border-soc-border flex items-center justify-between gap-3">
                  <Link
                    to="/kql"
                    className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-soc-hover text-slate-200 font-semibold hover:bg-slate-800 transition-colors"
                  >
                    <Terminal className="w-4 h-4 text-soc-cyan" />
                    <span>View Sentinel KQL Query</span>
                  </Link>

                  <a
                    href={techniqueDetail.mitre_url}
                    target="_blank"
                    rel="noreferrer"
                    className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-soc-cyan text-slate-950 font-bold hover:bg-cyan-400 transition-colors"
                  >
                    <span>MITRE Framework</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
};
export default MitrePage;
