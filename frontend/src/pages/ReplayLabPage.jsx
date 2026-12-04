import React, { useState, useEffect, useCallback } from 'react';
import {
  PlaySquare,
  Play,
  RotateCcw,
  StepForward,
  CheckCircle2,
  AlertTriangle,
  Flame,
  ShieldAlert,
  ArrowRight,
  Clock,
  Layers,
  Terminal,
  Activity,
  Check,
  RefreshCw,
  ExternalLink,
  BookOpen
} from 'lucide-react';
import { Link } from 'react-router-dom';
import api from '../services/api';

export const ReplayLabPage = () => {
  const [scenarios, setScenarios] = useState([]);
  const [selectedScenarioId, setSelectedScenarioId] = useState('SCENARIO-01');
  const [scenarioDetail, setScenarioDetail] = useState(null);
  const [currentStageIndex, setCurrentStageIndex] = useState(0); // 0 = not started
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [playing, setPlaying] = useState(false);
  const [stepLoading, setStepLoading] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [lastResult, setLastResult] = useState(null);
  const [recentEvents, setRecentEvents] = useState([]);

  // Fetch scenarios list
  useEffect(() => {
    const fetchScenarios = async () => {
      try {
        const res = await api.get('/simulation/scenarios');
        setScenarios(res.data);
      } catch (err) {
        console.error('Failed to load scenarios:', err);
      } finally {
        setLoading(false);
      }
    };
    fetchScenarios();
  }, []);

  // Fetch selected scenario detail
  const fetchScenarioDetail = useCallback(async (id) => {
    setDetailLoading(true);
    setCurrentStageIndex(0);
    setLastResult(null);
    setRecentEvents([]);
    try {
      const res = await api.get(`/simulation/scenarios/${id}`);
      setScenarioDetail(res.data);
    } catch (err) {
      console.error('Failed to load scenario detail:', err);
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    if (selectedScenarioId) {
      fetchScenarioDetail(selectedScenarioId);
    }
  }, [selectedScenarioId, fetchScenarioDetail]);

  // 1-Click Complete Replay
  const handlePlayAll = async () => {
    if (!selectedScenarioId) return;
    setPlaying(true);
    setLastResult(null);
    try {
      const res = await api.post(`/simulation/scenarios/${selectedScenarioId}/play-all`);
      setLastResult(res.data);
      if (scenarioDetail) {
        setCurrentStageIndex(scenarioDetail.total_stages);
      }
      // Fetch latest events
      const evtRes = await api.get('/events?limit=8');
      setRecentEvents(evtRes.data.items || []);
    } catch (err) {
      console.error('Failed to replay scenario:', err);
      alert('Simulation replay failed: ' + (err.response?.data?.detail || err.message));
    } finally {
      setPlaying(false);
    }
  };

  // Step-by-Step Playback
  const handleStepForward = async () => {
    if (!scenarioDetail) return;
    const nextStage = currentStageIndex + 1;
    if (nextStage > scenarioDetail.total_stages) return;

    setStepLoading(true);
    try {
      const res = await api.post(`/simulation/scenarios/${selectedScenarioId}/step/${nextStage}`);
      setLastResult(res.data);
      setCurrentStageIndex(nextStage);
      // Fetch latest events
      const evtRes = await api.get('/events?limit=8');
      setRecentEvents(evtRes.data.items || []);
    } catch (err) {
      console.error('Failed to advance step:', err);
      alert('Step advancement failed: ' + (err.response?.data?.detail || err.message));
    } finally {
      setStepLoading(false);
    }
  };

  // Reset Simulation Lab
  const handleResetLab = async () => {
    if (!confirm('Reset entire AttackTrace simulation lab? This will clear all events, alerts, and incidents.')) {
      return;
    }
    setResetting(true);
    try {
      await api.post('/simulation/reset');
      setCurrentStageIndex(0);
      setLastResult({
        message: 'Lab reset complete. All simulation data cleared.',
        events_injected: 0,
        alerts_generated: 0,
        incidents_created: 0,
      });
      setRecentEvents([]);
    } catch (err) {
      console.error('Failed to reset lab:', err);
    } finally {
      setResetting(false);
    }
  };

  const getDifficultyBadge = (diff) => {
    switch (diff) {
      case 'Entry-Level':
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
            Entry-Level
          </span>
        );
      case 'Intermediate':
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-500/10 border border-amber-500/30 text-amber-400">
            Intermediate
          </span>
        );
      case 'Advanced':
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-purple-500/10 border border-purple-500/30 text-purple-300">
            Advanced
          </span>
        );
      default:
        return null;
    }
  };

  if (loading) {
    return (
      <div className="py-24 text-center text-slate-400 font-mono text-xs">
        Loading SOC Replay Lab Attack Scenarios...
      </div>
    );
  }

  return (
    <div className="space-y-6 pb-12">
      {/* Simulation Lab Disclaimer */}
      <div className="flex items-center justify-between px-4 py-2.5 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-300 text-xs font-mono">
        <div className="flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
          <span className="font-semibold uppercase tracking-wider">Guided Attack Replay:</span>
          <span>Deterministic threat simulations for interview demonstration and detection engineering validation.</span>
        </div>
        <span className="text-[10px] text-amber-400 font-bold bg-amber-500/20 px-2 py-0.5 rounded">
          Lab Simulation Mode
        </span>
      </div>

      {/* Header and Reset Control */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <PlaySquare className="w-5 h-5 text-soc-cyan" />
            SOC Replay Lab
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Simulate realistic multi-stage cyber attacks step-by-step or in one-click, observing live event ingestion, detection, and attack story correlation
          </p>
        </div>

        <button
          onClick={handleResetLab}
          disabled={resetting}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-card hover:bg-soc-hover border border-soc-border text-xs font-medium text-slate-300 hover:text-white transition-colors disabled:opacity-50"
          title="Clear all events, alerts, and incidents"
        >
          <RotateCcw className={`w-3.5 h-3.5 text-amber-400 ${resetting ? 'animate-spin' : ''}`} />
          <span>Reset Lab State</span>
        </button>
      </div>

      {/* Scenario Selector Carousel / Grid */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
        {scenarios.map((scen) => {
          const isSelected = selectedScenarioId === scen.scenario_id;
          return (
            <div
              key={scen.scenario_id}
              onClick={() => setSelectedScenarioId(scen.scenario_id)}
              className={`p-3.5 rounded-xl border cursor-pointer transition-all flex flex-col justify-between ${
                isSelected
                  ? 'bg-soc-cyan/10 border-soc-cyan ring-1 ring-soc-cyan shadow-lg shadow-soc-cyan/5'
                  : 'bg-soc-card border-soc-border hover:border-slate-600'
              }`}
            >
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="font-mono text-[10px] font-bold text-slate-400">
                    {scen.scenario_id}
                  </span>
                  {getDifficultyBadge(scen.difficulty)}
                </div>
                <h3 className="font-bold text-xs text-white line-clamp-2 leading-tight">
                  {scen.name}
                </h3>
                <p className="text-[11px] text-slate-400 line-clamp-2 mt-1 font-sans">
                  {scen.description}
                </p>
              </div>

              <div className="mt-3 pt-2 border-t border-soc-border/60 flex items-center justify-between text-[10px] font-mono text-slate-400">
                <span>{scen.total_stages} Stages</span>
                <span>{scen.estimated_duration}</span>
              </div>
            </div>
          );
        })}
      </div>

      {/* Selected Scenario Interactive Console */}
      {scenarioDetail && (
        <div className="space-y-6">
          {/* Scenario Overview Card */}
          <div className="p-5 rounded-2xl bg-soc-card border border-soc-border space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold text-soc-cyan">
                    {scenarioDetail.scenario_id}
                  </span>
                  {getDifficultyBadge(scenarioDetail.difficulty)}
                  <span className="text-[11px] font-mono text-slate-400 flex items-center gap-1">
                    <Clock className="w-3 h-3" />
                    Est. Duration: {scenarioDetail.estimated_duration}
                  </span>
                </div>
                <h2 className="text-lg font-bold text-white mt-1">{scenarioDetail.name}</h2>
              </div>

              {/* Action Controls Deck */}
              <div className="flex items-center gap-2 shrink-0">
                {/* 1-Click Complete Replay Button */}
                <button
                  onClick={handlePlayAll}
                  disabled={playing || stepLoading}
                  className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 transition-colors shadow-md shadow-soc-cyan/10 disabled:opacity-50"
                >
                  <Play className={`w-3.5 h-3.5 ${playing ? 'animate-pulse' : ''}`} />
                  <span>{playing ? 'Simulating All Stages...' : '1-Click Full Attack Replay'}</span>
                </button>

                {/* Step Forward Button */}
                <button
                  onClick={handleStepForward}
                  disabled={
                    playing ||
                    stepLoading ||
                    currentStageIndex >= scenarioDetail.total_stages
                  }
                  className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-soc-bg hover:bg-soc-hover border border-soc-border text-xs font-medium text-slate-200 transition-colors disabled:opacity-40"
                  title="Inject next attack stage sequentially"
                >
                  <StepForward className="w-3.5 h-3.5 text-soc-cyan" />
                  <span>
                    {stepLoading
                      ? 'Injecting...'
                      : currentStageIndex >= scenarioDetail.total_stages
                      ? 'All Stages Injected'
                      : `Step Stage ${currentStageIndex + 1}`}
                  </span>
                </button>
              </div>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed font-sans bg-soc-bg/60 p-3.5 rounded-xl border border-soc-border/60">
              {scenarioDetail.description}
            </p>

            {/* Learning Objectives Box (Interview talking points) */}
            <div className="p-4 rounded-xl bg-purple-500/5 border border-purple-500/20 space-y-2">
              <h4 className="text-xs font-bold text-purple-300 flex items-center gap-1.5 uppercase font-mono">
                <BookOpen className="w-3.5 h-3.5" />
                SOC Analyst Interview Talking Points & Learning Objectives
              </h4>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                {scenarioDetail.learning_objectives.map((obj, i) => (
                  <div
                    key={i}
                    className="p-2 rounded-lg bg-soc-card border border-purple-500/20 text-[11px] text-slate-300 font-sans flex items-start gap-2"
                  >
                    <span className="w-4 h-4 rounded-full bg-purple-500/20 text-purple-300 font-mono font-bold text-[9px] flex items-center justify-center shrink-0 mt-0.5">
                      {i + 1}
                    </span>
                    <span className="leading-tight">{obj}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Sequential Stages Progress Track */}
          <div className="p-5 rounded-2xl bg-soc-card border border-soc-border space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Layers className="w-4 h-4 text-soc-cyan" />
                Attack Stages Execution Sequence
              </h3>
              <span className="text-[11px] font-mono text-slate-400">
                Progress: {currentStageIndex} / {scenarioDetail.total_stages} Stages Completed
              </span>
            </div>

            {/* Stages Stepper */}
            <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-5 gap-3">
              {scenarioDetail.stages.map((stage) => {
                const isExecuted = currentStageIndex >= stage.stage_number;
                const isCurrent = currentStageIndex === stage.stage_number;

                return (
                  <div
                    key={stage.stage_number}
                    className={`p-3.5 rounded-xl border text-xs transition-all space-y-2 ${
                      isExecuted
                        ? 'bg-emerald-500/5 border-emerald-500/30'
                        : isCurrent
                        ? 'bg-soc-cyan/10 border-soc-cyan'
                        : 'bg-soc-bg/40 border-soc-border opacity-70'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-[10px] font-mono font-bold text-slate-400">
                        Stage {stage.stage_number}
                      </span>
                      {isExecuted ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                      ) : (
                        <span className="w-2 h-2 rounded-full bg-slate-600" />
                      )}
                    </div>

                    <h4 className="font-bold text-white text-xs leading-tight">
                      {stage.stage_title}
                    </h4>

                    <p className="text-[11px] text-slate-400 font-sans line-clamp-3">
                      {stage.explanation}
                    </p>

                    <div className="pt-2 border-t border-soc-border/60 flex items-center justify-between text-[10px] font-mono">
                      <span className="text-purple-300">{stage.mitre_technique_id}</span>
                      <span className="text-slate-400">{stage.expected_event_count} Evts</span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Results Feedback & Quick Links */}
          {lastResult && (
            <div className="p-4 rounded-xl bg-gradient-to-r from-soc-card via-soc-card to-soc-hover border border-soc-border flex flex-col md:flex-row md:items-center justify-between gap-4 animate-fadeIn">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span className="font-mono text-xs font-bold text-emerald-300">
                    Simulation Pipeline Processed
                  </span>
                </div>
                <p className="text-xs text-slate-200">{lastResult.message}</p>
                <div className="flex items-center gap-4 text-xs font-mono text-slate-400 pt-1">
                  <span>Injected Events: <strong className="text-soc-cyan">{lastResult.events_injected}</strong></span>
                  <span>•</span>
                  <span>Alerts Generated: <strong className="text-amber-400">{lastResult.alerts_generated}</strong></span>
                  <span>•</span>
                  <span>Incidents Correlated: <strong className="text-red-400">{lastResult.incidents_created}</strong></span>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <Link
                  to="/incidents"
                  className="px-3.5 py-1.5 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 transition-colors flex items-center gap-1.5 shadow-sm"
                >
                  <span>Open Incident Workbench</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </Link>
                <Link
                  to="/alerts"
                  className="px-3 py-1.5 rounded-lg bg-soc-bg hover:bg-soc-hover border border-soc-border text-xs text-slate-200 transition-colors"
                >
                  Inspect Alerts
                </Link>
              </div>
            </div>
          )}

          {/* Live Ingested Telemetry Feed */}
          {recentEvents.length > 0 && (
            <div className="p-5 rounded-2xl bg-soc-card border border-soc-border space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-bold text-white flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-soc-cyan" />
                  Live Replay Telemetry Stream
                </h3>
                <Link to="/events" className="text-[11px] text-soc-cyan hover:underline font-mono inline-flex items-center gap-1">
                  View Full Event Store <ArrowRight className="w-3 h-3" />
                </Link>
              </div>

              <div className="bg-slate-950 p-3 rounded-xl border border-soc-border overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="text-slate-500 border-b border-slate-800 text-[10px] uppercase">
                      <th className="pb-2">Time (UTC)</th>
                      <th className="pb-2">Source</th>
                      <th className="pb-2">EID</th>
                      <th className="pb-2">User</th>
                      <th className="pb-2">Host</th>
                      <th className="pb-2">Command / Summary</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {recentEvents.map((ev) => (
                      <tr key={ev.id} className="text-slate-300 hover:text-white">
                        <td className="py-1.5 pr-3 text-slate-500 whitespace-nowrap">
                          {new Date(ev.timestamp).toISOString().slice(11, 19)}
                        </td>
                        <td className="py-1.5 pr-3 text-soc-cyan whitespace-nowrap">{ev.source_type}</td>
                        <td className="py-1.5 pr-3 text-purple-300 font-bold">{ev.event_id_code}</td>
                        <td className="py-1.5 pr-3 text-amber-300 whitespace-nowrap">{ev.username || '-'}</td>
                        <td className="py-1.5 pr-3 text-slate-400 whitespace-nowrap">{ev.hostname || '-'}</td>
                        <td className="py-1.5 text-slate-300 truncate max-w-md">
                          {ev.process_command_line || ev.event_description}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
export default ReplayLabPage;
