import React, { useState, useEffect, useCallback } from 'react';
import { useParams, Link } from 'react-router-dom';
import {
  AlertOctagon,
  ArrowLeft,
  GitCommit,
  FileText,
  Send,
  Clock,
  Tag,
  Eye,
  Brain,
  ShieldCheck,
  CheckSquare,
  Square,
  AlertTriangle,
  Copy,
  Check,
  ExternalLink,
  ChevronRight,
  Flame,
  User,
  Monitor,
  Radio,
  FileCode,
  ShieldAlert,
  Download,
  Kanban
} from 'lucide-react';
import api from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { AttackStoryTimeline } from '../components/timeline/AttackStoryTimeline';
import { EventDetailDrawer } from '../components/events/EventDetailDrawer';

export const IncidentDetailPage = () => {
  const { id } = useParams();
  const [data, setData] = useState(null);
  const [assessment, setAssessment] = useState(null);
  const [loading, setLoading] = useState(true);
  const [assessmentLoading, setAssessmentLoading] = useState(false);
  const [activeTab, setActiveTab] = useState('assistant'); // assistant | timeline | evidence | notes
  const [newNote, setNewNote] = useState('');
  const [noteTag, setNoteTag] = useState('OBSERVATION');
  const [submittingNote, setSubmittingNote] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [copiedHandoff, setCopiedHandoff] = useState(false);
  const [savingHandoffNote, setSavingHandoffNote] = useState(false);
  const [checklistCompleted, setChecklistCompleted] = useState({});
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [escalatingJira, setEscalatingJira] = useState(false);
  const [jiraFeedback, setJiraFeedback] = useState(null);
  const [enrichments, setEnrichments] = useState([]);

  const handleEscalateToJira = async () => {
    setEscalatingJira(true);
    setJiraFeedback(null);
    try {
      const res = await api.post('/jira/escalate', { incident_id: parseInt(id, 10) });
      setJiraFeedback({ type: 'success', text: res.data.message });
      fetchDetail();
    } catch (err) {
      setJiraFeedback({
        type: 'error',
        text: err.response?.data?.detail || 'Failed to escalate to Jira Cloud.',
      });
    } finally {
      setEscalatingJira(false);
    }
  };

  const handleDownloadPdf = async () => {
    if (!data?.incident) return;
    setDownloadingPdf(true);
    try {
      const response = await api.get(`/reports/incidents/${id}/pdf`, {
        responseType: 'blob',
      });
      const blob = new Blob([response.data], { type: 'application/pdf' });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `AttackTrace-Report-${data.incident.incident_code}.pdf`);
      document.body.appendChild(link);
      link.click();
      link.parentNode.removeChild(link);
      window.URL.revokeObjectURL(url);
    } catch (err) {
      console.error('Failed to download PDF report:', err);
      alert('PDF generation failed: ' + (err.response?.data?.detail || err.message));
    } finally {
      setDownloadingPdf(false);
    }
  };

  const fetchDetail = useCallback(async () => {
    setLoading(true);
    try {
      const [res, assessRes, enrRes] = await Promise.all([
        api.get(`/incidents/${id}`),
        api.get(`/incidents/${id}/assessment`).catch(() => ({ data: null })),
        api.get(`/incidents/${id}/enrichments`).catch(() => ({ data: [] })),
      ]);
      setData(res.data);
      setAssessment(assessRes.data);
      setEnrichments(Array.isArray(enrRes.data) ? enrRes.data : []);
    } catch (err) {
      console.error('Failed to load incident detail:', err);
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    fetchDetail();
  }, [fetchDetail]);

  const handleStatusChange = async (newStatus) => {
    try {
      await api.patch(`/incidents/${id}`, { status: newStatus });
      fetchDetail();
    } catch (err) {
      console.error('Failed to update status:', err);
    }
  };

  const handleSeverityChange = async (newSev) => {
    try {
      await api.patch(`/incidents/${id}`, { severity: newSev });
      fetchDetail();
    } catch (err) {
      console.error('Failed to update severity:', err);
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!newNote.trim()) return;
    setSubmittingNote(true);
    try {
      await api.post(`/incidents/${id}/notes`, {
        content: newNote,
        tag: noteTag,
      });
      setNewNote('');
      fetchDetail();
    } catch (err) {
      console.error('Failed to add note:', err);
    } finally {
      setSubmittingNote(false);
    }
  };

  const handleCopyHandoff = () => {
    if (!assessment?.handoff_markdown) return;
    navigator.clipboard.writeText(assessment.handoff_markdown);
    setCopiedHandoff(true);
    setTimeout(() => setCopiedHandoff(false), 2500);
  };

  const handleSaveHandoffAsNote = async () => {
    if (savingHandoffNote) return;
    setSavingHandoffNote(true);
    try {
      await api.post(`/incidents/${id}/generate-summary?save_as_note=true`);
      fetchDetail();
      alert('Incident handoff briefing successfully appended to Investigation Notes!');
    } catch (err) {
      console.error('Failed to save handoff as note:', err);
    } finally {
      setSavingHandoffNote(false);
    }
  };

  const toggleChecklistItem = (key) => {
    setChecklistCompleted((prev) => ({
      ...prev,
      [key]: !prev[key],
    }));
  };

  if (loading) {
    return (
      <div className="py-24 text-center text-slate-400 font-mono text-xs">
        Loading Incident Investigation Workbench...
      </div>
    );
  }

  if (!data?.incident) {
    return (
      <div className="p-8 text-center bg-soc-card rounded-xl border border-soc-border">
        <p className="text-slate-300 font-semibold">Incident Not Found</p>
        <Link to="/incidents" className="text-soc-cyan text-xs underline mt-2 block">
          Return to Incidents Hub
        </Link>
      </div>
    );
  }

  const handleUpdateRelevance = async (linkId, relevance) => {
    if (!linkId) return;
    try {
      await api.patch(`/threat-intel/event-matches/${linkId}`, { analyst_relevance: relevance });
      setEnrichments((prev) =>
        prev.map((item) => (item.link_id === linkId ? { ...item, analyst_relevance: relevance } : item))
      );
    } catch (err) {
      console.error('Failed to update relevance:', err);
    }
  };

  const inc = data.incident;
  const timelineNodes = data.timeline_nodes || [];
  const notes = data.notes || [];
  const evidenceEvents = data.evidence_events || [];

  return (
    <div className="space-y-6 pb-12">
      {/* Top Breadcrumb & Status Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-soc-border">
        <div className="flex items-center gap-3">
          <Link
            to="/incidents"
            className="p-1.5 rounded-lg bg-soc-card border border-soc-border text-slate-400 hover:text-white transition-colors"
          >
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-mono text-sm font-bold text-soc-cyan">
                {inc.incident_code}
              </span>
              <SeverityBadge severity={inc.severity} />
              <span className="text-xs font-mono font-bold text-amber-400 px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30">
                Risk Score: {inc.risk_score}/100
              </span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-soc-bg border border-soc-border text-slate-300">
                Confidence: {inc.confidence_level}
              </span>
            </div>
            <h1 className="text-lg font-bold text-white mt-1">{inc.title}</h1>
          </div>
        </div>

        {/* Quick Controls */}
        <div className="flex items-center gap-3 text-xs">
          <div className="flex items-center gap-1.5">
            <span className="text-slate-400">Status:</span>
            <select
              value={inc.status}
              onChange={(e) => handleStatusChange(e.target.value)}
              className="bg-soc-card border border-soc-border rounded-lg px-2.5 py-1 text-slate-200 font-mono font-semibold focus:outline-none focus:border-soc-cyan"
            >
              <option value="NEW">NEW</option>
              <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
              <option value="INVESTIGATING">INVESTIGATING</option>
              <option value="ESCALATED">ESCALATED</option>
              <option value="RESOLVED">RESOLVED</option>
              <option value="CLOSED">CLOSED</option>
            </select>
          </div>

          <div className="flex items-center gap-1.5">
            <span className="text-slate-400">Severity:</span>
            <select
              value={inc.severity}
              onChange={(e) => handleSeverityChange(e.target.value)}
              className="bg-soc-card border border-soc-border rounded-lg px-2.5 py-1 text-slate-200 font-mono font-semibold focus:outline-none focus:border-soc-cyan"
            >
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
          </div>

          <button
            onClick={handleDownloadPdf}
            disabled={downloadingPdf}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 transition-colors shadow-sm disabled:opacity-50"
            title="Download publication-grade Incident Investigation PDF report"
          >
            <Download className={`w-3.5 h-3.5 ${downloadingPdf ? 'animate-bounce' : ''}`} />
            <span>{downloadingPdf ? 'Generating...' : 'Download PDF'}</span>
          </button>

          {inc.jira_issue_key ? (
            <a
              href={inc.jira_url || '/jira'}
              target={inc.jira_url ? '_blank' : undefined}
              rel="noreferrer"
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-500/15 border border-blue-500/30 text-blue-400 font-mono font-bold text-xs hover:bg-blue-500/25 transition-colors"
            >
              <Kanban className="w-3.5 h-3.5" />
              <span>{inc.jira_issue_key} ({inc.jira_status_name || 'Linked'})</span>
              {inc.jira_url && <ExternalLink className="w-3 h-3" />}
            </a>
          ) : (
            <button
              onClick={handleEscalateToJira}
              disabled={escalatingJira}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-card hover:bg-soc-hover border border-soc-border hover:border-soc-cyan text-xs font-semibold text-slate-200 transition-colors disabled:opacity-50"
            >
              <Kanban className="w-3.5 h-3.5 text-soc-cyan" />
              <span>{escalatingJira ? 'Escalating...' : 'Escalate to Jira'}</span>
            </button>
          )}
        </div>
      </div>

      {jiraFeedback && (
        <div
          className={`p-3 rounded-lg text-xs font-mono flex items-center justify-between border ${
            jiraFeedback.type === 'success'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              : 'bg-red-500/10 border-red-500/30 text-red-300'
          }`}
        >
          <span>{jiraFeedback.text}</span>
          <button onClick={() => setJiraFeedback(null)} className="text-slate-400 hover:text-white">✕</button>
        </div>
      )}

      {/* Entity Summary Strip with Quick Pivots */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 bg-soc-card p-3.5 rounded-xl border border-soc-border text-xs font-mono">
        <div>
          <span className="text-[10px] text-slate-500 block uppercase flex items-center gap-1">
            <User className="w-3 h-3 text-soc-cyan" /> Target User
          </span>
          {inc.primary_user ? (
            <Link
              to={`/events?search=${inc.primary_user}`}
              className="font-bold text-soc-cyan hover:underline inline-flex items-center gap-1 mt-0.5"
              title="Pivot to all events for this user"
            >
              {inc.primary_user}
              <ExternalLink className="w-2.5 h-2.5 opacity-70" />
            </Link>
          ) : (
            <span className="text-slate-500">None</span>
          )}
        </div>
        <div>
          <span className="text-[10px] text-slate-500 block uppercase flex items-center gap-1">
            <Monitor className="w-3 h-3 text-soc-cyan" /> Affected Host
          </span>
          {inc.primary_host ? (
            <Link
              to={`/events?search=${inc.primary_host}`}
              className="font-bold text-soc-cyan hover:underline inline-flex items-center gap-1 mt-0.5"
              title="Pivot to all events for this host"
            >
              {inc.primary_host}
              <ExternalLink className="w-2.5 h-2.5 opacity-70" />
            </Link>
          ) : (
            <span className="text-slate-500">None</span>
          )}
        </div>
        <div>
          <span className="text-[10px] text-slate-500 block uppercase flex items-center gap-1">
            <Radio className="w-3 h-3 text-red-400" /> Source Attacker IP
          </span>
          {inc.primary_ip ? (
            <Link
              to={`/events?search=${inc.primary_ip}`}
              className="font-bold text-amber-400 hover:underline inline-flex items-center gap-1 mt-0.5"
              title="Pivot to all traffic for this IP"
            >
              {inc.primary_ip}
              <ExternalLink className="w-2.5 h-2.5 opacity-70" />
            </Link>
          ) : (
            <span className="text-slate-500">None</span>
          )}
        </div>
        <div>
          <span className="text-[10px] text-slate-500 block uppercase flex items-center gap-1">
            <Clock className="w-3 h-3 text-slate-400" /> Observed Window
          </span>
          <span className="text-slate-300 block mt-0.5">
            {new Date(inc.first_seen_at).toISOString().slice(11, 16)} -{' '}
            {new Date(inc.last_seen_at).toISOString().slice(11, 16)} UTC
          </span>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="flex items-center gap-2 border-b border-soc-border pb-1">
        <button
          onClick={() => setActiveTab('assistant')}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
            activeTab === 'assistant'
              ? 'bg-soc-cyan/15 text-soc-cyan border border-soc-cyan/30 shadow-sm'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          <Brain className="w-4 h-4 text-soc-cyan" />
          <span>Analyst Decision Assistant</span>
        </button>

        <button
          onClick={() => setActiveTab('timeline')}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
            activeTab === 'timeline'
              ? 'bg-soc-cyan/15 text-soc-cyan border border-soc-cyan/30 shadow-sm'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          <GitCommit className="w-4 h-4" />
          <span>Attack Story Timeline ({timelineNodes.length})</span>
        </button>

        <button
          onClick={() => setActiveTab('evidence')}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
            activeTab === 'evidence'
              ? 'bg-soc-cyan/15 text-soc-cyan border border-soc-cyan/30 shadow-sm'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          <FileText className="w-4 h-4" />
          <span>Correlated Telemetry ({evidenceEvents.length})</span>
        </button>

        <button
          onClick={() => setActiveTab('notes')}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
            activeTab === 'notes'
              ? 'bg-soc-cyan/15 text-soc-cyan border border-soc-cyan/30 shadow-sm'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          <Tag className="w-4 h-4" />
          <span>Investigation Notes ({notes.length})</span>
        </button>
      </div>

      {/* TAB 1: ANALYST DECISION ASSISTANT */}
      {activeTab === 'assistant' && assessment && (
        <div className="space-y-6">
          {/* Top Assistant Action Ribbon */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-3.5 rounded-xl bg-soc-card border border-soc-border">
            <div className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full bg-soc-cyan animate-pulse" />
              <span className="text-xs font-mono font-semibold text-slate-200">
                Deterministic Decision Assistant: Investigation Intelligence
              </span>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={handleCopyHandoff}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-bg hover:bg-soc-hover border border-soc-border text-xs font-medium text-slate-200 transition-colors"
                title="Copy markdown incident briefing to clipboard"
              >
                {copiedHandoff ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-400">Copied!</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5 text-soc-cyan" />
                    <span>Copy Handoff Briefing</span>
                  </>
                )}
              </button>

              <button
                onClick={handleSaveHandoffAsNote}
                disabled={savingHandoffNote}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 transition-colors disabled:opacity-50"
              >
                <FileCode className="w-3.5 h-3.5" />
                <span>{savingHandoffNote ? 'Saving...' : 'Save as Case Note'}</span>
              </button>
            </div>
          </div>

          {/* Section 1: What Happened? */}
          <div className="p-5 rounded-2xl bg-soc-card border border-soc-border space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Brain className="w-4 h-4 text-soc-cyan" />
                1. What Happened? (Executive Attack Sequence)
              </h3>
              <span className="text-[11px] font-mono text-soc-cyan bg-soc-cyan/10 px-2 py-0.5 rounded border border-soc-cyan/20">
                Reconstructed Attack Chain
              </span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed font-sans bg-soc-bg/60 p-3.5 rounded-xl border border-soc-border/60">
              {assessment.what_happened}
            </p>

            {/* MITRE Tactics and Entity chips */}
            <div className="flex flex-wrap gap-2 pt-1 text-xs font-mono">
              <span className="text-slate-400">Tactics:</span>
              {(assessment.incident_overview.mitre_tactics || []).map((tac, i) => (
                <span
                  key={i}
                  className="px-2 py-0.5 rounded text-[11px] bg-purple-500/10 border border-purple-500/30 text-purple-300"
                >
                  {tac}
                </span>
              ))}
            </div>

            {enrichments.length > 0 && (
              <div className="pt-3 border-t border-soc-border/60 space-y-2">
                <h4 className="text-xs font-bold text-purple-300 font-mono uppercase">
                  Provider-Attributed Threat Intelligence Indicators ({enrichments.length})
                </h4>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  {enrichments.map((enr, idx) => (
                    <div key={idx} className="p-2.5 rounded-lg bg-soc-bg border border-purple-500/20 text-xs font-mono space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="text-soc-cyan font-bold">
                          [{enr.indicator_type}] {enr.indicator_value}
                        </span>
                        <span className="text-amber-300 uppercase">
                          {enr.provider_name}: {enr.provider_verdict}{enr.provider_score !== null ? ` (${enr.provider_score})` : ''}
                        </span>
                      </div>
                      {enr.reference_title && <div className="text-slate-300 font-sans text-[11px]">{enr.reference_title}</div>}
                      {enr.link_id && (
                        <div className="flex items-center justify-between gap-2 pt-1.5 border-t border-purple-500/15 text-[10px]">
                          <span className="text-slate-400">
                            Relevance: <strong className="text-slate-200">{enr.analyst_relevance || 'UNREVIEWED'}</strong>
                          </span>
                          <div className="flex items-center gap-1">
                            <button
                              onClick={() => handleUpdateRelevance(enr.link_id, 'RELEVANT')}
                              className={`px-2 py-0.5 rounded border ${
                                enr.analyst_relevance === 'RELEVANT'
                                  ? 'bg-emerald-500/20 border-emerald-500/40 text-emerald-300'
                                  : 'bg-soc-card border-soc-border text-slate-400 hover:text-white'
                              }`}
                            >
                              Relevant
                            </button>
                            <button
                              onClick={() => handleUpdateRelevance(enr.link_id, 'NOT_RELEVANT')}
                              className={`px-2 py-0.5 rounded border ${
                                enr.analyst_relevance === 'NOT_RELEVANT'
                                  ? 'bg-slate-600/30 border-slate-500/40 text-slate-200'
                                  : 'bg-soc-card border-soc-border text-slate-400 hover:text-white'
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
          </div>

          {/* Section 2: Why Was This Alert Generated? */}
          <div className="p-5 rounded-2xl bg-soc-card border border-soc-border space-y-3">
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-400" />
              2. Why Was This Alert Generated? (Detection Rationale)
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {(assessment.triggered_rules || []).map((r, i) => (
                <div
                  key={i}
                  className="p-3 rounded-xl bg-soc-bg/80 border border-soc-border space-y-1.5"
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-bold text-soc-cyan">{r.rule_code}</span>
                    <SeverityBadge severity={r.severity} />
                  </div>
                  <p className="text-xs font-semibold text-slate-200">{r.rule_name}</p>
                  <div className="flex items-center gap-3 text-[11px] font-mono text-slate-400 pt-1">
                    <span>MITRE: {r.mitre_technique_id}</span>
                    <span>•</span>
                    <span>Confidence: {r.confidence}</span>
                    <span>•</span>
                    <span>Events: {r.count}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Section 3: Evidence Matrix (Supporting Evidence vs. Telemetry Gaps) */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Supporting Evidence */}
            <div className="p-5 rounded-2xl bg-soc-card border border-soc-border space-y-3">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                3A. Supporting Evidence ({assessment.supporting_evidence.length})
              </h3>
              <p className="text-[11px] text-slate-400">
                Verified telemetry logs confirming suspicious activity
              </p>
              <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
                {assessment.supporting_evidence.map((ev, i) => (
                  <div
                    key={i}
                    className="p-2.5 rounded-lg bg-soc-bg/60 border border-soc-border text-xs space-y-1"
                  >
                    <div className="flex items-center justify-between font-mono text-[11px]">
                      <span className="text-emerald-400 font-semibold uppercase">
                        {ev.category} ({ev.event_code})
                      </span>
                      <span className="text-slate-400">
                        {new Date(ev.timestamp).toISOString().slice(11, 19)} UTC
                      </span>
                    </div>
                    <p className="text-slate-300 text-[11px]">{ev.description}</p>
                    {ev.details.command_line && (
                      <div className="font-mono text-[10px] text-amber-300 bg-slate-950 p-1.5 rounded border border-soc-border overflow-x-auto truncate">
                        {ev.details.command_line}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            {/* Identified Telemetry Gaps */}
            <div className="p-5 rounded-2xl bg-soc-card border border-soc-border space-y-3">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400" />
                3B. What Evidence Is Missing? (Telemetry Gaps)
              </h3>
              <p className="text-[11px] text-slate-400">
                Audited visibility blindspots identified during automated triage
              </p>
              <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
                {assessment.missing_evidence.map((gap, i) => (
                  <div
                    key={i}
                    className="p-3 rounded-xl bg-amber-500/5 border border-amber-500/20 text-xs space-y-1.5"
                  >
                    <div className="flex items-center justify-between font-mono">
                      <span className="font-bold text-amber-300 text-[11px]">{gap.gap_type}</span>
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-200">
                        {gap.severity}
                      </span>
                    </div>
                    <p className="text-slate-300 text-xs">{gap.description}</p>
                    <div className="pt-1 text-[11px] text-slate-400">
                      <span className="text-amber-400 font-semibold">Impact: </span>
                      {gap.impact}
                    </div>
                    <div className="pt-1 text-[10px] font-mono text-soc-cyan bg-slate-950/60 p-2 rounded border border-soc-border">
                      <span className="text-slate-400 font-sans block mb-0.5">Recommended GPO / Config:</span>
                      {gap.recommended_logging}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Section 4: Actionable Containment Checklist */}
          <div className="p-5 rounded-2xl bg-soc-card border border-soc-border space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <CheckSquare className="w-4 h-4 text-soc-cyan" />
                4. Actionable Containment & Response Checklist
              </h3>
              <span className="text-[11px] font-mono text-slate-400">
                {Object.values(checklistCompleted).filter(Boolean).length} /{' '}
                {assessment.recommended_steps.length} Steps Completed
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {[
                { phase: 'IMMEDIATE_CONTAINMENT', label: 'Phase 1: Immediate Containment', color: 'border-red-500/30 text-red-400' },
                { phase: 'ERADICATION_FORENSICS', label: 'Phase 2: Eradication & Triage', color: 'border-amber-500/30 text-amber-400' },
                { phase: 'HUNTING_SCOPING', label: 'Phase 3: Fleet Scoping & Hunting', color: 'border-soc-cyan/30 text-soc-cyan' },
              ].map((group) => {
                const steps = assessment.recommended_steps.filter((s) => s.phase === group.phase);
                if (steps.length === 0) return null;

                return (
                  <div
                    key={group.phase}
                    className="p-3.5 rounded-xl bg-soc-bg/60 border border-soc-border space-y-2.5"
                  >
                    <span className={`text-[11px] font-bold uppercase tracking-wider block ${group.color}`}>
                      {group.label}
                    </span>
                    <div className="space-y-2">
                      {steps.map((st, i) => {
                        const stepKey = `${group.phase}-${i}`;
                        const isDone = !!checklistCompleted[stepKey];
                        return (
                          <div
                            key={stepKey}
                            onClick={() => toggleChecklistItem(stepKey)}
                            className={`p-2.5 rounded-lg border text-xs cursor-pointer transition-all ${
                              isDone
                                ? 'bg-emerald-500/10 border-emerald-500/30 opacity-70 line-through'
                                : 'bg-soc-card border-soc-border hover:border-slate-600'
                            }`}
                          >
                            <div className="flex items-start gap-2">
                              {isDone ? (
                                <CheckSquare className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                              ) : (
                                <Square className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                              )}
                              <div>
                                <span className="font-semibold text-slate-200 block">
                                  {st.title}
                                </span>
                                <span className="text-[11px] text-slate-400 mt-0.5 block font-sans">
                                  {st.description}
                                </span>
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Section 5: Analyst Disposition & Escalation Recommendation */}
          <div className="p-5 rounded-2xl bg-soc-card border border-soc-border space-y-3">
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <Flame className="w-4 h-4 text-red-500" />
              5. Analyst Disposition & Escalation Advice
            </h3>
            <div className="p-4 rounded-xl bg-gradient-to-r from-soc-card via-soc-card to-soc-hover border border-soc-border flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold text-red-400 uppercase">
                    {assessment.disposition_title}
                  </span>
                  <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-red-500/20 text-red-300">
                    Recommended Disposition
                  </span>
                </div>
                <p className="text-xs text-slate-300 max-w-xl">
                  {assessment.disposition_rationale}
                </p>
                <p className="text-[11px] font-mono text-slate-500 pt-1">
                  {assessment.risk_score_justification}
                </p>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  onClick={() => handleStatusChange('ESCALATED')}
                  className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white font-bold text-xs transition-colors shadow-sm"
                >
                  Mark Escalated
                </button>
                <button
                  onClick={() => handleStatusChange('INVESTIGATING')}
                  className="px-3 py-1.5 rounded-lg bg-soc-card hover:bg-soc-hover border border-soc-border text-slate-200 font-medium text-xs transition-colors"
                >
                  Mark Investigating
                </button>
                <button
                  onClick={() => handleStatusChange('RESOLVED')}
                  className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs transition-colors"
                >
                  Mark Resolved
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: ATTACK STORY TIMELINE */}
      {activeTab === 'timeline' && (
        <div className="space-y-4">
          <p className="text-xs text-slate-400">
            Chronological attack reconstruction linking authentication attempts, endpoint process execution, and credential access.
          </p>
          <AttackStoryTimeline
            nodes={timelineNodes}
            onSelectEvent={async (evt) => {
              const res = await api.get(`/events/${evt.id}`);
              setSelectedEvent(res.data);
            }}
          />
        </div>
      )}

      {/* TAB 3: CORRELATED TELEMETRY */}
      {activeTab === 'evidence' && (
        <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden shadow-lg">
          <table className="w-full text-left text-xs">
            <thead className="bg-soc-bg/80 border-b border-soc-border text-slate-400 font-mono text-[11px] uppercase">
              <tr>
                <th className="py-2.5 px-3">Event ID</th>
                <th className="py-2.5 px-3">Source</th>
                <th className="py-2.5 px-3">Timestamp (UTC)</th>
                <th className="py-2.5 px-3">User</th>
                <th className="py-2.5 px-3">Host</th>
                <th className="py-2.5 px-3">Description</th>
                <th className="py-2.5 px-3 text-center">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {evidenceEvents.map((evt) => (
                <tr
                  key={evt.id}
                  onClick={() => setSelectedEvent(evt)}
                  className="hover:bg-soc-hover/50 cursor-pointer"
                >
                  <td className="py-2.5 px-3 font-mono font-bold text-soc-cyan">#{evt.id}</td>
                  <td className="py-2.5 px-3 font-mono text-slate-300">
                    {evt.source_type} ({evt.event_id_code})
                  </td>
                  <td className="py-2.5 px-3 font-mono text-slate-400">
                    {new Date(evt.timestamp).toISOString().slice(11, 19)}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-slate-200">{evt.username || '-'}</td>
                  <td className="py-2.5 px-3 font-mono text-slate-400">{evt.hostname || '-'}</td>
                  <td className="py-2.5 px-3 text-slate-300 truncate max-w-sm">
                    {evt.event_description}
                  </td>
                  <td className="py-2.5 px-3 text-center">
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedEvent(evt);
                      }}
                      className="p-1 rounded text-slate-400 hover:text-soc-cyan"
                    >
                      <Eye className="w-4 h-4" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 4: INVESTIGATION NOTES */}
      {activeTab === 'notes' && (
        <div className="space-y-5 max-w-3xl">
          {/* Note Composer */}
          <form onSubmit={handleAddNote} className="bg-soc-card border border-soc-border rounded-xl p-4 space-y-3">
            <h3 className="text-xs font-semibold text-slate-200">Add Investigation Finding / Note</h3>
            <textarea
              required
              rows={3}
              value={newNote}
              onChange={(e) => setNewNote(e.target.value)}
              placeholder="Record forensic observation, hypothesis, or containment verification..."
              className="w-full bg-soc-bg border border-soc-border rounded-lg p-2.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-cyan"
            />
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs">
                <span className="text-slate-400">Tag:</span>
                <select
                  value={noteTag}
                  onChange={(e) => setNoteTag(e.target.value)}
                  className="bg-soc-bg border border-soc-border rounded px-2 py-1 text-slate-300 font-mono text-xs focus:outline-none focus:border-soc-cyan"
                >
                  <option value="OBSERVATION">OBSERVATION</option>
                  <option value="HYPOTHESIS">HYPOTHESIS</option>
                  <option value="EVIDENCE">EVIDENCE</option>
                  <option value="RESOLUTION">RESOLUTION</option>
                </select>
              </div>

              <button
                type="submit"
                disabled={submittingNote || !newNote.trim()}
                className="bg-soc-cyan hover:bg-soc-cyan/90 text-slate-950 font-semibold px-4 py-1.5 rounded-lg text-xs flex items-center gap-1.5 transition-colors disabled:opacity-40"
              >
                <Send className="w-3.5 h-3.5" />
                <span>{submittingNote ? 'Saving...' : 'Add Note'}</span>
              </button>
            </div>
          </form>

          {/* Note Stream */}
          <div className="space-y-3">
            {notes.length === 0 ? (
              <p className="text-xs text-slate-500 font-mono text-center py-6">
                No analyst findings recorded yet for this incident.
              </p>
            ) : (
              notes.map((n) => (
                <div key={n.id} className="p-3.5 rounded-xl bg-soc-card border border-soc-border space-y-1.5">
                  <div className="flex items-center justify-between text-[11px]">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-slate-200">{n.author_name}</span>
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-soc-bg border border-soc-border text-soc-cyan">
                        {n.tag}
                      </span>
                    </div>
                    <span className="text-slate-500 font-mono">
                      {new Date(n.created_at).toISOString().slice(0, 16).replace('T', ' ')} UTC
                    </span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed whitespace-pre-wrap">
                    {n.content}
                  </p>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* Event Details Drawer */}
      <EventDetailDrawer event={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </div>
  );
};
export default IncidentDetailPage;
