import React, { useState, useEffect, useCallback } from 'react';
import {
  FileText,
  Download,
  Copy,
  Check,
  Search,
  ExternalLink,
  Flame,
  Clock,
  User,
  Monitor,
  Radio,
  Eye,
  X,
  FileCode,
  ShieldAlert
} from 'lucide-react';
import { Link } from 'react-router-dom';
import api from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';

export const ReportsPage = () => {
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [downloadingId, setDownloadingId] = useState(null);
  
  // Markdown Preview Modal State
  const [previewData, setPreviewData] = useState(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [copiedMd, setCopiedMd] = useState(false);

  const fetchIncidents = useCallback(async () => {
    try {
      const res = await api.get('/reports/list');
      setIncidents(res.data);
    } catch (err) {
      console.error('Failed to load reportable incidents:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchIncidents();
  }, [fetchIncidents]);

  const handleDownloadPdf = async (incidentId, incidentCode) => {
    setDownloadingId(incidentId);
    try {
      const response = await api.get(`/reports/incidents/${incidentId}/pdf`, {
        responseType: 'blob',
      });
      // Create blob link and trigger download
      const blob = new Blob([response.data], { type: 'application/pdf' });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `AttackTrace-Report-${incidentCode}.pdf`);
      document.body.appendChild(link);
      link.click();
      link.parentNode.removeChild(link);
      window.URL.revokeObjectURL(url);
    } catch (err) {
      console.error('Failed to download PDF report:', err);
      alert('PDF generation failed: ' + (err.response?.data?.detail || err.message));
    } finally {
      setDownloadingId(null);
    }
  };

  const handlePreviewMarkdown = async (incidentId) => {
    setPreviewLoading(true);
    setCopiedMd(false);
    try {
      const res = await api.get(`/reports/incidents/${incidentId}/markdown`);
      setPreviewData(res.data);
    } catch (err) {
      console.error('Failed to load markdown report:', err);
      alert('Markdown report generation failed: ' + (err.response?.data?.detail || err.message));
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleCopyMarkdown = () => {
    if (!previewData?.markdown) return;
    navigator.clipboard.writeText(previewData.markdown);
    setCopiedMd(true);
    setTimeout(() => setCopiedMd(false), 2500);
  };

  const filteredIncidents = incidents.filter((inc) => {
    const q = search.toLowerCase().trim();
    return (
      !q ||
      inc.incident_code.toLowerCase().includes(q) ||
      inc.title.toLowerCase().includes(q) ||
      (inc.primary_user && inc.primary_user.toLowerCase().includes(q)) ||
      (inc.primary_host && inc.primary_host.toLowerCase().includes(q)) ||
      (inc.primary_ip && inc.primary_ip.toLowerCase().includes(q))
    );
  });

  if (loading) {
    return (
      <div className="py-24 text-center text-slate-400 font-mono text-xs">
        Loading Incident Reports Hub...
      </div>
    );
  }

  return (
    <div className="space-y-6 pb-12">
      {/* Simulation Lab Disclaimer */}
      <div className="flex items-center justify-between px-4 py-2.5 rounded-xl bg-soc-card border border-soc-border text-xs font-mono">
        <div className="flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-soc-cyan animate-pulse" />
          <span className="font-semibold text-white uppercase tracking-wider">
            Formal Incident Reporting:
          </span>
          <span className="text-slate-400">
            Export executive summaries and technical forensic investigation reports in PDF or Markdown format.
          </span>
        </div>
        <span className="text-[10px] text-soc-cyan font-bold bg-soc-cyan/10 px-2 py-0.5 rounded border border-soc-cyan/20">
          ReportLab 5.1 Generator
        </span>
      </div>

      {/* Header and Search */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <FileText className="w-5 h-5 text-soc-cyan" />
            SOC Incident Reports Hub
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Publication-grade incident investigation documentation with attack timelines, MITRE techniques, and remediation roadmaps
          </p>
        </div>

        <div className="relative">
          <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-400" />
          <input
            type="text"
            placeholder="Search incident reports..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="bg-soc-card border border-soc-border rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-cyan w-64"
          />
        </div>
      </div>

      {/* Reports Table */}
      <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden shadow-lg">
        <table className="w-full text-left text-xs">
          <thead className="bg-soc-bg/80 border-b border-soc-border text-slate-400 font-mono text-[11px] uppercase">
            <tr>
              <th className="py-2.5 px-3">Incident Code</th>
              <th className="py-2.5 px-3">Title</th>
              <th className="py-2.5 px-3">Severity</th>
              <th className="py-2.5 px-3">Risk Score</th>
              <th className="py-2.5 px-3">Primary Entities</th>
              <th className="py-2.5 px-3">Status</th>
              <th className="py-2.5 px-3 text-right">Export Reports</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-soc-border">
            {filteredIncidents.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-12 text-center text-slate-500 font-mono">
                  No security incidents recorded yet. Generate incidents via the SOC Replay Lab or correlation engine.
                </td>
              </tr>
            ) : (
              filteredIncidents.map((inc) => (
                <tr key={inc.id} className="hover:bg-soc-hover/50 transition-colors">
                  <td className="py-3 px-3 font-mono font-bold text-soc-cyan whitespace-nowrap">
                    <Link to={`/incidents/${inc.id}`} className="hover:underline flex items-center gap-1">
                      {inc.incident_code}
                      <ExternalLink className="w-2.5 h-2.5 opacity-70" />
                    </Link>
                  </td>
                  <td className="py-3 px-3 font-semibold text-slate-200 max-w-sm truncate">
                    {inc.title}
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <SeverityBadge severity={inc.severity} />
                  </td>
                  <td className="py-3 px-3 font-mono font-bold text-amber-400 whitespace-nowrap">
                    {inc.risk_score} / 100
                  </td>
                  <td className="py-3 px-3 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                    <span>{inc.primary_user || '-'}</span>
                    <span className="text-slate-600 mx-1">|</span>
                    <span className="text-slate-400">{inc.primary_host || '-'}</span>
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-soc-bg border border-soc-border text-slate-300">
                      {inc.status}
                    </span>
                  </td>
                  <td className="py-3 px-3 text-right whitespace-nowrap space-x-2">
                    {/* Download PDF Button */}
                    <button
                      onClick={() => handleDownloadPdf(inc.id, inc.incident_code)}
                      disabled={downloadingId === inc.id}
                      className="px-3 py-1.5 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 transition-colors inline-flex items-center gap-1.5 shadow-sm disabled:opacity-50"
                      title="Generate and download publication PDF"
                    >
                      <Download className={`w-3.5 h-3.5 ${downloadingId === inc.id ? 'animate-bounce' : ''}`} />
                      <span>{downloadingId === inc.id ? 'Generating...' : 'Download PDF'}</span>
                    </button>

                    {/* Preview Markdown Button */}
                    <button
                      onClick={() => handlePreviewMarkdown(inc.id)}
                      className="px-3 py-1.5 rounded-lg bg-soc-bg hover:bg-soc-hover border border-soc-border text-slate-200 font-medium text-xs transition-colors inline-flex items-center gap-1.5"
                      title="Preview clean Markdown report"
                    >
                      <FileCode className="w-3.5 h-3.5 text-purple-400" />
                      <span>Markdown</span>
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* MARKDOWN REPORT PREVIEW MODAL */}
      {previewData && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="w-full max-w-3xl bg-soc-card border border-soc-border rounded-2xl flex flex-col max-h-[85vh] shadow-2xl overflow-hidden">
            {/* Modal Header */}
            <div className="p-4 bg-soc-bg/90 border-b border-soc-border flex items-center justify-between">
              <div className="flex items-center gap-2">
                <FileCode className="w-4 h-4 text-purple-400" />
                <h3 className="text-sm font-bold text-white">
                  Markdown Report: {previewData.incident_code}
                </h3>
              </div>

              <div className="flex items-center gap-2">
                <button
                  onClick={handleCopyMarkdown}
                  className="flex items-center gap-1.5 px-3 py-1 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 transition-colors"
                >
                  {copiedMd ? (
                    <>
                      <Check className="w-3 h-3" />
                      <span>Copied!</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" />
                      <span>Copy Markdown</span>
                    </>
                  )}
                </button>

                <button
                  onClick={() => setPreviewData(null)}
                  className="p-1 rounded text-slate-400 hover:text-white"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            {/* Modal Content */}
            <div className="p-6 overflow-y-auto bg-slate-950 text-slate-200 font-mono text-xs space-y-2 select-text">
              <pre className="whitespace-pre-wrap leading-relaxed font-mono">
                {previewData.markdown}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
export default ReportsPage;
