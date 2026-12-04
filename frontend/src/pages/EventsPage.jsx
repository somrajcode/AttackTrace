import React, { useState, useEffect, useCallback } from 'react';
import { Database, Search, Filter, UploadCloud, RefreshCw, ChevronLeft, ChevronRight, Eye, Radio } from 'lucide-react';
import api from '../services/api';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { EventDetailDrawer } from '../components/events/EventDetailDrawer';
import { IngestModal } from '../components/events/IngestModal';

export const EventsPage = () => {
  const [events, setEvents] = useState([]);
  const [total, setTotal] = useState(0);
  const [limit] = useState(25);
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [sourceType, setSourceType] = useState('');
  const [category, setCategory] = useState('');
  const [severity, setSeverity] = useState('');
  const [loading, setLoading] = useState(true);
  const [liveStreaming, setLiveStreaming] = useState(true);
  const [collectingLive, setCollectingLive] = useState(false);
  const [liveNotice, setLiveNotice] = useState(null);

  const [selectedEvent, setSelectedEvent] = useState(null);
  const [isIngestModalOpen, setIsIngestModalOpen] = useState(false);

  const fetchEvents = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const params = {
        limit,
        offset,
      };
      if (search) params.search = search;
      if (sourceType) params.source_type = sourceType;
      if (category) params.category = category;
      if (severity) params.severity = severity;

      const res = await api.get('/events', { params });
      setEvents(res.data.items);
      setTotal(res.data.total);
    } catch (err) {
      console.error('Failed to load events:', err);
    } finally {
      if (!silent) setLoading(false);
    }
  }, [limit, offset, search, sourceType, category, severity]);

  useEffect(() => {
    fetchEvents(false);
  }, [fetchEvents]);

  useEffect(() => {
    if (!liveStreaming) return;
    const timer = setInterval(() => {
      fetchEvents(true);
    }, 10000);
    return () => clearInterval(timer);
  }, [liveStreaming, fetchEvents]);

  const handleCollectLiveTelemetry = async () => {
    setCollectingLive(true);
    setLiveNotice(null);
    try {
      const res = await api.post('/telemetry/live/collect');
      setLiveNotice(
        `Live Windows collection: +${res.data.collected} events, ${res.data.otx_matches} OTX matches, ${res.data.alerts_generated} alerts, ${res.data.incidents_created} incidents.`
      );
      fetchEvents(true);
    } catch (err) {
      setLiveNotice(err.response?.data?.detail || 'Live host telemetry collection failed.');
    } finally {
      setCollectingLive(false);
    }
  };

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    setOffset(0);
    fetchEvents();
  };

  const totalPages = Math.ceil(total / limit) || 1;
  const currentPage = Math.floor(offset / limit) + 1;

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Database className="w-5 h-5 text-soc-cyan" />
            Security Events Telemetry
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Normalized log repository across identity, endpoint, and network telemetry
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={() => setLiveStreaming((v) => !v)}
            className={`px-3 py-2 rounded-lg border text-xs font-mono flex items-center gap-1.5 transition-colors ${
              liveStreaming
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                : 'bg-soc-card border-soc-border text-slate-400'
            }`}
            title="Toggle 10s live telemetry auto-refresh"
          >
            <Radio className={`w-3.5 h-3.5 ${liveStreaming ? 'animate-pulse' : ''}`} />
            <span>{liveStreaming ? 'LIVE STREAM' : 'PAUSED'}</span>
          </button>

          <button
            onClick={handleCollectLiveTelemetry}
            disabled={collectingLive}
            className="px-3.5 py-2 rounded-lg bg-soc-card hover:bg-soc-hover border border-soc-border text-xs font-semibold text-emerald-400 flex items-center gap-1.5 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${collectingLive ? 'animate-spin' : ''}`} />
            <span>{collectingLive ? 'Collecting Host...' : 'Collect Live Telemetry'}</span>
          </button>

          <button
            onClick={() => fetchEvents()}
            className="p-2 rounded-lg bg-soc-card border border-soc-border text-slate-400 hover:text-white hover:bg-soc-hover transition-colors"
            title="Refresh events stream"
          >
            <RefreshCw className="w-4 h-4" />
          </button>

          <button
            onClick={() => setIsIngestModalOpen(true)}
            className="bg-soc-cyan text-slate-950 font-semibold px-3.5 py-2 rounded-lg text-xs flex items-center gap-2 hover:bg-soc-cyan/90 transition-colors shadow-sm"
          >
            <UploadCloud className="w-4 h-4" />
            <span>Ingest Telemetry</span>
          </button>
        </div>
      </div>

      {liveNotice && (
        <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs font-mono flex items-center justify-between">
          <span>{liveNotice}</span>
          <button onClick={() => setLiveNotice(null)} className="text-slate-400 hover:text-white">✕</button>
        </div>
      )}

      {/* Filter and Search Bar */}
      <div className="bg-soc-card border border-soc-border rounded-xl p-4 space-y-3">
        <form onSubmit={handleSearchSubmit} className="flex gap-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search by user, host, IP, command line, event ID..."
              className="w-full bg-soc-bg border border-soc-border rounded-lg pl-9 pr-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-cyan"
            />
          </div>
          <button
            type="submit"
            className="bg-soc-hover border border-soc-border text-slate-200 px-4 py-2 rounded-lg text-xs font-medium hover:border-slate-500 transition-colors"
          >
            Search
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-3 text-xs">
          <div className="flex items-center gap-1.5 text-slate-400">
            <Filter className="w-3.5 h-3.5" />
            <span>Filters:</span>
          </div>

          <select
            value={sourceType}
            onChange={(e) => {
              setSourceType(e.target.value);
              setOffset(0);
            }}
            className="bg-soc-bg border border-soc-border rounded-md px-2.5 py-1 text-slate-300 focus:outline-none focus:border-soc-cyan"
          >
            <option value="">Source: All Sources</option>
            <option value="windows_security">Windows Security</option>
            <option value="sysmon">Sysmon</option>
            <option value="linux_auth">Linux Auth</option>
            <option value="firewall_network">Firewall / Network</option>
          </select>

          <select
            value={category}
            onChange={(e) => {
              setCategory(e.target.value);
              setOffset(0);
            }}
            className="bg-soc-bg border border-soc-border rounded-md px-2.5 py-1 text-slate-300 focus:outline-none focus:border-soc-cyan"
          >
            <option value="">Category: All Categories</option>
            <option value="authentication">Authentication</option>
            <option value="process">Process</option>
            <option value="network">Network</option>
            <option value="credential_access">Credential Access</option>
            <option value="privilege_escalation">Privilege Escalation</option>
          </select>

          <select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setOffset(0);
            }}
            className="bg-soc-bg border border-soc-border rounded-md px-2.5 py-1 text-slate-300 focus:outline-none focus:border-soc-cyan"
          >
            <option value="">Severity: All Levels</option>
            <option value="INFORMATIONAL">Informational</option>
            <option value="LOW">Low</option>
            <option value="MEDIUM">Medium</option>
            <option value="HIGH">High</option>
            <option value="CRITICAL">Critical</option>
          </select>

          {(search || sourceType || category || severity) && (
            <button
              onClick={() => {
                setSearch('');
                setSourceType('');
                setCategory('');
                setSeverity('');
                setOffset(0);
              }}
              className="text-[11px] text-soc-cyan hover:underline font-mono ml-auto"
            >
              Reset Filters
            </button>
          )}
        </div>
      </div>

      {/* Telemetry Data Table */}
      <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden shadow-lg">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-soc-bg/80 border-b border-soc-border text-slate-400 font-mono text-[11px] uppercase tracking-wider">
              <tr>
                <th className="py-3 px-4">Timestamp (UTC)</th>
                <th className="py-3 px-4">Source</th>
                <th className="py-3 px-4">Event Code</th>
                <th className="py-3 px-4">Target User</th>
                <th className="py-3 px-4">Host / Computer</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">Action / Description</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4 text-center">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {loading ? (
                <tr>
                  <td colSpan="9" className="text-center py-12 text-slate-500 font-mono">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-soc-cyan" />
                    Querying normalized telemetry store...
                  </td>
                </tr>
              ) : events.length === 0 ? (
                <tr>
                  <td colSpan="9" className="text-center py-12 text-slate-400">
                    <p className="font-semibold text-sm">No security events found</p>
                    <p className="text-xs text-slate-500 mt-1">
                      Load the pre-packaged baseline telemetry or upload a custom log file.
                    </p>
                    <button
                      onClick={() => setIsIngestModalOpen(true)}
                      className="mt-3 px-3 py-1.5 bg-soc-cyan/10 border border-soc-cyan/30 text-soc-cyan rounded-lg text-xs font-semibold"
                    >
                      Ingest Sample Telemetry
                    </button>
                  </td>
                </tr>
              ) : (
                events.map((evt) => (
                  <tr
                    key={evt.id}
                    onClick={() => setSelectedEvent(evt)}
                    className="hover:bg-soc-hover/60 transition-colors cursor-pointer group"
                  >
                    <td className="py-3 px-4 font-mono text-slate-300 whitespace-nowrap text-[11px]">
                      {new Date(evt.timestamp).toISOString().replace('T', ' ').slice(0, 19)}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-[11px] text-soc-cyan bg-soc-bg px-2 py-0.5 rounded border border-soc-border">
                          {evt.source_type}
                        </span>
                        {evt.source_system === 'windows_host' && (
                          <span className="font-mono text-[9px] font-bold px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-400">
                            LIVE
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono font-bold text-slate-200">
                      {evt.event_id_code}
                    </td>
                    <td className="py-3 px-4 font-mono">
                      {evt.username ? (
                        <span className="text-slate-200 font-medium">{evt.username}</span>
                      ) : (
                        <span className="text-slate-600">-</span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300">
                      {evt.hostname || <span className="text-slate-600">-</span>}
                    </td>
                    <td className="py-3 px-4 font-mono">
                      {evt.source_ip || evt.destination_ip ? (
                        <span className="text-amber-400">{evt.source_ip || evt.destination_ip}</span>
                      ) : (
                        <span className="text-slate-600">-</span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-slate-300 max-w-xs truncate" title={evt.event_description}>
                      {evt.event_description || '-'}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <SeverityBadge severity={evt.severity} />
                    </td>
                    <td className="py-3 px-4 text-center">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedEvent(evt);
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

        {/* Pagination Footer */}
        <div className="p-4 border-t border-soc-border flex items-center justify-between text-xs text-slate-400 bg-soc-bg/40">
          <div>
            Showing <span className="text-slate-200 font-mono font-semibold">{events.length}</span> of{' '}
            <span className="text-slate-200 font-mono font-semibold">{total}</span> total events
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setOffset(Math.max(0, offset - limit))}
              disabled={offset === 0}
              className="p-1.5 rounded-lg bg-soc-card border border-soc-border text-slate-400 hover:text-white disabled:opacity-40 disabled:hover:text-slate-400"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="font-mono text-xs px-2">
              Page {currentPage} of {totalPages}
            </span>
            <button
              onClick={() => setOffset(offset + limit)}
              disabled={offset + limit >= total}
              className="p-1.5 rounded-lg bg-soc-card border border-soc-border text-slate-400 hover:text-white disabled:opacity-40 disabled:hover:text-slate-400"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Event Details Inspection Drawer */}
      <EventDetailDrawer event={selectedEvent} onClose={() => setSelectedEvent(null)} />

      {/* Ingestion & Sample Seed Modal */}
      <IngestModal
        isOpen={isIngestModalOpen}
        onClose={() => setIsIngestModalOpen(false)}
        onIngestSuccess={() => {
          fetchEvents();
        }}
      />
    </div>
  );
};
