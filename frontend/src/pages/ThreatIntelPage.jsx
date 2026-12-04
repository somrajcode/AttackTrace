import React, { useState, useEffect, useCallback } from 'react';
import {
  Radar,
  Search,
  RefreshCw,
  ShieldAlert,
  Globe,
  Link2,
  Hash,
  Bug,
  ExternalLink,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Clock,
  Database
} from 'lucide-react';
import api from '../services/api';

export const ThreatIntelPage = () => {
  const [overview, setOverview] = useState(null);
  const [indicatorsData, setIndicatorsData] = useState({ total: 0, items: [] });
  const [pulsesData, setPulsesData] = useState({ total: 0, items: [] });
  const [matchesData, setMatchesData] = useState({ total: 0, items: [] });
  const [kevData, setKevData] = useState({ total: 0, items: [] });
  const [activeTab, setActiveTab] = useState('lookup'); // lookup | pulses | matches | history | kev
  const [loading, setLoading] = useState(true);

  const [pulseSearch, setPulseSearch] = useState('');
  const [selectedPulse, setSelectedPulse] = useState(null);
  const [loadingPulseDetail, setLoadingPulseDetail] = useState(false);

  // Lookup state
  const [lookupValue, setLookupValue] = useState('');
  const [lookupType, setLookupType] = useState('');
  const [forceRefresh, setForceRefresh] = useState(false);
  const [lookingUp, setLookingUp] = useState(false);
  const [lookupResult, setLookupResult] = useState(null);
  const [lookupError, setLookupError] = useState(null);

  // History filters
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [matchesOnly, setMatchesOnly] = useState(false);

  // KEV search & sync state
  const [kevSearch, setKevSearch] = useState('');
  const [syncingCisa, setSyncingCisa] = useState(false);
  const [syncingOtx, setSyncingOtx] = useState(false);
  const [syncBanner, setSyncBanner] = useState(null);

  const fetchAll = useCallback(async () => {
    try {
      const indParams = { limit: 50 };
      if (search.trim()) indParams.search = search.trim();
      if (typeFilter) indParams.indicator_type = typeFilter;
      if (matchesOnly) indParams.matches_only = true;

      const kevParams = { limit: 25 };
      if (kevSearch.trim()) kevParams.search = kevSearch.trim();

      const pulseParams = { limit: 25 };
      if (pulseSearch.trim()) pulseParams.search = pulseSearch.trim();

      const [ovRes, indRes, kevRes, pulseRes, matchRes] = await Promise.all([
        api.get('/threat-intel/overview'),
        api.get('/threat-intel/indicators', { params: indParams }),
        api.get('/threat-intel/cisa-kev', { params: kevParams }),
        api.get('/threat-intel/pulses', { params: pulseParams }).catch(() => ({ data: { total: 0, items: [] } })),
        api.get('/threat-intel/matches', { params: { limit: 30 } }).catch(() => ({ data: { total: 0, items: [] } })),
      ]);
      setOverview(ovRes.data);
      setIndicatorsData(indRes.data);
      setKevData(kevRes.data);
      setPulsesData(pulseRes.data);
      setMatchesData(matchRes.data);
    } catch (err) {
      console.error('Failed to load threat intelligence data:', err);
    } finally {
      setLoading(false);
    }
  }, [search, typeFilter, matchesOnly, kevSearch, pulseSearch]);

  useEffect(() => {
    fetchAll();
  }, [fetchAll]);

  const handleLookup = async (e) => {
    e.preventDefault();
    if (!lookupValue.trim()) return;
    setLookingUp(true);
    setLookupError(null);
    setLookupResult(null);
    try {
      const res = await api.post('/threat-intel/lookup', {
        value: lookupValue.trim(),
        indicator_type: lookupType || null,
        force_refresh: forceRefresh,
      });
      setLookupResult(res.data);
      fetchAll();
    } catch (err) {
      setLookupError(err.response?.data?.detail || 'Indicator lookup failed.');
    } finally {
      setLookingUp(false);
    }
  };

  const handleSyncCisaKev = async () => {
    setSyncingCisa(true);
    setSyncBanner(null);
    try {
      const res = await api.post('/threat-intel/sync/cisa-kev');
      setSyncBanner({
        type: 'success',
        text: `CISA KEV: ${res.data.reason} (${res.data.total_indexed} CVEs indexed, version ${res.data.catalog_version || 'N/A'}).`,
      });
      fetchAll();
    } catch (err) {
      setSyncBanner({
        type: 'error',
        text: err.response?.data?.detail || 'Failed to sync CISA KEV catalog.',
      });
    } finally {
      setSyncingCisa(false);
    }
  };

  const handleSyncOtxPulses = async () => {
    setSyncingOtx(true);
    setSyncBanner(null);
    try {
      const res = await api.post('/threat-intel/sync/otx-pulses?limit=20&max_pages=3');
      setSyncBanner({
        type: 'success',
        text: `AlienVault OTX: Retrieved ${res.data.pulses_fetched} pulses and indexed ${res.data.indicators_extracted} indicators.`,
      });
      fetchAll();
    } catch (err) {
      setSyncBanner({
        type: 'error',
        text: err.response?.data?.detail || 'Failed to sync OTX pulses.',
      });
    } finally {
      setSyncingOtx(false);
    }
  };

  const handleOpenPulse = async (pulseId) => {
    setLoadingPulseDetail(true);
    try {
      const res = await api.get(`/threat-intel/pulses/${pulseId}`);
      setSelectedPulse(res.data);
    } catch (err) {
      console.error('Failed to fetch pulse detail:', err);
    } finally {
      setLoadingPulseDetail(false);
    }
  };

  const handleSetMatchRelevance = async (linkId, relevance) => {
    try {
      await api.patch(`/threat-intel/event-matches/${linkId}`, { analyst_relevance: relevance });
      setMatchesData((prev) => ({
        ...prev,
        items: prev.items.map((item) =>
          item.link_id === linkId ? { ...item, analyst_relevance: relevance } : item
        ),
      }));
    } catch (err) {
      console.error('Failed to update match relevance:', err);
    }
  };

  const getTlpBadge = (tlp) => {
    const val = (tlp || 'white').toLowerCase();
    const colorMap = {
      red: 'bg-red-500/15 border-red-500/30 text-red-400',
      amber: 'bg-amber-500/15 border-amber-500/30 text-amber-400',
      green: 'bg-emerald-500/15 border-emerald-500/30 text-emerald-400',
      white: 'bg-slate-800 border-soc-border text-slate-300',
      clear: 'bg-slate-800 border-soc-border text-slate-300',
    };
    return (
      <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase border ${colorMap[val] || colorMap.white}`}>
        TLP:{val}
      </span>
    );
  };

  const getVerdictBadge = (verdict) => {
    const v = (verdict || 'UNKNOWN').toUpperCase();
    if (v === 'MALICIOUS' || v === 'KNOWN_EXPLOITED') {
      return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-red-500/15 border border-red-500/30 text-red-400">{v}</span>;
    }
    if (v === 'SUSPICIOUS') {
      return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-500/15 border border-amber-500/30 text-amber-400">{v}</span>;
    }
    if (v === 'CLEAN') {
      return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-500/15 border border-emerald-500/30 text-emerald-400">{v}</span>;
    }
    return <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 border border-soc-border text-slate-400">{v}</span>;
  };

  const getStatusBadge = (st) => {
    switch (st) {
      case 'CONNECTED':
        return <span className="text-emerald-400 font-mono text-[10px] font-bold">CONNECTED</span>;
      case 'DEGRADED':
        return <span className="text-amber-400 font-mono text-[10px] font-bold">DEGRADED</span>;
      case 'DISCONNECTED':
        return <span className="text-red-400 font-mono text-[10px] font-bold">DISCONNECTED</span>;
      default:
        return <span className="text-slate-400 font-mono text-[10px]">UNCONFIGURED</span>;
    }
  };

  if (loading) {
    return (
      <div className="py-24 text-center text-slate-400 font-mono text-xs">
        <RefreshCw className="w-6 h-6 animate-spin mx-auto mb-2 text-soc-cyan" />
        Loading Threat Intelligence Engine...
      </div>
    );
  }

  return (
    <div className="space-y-6 pb-12">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Radar className="w-5 h-5 text-soc-cyan" />
            Threat Intelligence Workbench
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Multi-provider IOC &amp; CVE enrichment (AlienVault OTX, AbuseIPDB, URLhaus, CISA KEV) with explicit provider attribution &amp; private IP protection
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleSyncOtxPulses}
            disabled={syncingOtx}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-card hover:bg-soc-hover border border-soc-border text-xs font-medium text-slate-200 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-purple-400 ${syncingOtx ? 'animate-spin' : ''}`} />
            <span>{syncingOtx ? 'Syncing OTX...' : 'Sync OTX Pulses'}</span>
          </button>
          <button
            onClick={handleSyncCisaKev}
            disabled={syncingCisa}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 disabled:opacity-50"
          >
            <Database className={`w-3.5 h-3.5 ${syncingCisa ? 'animate-spin' : ''}`} />
            <span>{syncingCisa ? 'Syncing KEV...' : 'Sync CISA KEV'}</span>
          </button>
        </div>
      </div>

      {syncBanner && (
        <div
          className={`p-3 rounded-lg text-xs font-mono flex items-center justify-between border ${
            syncBanner.type === 'success'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              : 'bg-red-500/10 border-red-500/30 text-red-300'
          }`}
        >
          <span>{syncBanner.text}</span>
          <button onClick={() => setSyncBanner(null)} className="text-slate-400 hover:text-white">✕</button>
        </div>
      )}

      {/* Provider Availability Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        {(overview?.providers || []).map((p) => (
          <div key={p.provider_name} className="p-4 rounded-xl bg-soc-card border border-soc-border space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-white">{p.display_name}</span>
              {getStatusBadge(p.status)}
            </div>
            <div className="text-[11px] font-mono text-slate-400 space-y-0.5">
              <div>Configured: <span className="text-slate-200">{p.configured ? 'Yes' : 'No'}</span></div>
              <div>
                Last Sync:{' '}
                <span className="text-slate-300">
                  {p.last_success_at ? new Date(p.last_success_at).toISOString().slice(0, 19).replace('T', ' ') + 'Z' : 'Never'}
                </span>
              </div>
              {p.last_error && (
                <div className="text-red-400 truncate" title={p.last_error}>Error: {p.last_error}</div>
              )}
            </div>
          </div>
        ))}
      </div>

      {/* Navigation Tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-soc-border pb-1">
        <button
          onClick={() => setActiveTab('lookup')}
          className={`px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
            activeTab === 'lookup'
              ? 'bg-soc-cyan/15 text-soc-cyan border border-soc-cyan/30'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          Indicator Lookup
        </button>
        <button
          onClick={() => setActiveTab('pulses')}
          className={`px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
            activeTab === 'pulses'
              ? 'bg-soc-cyan/15 text-soc-cyan border border-soc-cyan/30'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          OTX Threat Pulses ({pulsesData.total})
        </button>
        <button
          onClick={() => setActiveTab('matches')}
          className={`px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
            activeTab === 'matches'
              ? 'bg-soc-cyan/15 text-soc-cyan border border-soc-cyan/30'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          Event Matches ({matchesData.total})
        </button>
        <button
          onClick={() => setActiveTab('history')}
          className={`px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
            activeTab === 'history'
              ? 'bg-soc-cyan/15 text-soc-cyan border border-soc-cyan/30'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          Enrichment History ({indicatorsData.total})
        </button>
        <button
          onClick={() => setActiveTab('kev')}
          className={`px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
            activeTab === 'kev'
              ? 'bg-soc-cyan/15 text-soc-cyan border border-soc-cyan/30'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          CISA KEV Catalog ({kevData.total})
        </button>
      </div>

      {/* TAB 1: INDICATOR LOOKUP */}
      {activeTab === 'lookup' && (
        <div className="space-y-5">
          <form onSubmit={handleLookup} className="p-5 rounded-2xl bg-soc-card border border-soc-border space-y-4">
            <div className="flex flex-col md:flex-row gap-3">
              <div className="relative flex-1">
                <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-400" />
                <input
                  type="text"
                  required
                  value={lookupValue}
                  onChange={(e) => setLookupValue(e.target.value)}
                  placeholder="Enter public IPv4/IPv6, domain, URL, MD5/SHA1/SHA256 hash, or CVE (e.g. CVE-2024-3400)..."
                  className="w-full bg-soc-bg border border-soc-border rounded-lg pl-9 pr-3 py-2 text-xs text-slate-200 font-mono placeholder-slate-500 focus:outline-none focus:border-soc-cyan"
                />
              </div>

              <select
                value={lookupType}
                onChange={(e) => setLookupType(e.target.value)}
                className="bg-soc-bg border border-soc-border rounded-lg px-3 py-2 text-xs text-slate-200 font-mono"
              >
                <option value="">Auto-Detect Type</option>
                <option value="ipv4">IPv4</option>
                <option value="ipv6">IPv6</option>
                <option value="domain">Domain</option>
                <option value="url">URL</option>
                <option value="hash">File Hash</option>
                <option value="cve">CVE</option>
              </select>

              <button
                type="submit"
                disabled={lookingUp || !lookupValue.trim()}
                className="px-5 py-2 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 disabled:opacity-50"
              >
                {lookingUp ? 'Querying Providers...' : 'Lookup Indicator'}
              </button>
            </div>

            <div className="flex items-center justify-between text-xs text-slate-400">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={forceRefresh}
                  onChange={(e) => setForceRefresh(e.target.checked)}
                  className="rounded border-soc-border bg-soc-bg"
                />
                <span>Bypass local cache TTL and force live provider refresh</span>
              </label>
              <span className="font-mono text-[11px] text-slate-500">
                Private / loopback / reserved IPs are strictly excluded from public queries.
              </span>
            </div>
          </form>

          {lookupError && (
            <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-xs font-mono">
              {lookupError}
            </div>
          )}

          {lookupResult && (
            <div className="p-5 rounded-2xl bg-soc-card border border-soc-border space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-soc-border">
                <div>
                  <span className="text-[10px] font-mono uppercase text-slate-400 block">
                    Indicator ({lookupResult.indicator.indicator_type})
                  </span>
                  <h3 className="text-base font-bold font-mono text-soc-cyan">
                    {lookupResult.indicator.indicator_value}
                  </h3>
                </div>
                <div className="text-xs font-mono text-slate-400">
                  Cache Hits: <strong className="text-slate-200">{lookupResult.cache_hits}</strong> • Queried Live:{' '}
                  <strong className="text-slate-200">
                    {lookupResult.providers_queried.length > 0 ? lookupResult.providers_queried.join(', ') : 'None'}
                  </strong>
                </div>
              </div>

              {Object.keys(lookupResult.provider_errors || {}).length > 0 && (
                <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-xs font-mono space-y-1">
                  <div className="font-bold">Provider Outages / Partial Errors:</div>
                  {Object.entries(lookupResult.provider_errors).map(([prov, err]) => (
                    <div key={prov}>• {prov}: {err}</div>
                  ))}
                </div>
              )}

              <div className="p-3 rounded-lg bg-soc-bg border border-soc-border text-[11px] text-slate-400">
                <strong className="text-slate-200">Analyst Guidance:</strong> Provider verdicts and confidence scores are reported independently per provider. An external feed match is supporting context only and is never treated as standalone proof of compromise.
              </div>

              {lookupResult.indicator.enrichments.length === 0 ? (
                <p className="text-xs text-slate-400 font-mono text-center py-6">
                  No configured intelligence providers returned records for this indicator type. Configure provider API keys in backend/.env.
                </p>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                  {lookupResult.indicator.enrichments.map((enr) => (
                    <div key={enr.id} className="p-4 rounded-xl bg-soc-bg border border-soc-border space-y-2 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-bold uppercase text-white">{enr.provider_name}</span>
                        <div className="flex items-center gap-2">
                          {getVerdictBadge(enr.provider_verdict)}
                          <span className={`text-[10px] font-mono ${enr.is_fresh ? 'text-emerald-400' : 'text-amber-400'}`}>
                            {enr.is_fresh ? 'FRESH' : 'STALE'}
                          </span>
                        </div>
                      </div>
                      {enr.provider_score !== null && (
                        <div className="font-mono text-slate-300">
                          Provider Score: <strong className="text-soc-cyan">{enr.provider_score}</strong>
                        </div>
                      )}
                      {enr.reference_title && (
                        <div className="text-slate-200 font-medium">{enr.reference_title}</div>
                      )}
                      <div className="text-[11px] font-mono text-slate-400">
                        Checked: {new Date(enr.last_checked_at).toISOString().replace('T', ' ').slice(0, 19)}Z
                      </div>
                      {enr.metadata_json?.pulse_tags?.length > 0 && (
                        <div className="flex flex-wrap gap-1 pt-0.5">
                          {enr.metadata_json.tlp && getTlpBadge(enr.metadata_json.tlp)}
                          {enr.metadata_json.pulse_tags.slice(0, 5).map((tag) => (
                            <span key={tag} className="px-1.5 py-0.5 rounded bg-soc-card border border-soc-border text-[10px] font-mono text-slate-300">
                              #{tag}
                            </span>
                          ))}
                        </div>
                      )}
                      {enr.reference_url && (
                        <a
                          href={enr.reference_url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 text-[11px] text-soc-cyan hover:underline font-mono"
                        >
                          Provider Reference <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 1B: ALIENVALUT OTX THREAT PULSES */}
      {activeTab === 'pulses' && (
        <div className="space-y-4">
          <div className="p-3.5 rounded-xl bg-soc-card border border-soc-border flex flex-wrap items-center justify-between gap-3">
            <div className="relative flex-1 min-w-[240px] max-w-md">
              <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-400" />
              <input
                type="text"
                placeholder="Search OTX pulses by name, ID, adversary, or description..."
                value={pulseSearch}
                onChange={(e) => setPulseSearch(e.target.value)}
                className="w-full bg-soc-bg border border-soc-border rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200"
              />
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              Synchronized AlienVault OTX Pulses: {pulsesData.total}
            </span>
          </div>

          {selectedPulse && (
            <div className="p-5 rounded-2xl bg-soc-card border border-soc-cyan/40 space-y-3">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-mono text-[11px] text-soc-cyan">{selectedPulse.pulse.pulse_id}</span>
                    {getTlpBadge(selectedPulse.pulse.tlp)}
                    {selectedPulse.pulse.adversary && (
                      <span className="px-2 py-0.5 rounded bg-red-500/10 border border-red-500/30 text-red-300 text-[10px] font-mono">
                        Adversary: {selectedPulse.pulse.adversary}
                      </span>
                    )}
                  </div>
                  <h3 className="text-base font-bold text-white mt-1">{selectedPulse.pulse.name}</h3>
                </div>
                <button
                  onClick={() => setSelectedPulse(null)}
                  className="px-2.5 py-1 rounded bg-soc-bg border border-soc-border text-xs text-slate-300 hover:text-white"
                >
                  Close Detail
                </button>
              </div>
              {selectedPulse.pulse.description && (
                <p className="text-xs text-slate-300 leading-relaxed">{selectedPulse.pulse.description}</p>
              )}
              {selectedPulse.pulse.tags?.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {selectedPulse.pulse.tags.map((t) => (
                    <span key={t} className="px-2 py-0.5 rounded bg-soc-bg border border-soc-border text-[10px] font-mono text-slate-300">
                      #{t}
                    </span>
                  ))}
                </div>
              )}
              {selectedPulse.pulse.references?.length > 0 && (
                <div className="space-y-1 text-[11px] font-mono">
                  <span className="text-slate-400 block">External Source References:</span>
                  {selectedPulse.pulse.references.slice(0, 5).map((ref, idx) => (
                    <a key={idx} href={ref} target="_blank" rel="noreferrer" className="block text-soc-cyan hover:underline truncate">
                      {ref}
                    </a>
                  ))}
                </div>
              )}
              {selectedPulse.indicators?.length > 0 && (
                <div className="pt-2 border-t border-soc-border">
                  <span className="text-[11px] font-mono text-slate-400 block mb-2">
                    Associated Indicators ({selectedPulse.indicators.length})
                  </span>
                  <div className="flex flex-wrap gap-2">
                    {selectedPulse.indicators.slice(0, 20).map((ioc, i) => (
                      <span key={i} className="px-2 py-1 rounded bg-soc-bg border border-soc-border text-[11px] font-mono text-slate-200">
                        <span className="text-slate-400">{ioc.indicator_type}:</span> {ioc.indicator_value}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden shadow-lg">
            <table className="w-full text-left text-xs">
              <thead className="bg-soc-bg/80 border-b border-soc-border text-slate-400 font-mono text-[11px] uppercase">
                <tr>
                  <th className="py-2.5 px-3">Pulse Name</th>
                  <th className="py-2.5 px-3">TLP</th>
                  <th className="py-2.5 px-3">Tags</th>
                  <th className="py-2.5 px-3">Indicators</th>
                  <th className="py-2.5 px-3">Retrieved (UTC)</th>
                  <th className="py-2.5 px-3">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {pulsesData.items.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-10 text-center text-slate-500 font-mono">
                      No AlienVault OTX pulses synchronized yet. Click &quot;Sync OTX Pulses&quot; above once OTX_API_KEY is configured in backend/.env.
                    </td>
                  </tr>
                ) : (
                  pulsesData.items.map((p) => (
                    <tr key={p.pulse_id} className="hover:bg-soc-hover/50">
                      <td className="py-2.5 px-3">
                        <div className="font-semibold text-white">{p.name}</div>
                        <div className="font-mono text-[10px] text-slate-400">{p.pulse_id}</div>
                      </td>
                      <td className="py-2.5 px-3">{getTlpBadge(p.tlp)}</td>
                      <td className="py-2.5 px-3">
                        <div className="flex flex-wrap gap-1 max-w-xs">
                          {(p.tags || []).slice(0, 4).map((t) => (
                            <span key={t} className="px-1.5 py-0.5 rounded bg-soc-bg border border-soc-border text-[10px] font-mono text-slate-300">
                              {t}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-soc-cyan font-bold">{p.indicator_count}</td>
                      <td className="py-2.5 px-3 font-mono text-slate-400">
                        {p.retrieved_at ? new Date(p.retrieved_at).toISOString().replace('T', ' ').slice(0, 19) : '-'}
                      </td>
                      <td className="py-2.5 px-3">
                        <button
                          onClick={() => handleOpenPulse(p.pulse_id)}
                          disabled={loadingPulseDetail}
                          className="px-2.5 py-1 rounded bg-soc-bg hover:bg-soc-hover border border-soc-border text-[11px] font-mono text-soc-cyan"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 1C: RECENT MATCHES AGAINST ATTACKTRACE EVENTS */}
      {activeTab === 'matches' && (
        <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden shadow-lg">
          <table className="w-full text-left text-xs">
            <thead className="bg-soc-bg/80 border-b border-soc-border text-slate-400 font-mono text-[11px] uppercase">
              <tr>
                <th className="py-2.5 px-3">Event / Host</th>
                <th className="py-2.5 px-3">Matched Indicator</th>
                <th className="py-2.5 px-3">Feed / Verdict</th>
                <th className="py-2.5 px-3">Pulse / Reference</th>
                <th className="py-2.5 px-3">Analyst Decision</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {matchesData.items.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-10 text-center text-slate-500 font-mono">
                    No external indicator matches recorded against security events yet.
                  </td>
                </tr>
              ) : (
                matchesData.items.map((m) => (
                  <tr key={m.link_id} className="hover:bg-soc-hover/50">
                    <td className="py-2.5 px-3 font-mono">
                      <div className="text-white font-bold">Event #{m.event_id}</div>
                      <div className="text-[10px] text-slate-400">{m.hostname || m.username || m.source_type}</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono">
                      <div className="text-soc-cyan font-bold">{m.indicator_value}</div>
                      <div className="text-[10px] text-slate-400">{m.indicator_type} ({m.extracted_field})</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono">
                      <span className="uppercase text-slate-300 mr-1.5">{m.provider_name}</span>
                      {getVerdictBadge(m.provider_verdict)}
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 max-w-xs truncate">
                      {m.reference_url ? (
                        <a href={m.reference_url} target="_blank" rel="noreferrer" className="text-soc-cyan hover:underline">
                          {m.reference_title || m.reference_url}
                        </a>
                      ) : (
                        m.reference_title || '-'
                      )}
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="flex items-center gap-1 font-mono text-[10px]">
                        <button
                          onClick={() => handleSetMatchRelevance(m.link_id, 'RELEVANT')}
                          className={`px-2 py-0.5 rounded border ${
                            m.analyst_relevance === 'RELEVANT'
                              ? 'bg-emerald-500/20 border-emerald-500/40 text-emerald-300'
                              : 'bg-soc-bg border-soc-border text-slate-400 hover:text-white'
                          }`}
                        >
                          Relevant
                        </button>
                        <button
                          onClick={() => handleSetMatchRelevance(m.link_id, 'NOT_RELEVANT')}
                          className={`px-2 py-0.5 rounded border ${
                            m.analyst_relevance === 'NOT_RELEVANT'
                              ? 'bg-slate-600/30 border-slate-500/40 text-slate-200'
                              : 'bg-soc-bg border-soc-border text-slate-400 hover:text-white'
                          }`}
                        >
                          Not Relevant
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 2: ENRICHMENT HISTORY */}
      {activeTab === 'history' && (
        <div className="space-y-4">
          <div className="p-3.5 rounded-xl bg-soc-card border border-soc-border flex flex-wrap items-center gap-3">
            <div className="relative flex-1 min-w-[220px]">
              <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-400" />
              <input
                type="text"
                placeholder="Filter stored indicators..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="w-full bg-soc-bg border border-soc-border rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200"
              />
            </div>
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="bg-soc-bg border border-soc-border rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono"
            >
              <option value="">All Types</option>
              <option value="ipv4">IPv4</option>
              <option value="ipv6">IPv6</option>
              <option value="domain">Domain</option>
              <option value="url">URL</option>
              <option value="hash">Hash</option>
              <option value="cve">CVE</option>
            </select>
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={matchesOnly}
                onChange={(e) => setMatchesOnly(e.target.checked)}
              />
              <span>Matches Only</span>
            </label>
          </div>

          <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden shadow-lg">
            <table className="w-full text-left text-xs">
              <thead className="bg-soc-bg/80 border-b border-soc-border text-slate-400 font-mono text-[11px] uppercase">
                <tr>
                  <th className="py-2.5 px-3">Indicator</th>
                  <th className="py-2.5 px-3">Type</th>
                  <th className="py-2.5 px-3">Providers &amp; Verdicts</th>
                  <th className="py-2.5 px-3">Flagged Matches</th>
                  <th className="py-2.5 px-3">Last Checked (UTC)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {indicatorsData.items.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-10 text-center text-slate-500 font-mono">
                      No indicators stored yet. Run a lookup or sync OTX pulses.
                    </td>
                  </tr>
                ) : (
                  indicatorsData.items.map((ind) => (
                    <tr key={ind.id} className="hover:bg-soc-hover/50">
                      <td className="py-2.5 px-3 font-mono font-bold text-soc-cyan max-w-xs truncate">
                        {ind.indicator_value}
                      </td>
                      <td className="py-2.5 px-3 font-mono uppercase text-slate-300">{ind.indicator_type}</td>
                      <td className="py-2.5 px-3">
                        <div className="flex flex-wrap gap-1.5">
                          {ind.enrichments.map((e) => (
                            <span key={e.id} className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-soc-bg border border-soc-border font-mono text-[10px]">
                              <span className="text-slate-300">{e.provider_name}:</span>
                              {getVerdictBadge(e.provider_verdict)}
                              {e.provider_score !== null && <span className="text-slate-400">({e.provider_score})</span>}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-200">{ind.match_count}</td>
                      <td className="py-2.5 px-3 font-mono text-slate-400">
                        {ind.last_checked_at ? new Date(ind.last_checked_at).toISOString().replace('T', ' ').slice(0, 19) : '-'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: CISA KEV CATALOG */}
      {activeTab === 'kev' && (
        <div className="space-y-4">
          <div className="p-3.5 rounded-xl bg-soc-card border border-soc-border flex items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-400" />
              <input
                type="text"
                placeholder="Search CISA KEV by CVE, vendor, or product..."
                value={kevSearch}
                onChange={(e) => setKevSearch(e.target.value)}
                className="w-full bg-soc-bg border border-soc-border rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200"
              />
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              Locally Indexed Vulnerabilities: {kevData.total}
            </span>
          </div>

          <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden shadow-lg">
            <table className="w-full text-left text-xs">
              <thead className="bg-soc-bg/80 border-b border-soc-border text-slate-400 font-mono text-[11px] uppercase">
                <tr>
                  <th className="py-2.5 px-3">CVE ID</th>
                  <th className="py-2.5 px-3">Vendor / Product</th>
                  <th className="py-2.5 px-3">Vulnerability Name</th>
                  <th className="py-2.5 px-3">Date Added</th>
                  <th className="py-2.5 px-3">Remediation Due</th>
                  <th className="py-2.5 px-3">Ransomware Use</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {kevData.items.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-10 text-center text-slate-500 font-mono">
                      CISA KEV catalog is not synchronized yet. Click &quot;Sync CISA KEV&quot; above to index vulnerabilities.
                    </td>
                  </tr>
                ) : (
                  kevData.items.map((k) => (
                    <tr key={k.cve_id} className="hover:bg-soc-hover/50">
                      <td className="py-2.5 px-3 font-mono font-bold text-red-400 whitespace-nowrap">{k.cve_id}</td>
                      <td className="py-2.5 px-3 text-slate-200">{k.vendor_project} — {k.product}</td>
                      <td className="py-2.5 px-3 text-slate-300 max-w-md truncate">{k.vulnerability_name}</td>
                      <td className="py-2.5 px-3 font-mono text-slate-400 whitespace-nowrap">{k.date_added || '-'}</td>
                      <td className="py-2.5 px-3 font-mono text-amber-400 whitespace-nowrap">{k.due_date || '-'}</td>
                      <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">{k.known_ransomware_campaign_use || '-'}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

export default ThreatIntelPage;
