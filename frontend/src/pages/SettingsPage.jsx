import React, { useState, useEffect, useCallback } from 'react';
import { Link } from 'react-router-dom';
import {
  Settings as SettingsIcon,
  ShieldCheck,
  Database,
  Kanban,
  RefreshCw,
  CheckCircle2,
  XCircle,
  Save,
  Lock,
  Radar,
  Power,
  ExternalLink
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import api from '../services/api';

export const SettingsPage = () => {
  const { user } = useAuth();
  const isAdmin = (user?.role || '').toLowerCase() === 'admin';

  const [jiraConfig, setJiraConfig] = useState(null);
  const [connResult, setConnResult] = useState(null);
  const [testingConn, setTestingConn] = useState(false);
  const [mappingText, setMappingText] = useState('');
  const [savingMapping, setSavingMapping] = useState(false);
  const [mappingMsg, setMappingMsg] = useState(null);

  const [otxStatus, setOtxStatus] = useState(null);
  const [otxActionResult, setOtxActionResult] = useState(null);
  const [testingOtx, setTestingOtx] = useState(false);
  const [syncingOtx, setSyncingOtx] = useState(false);
  const [togglingOtx, setTogglingOtx] = useState(false);
  const [tiProviders, setTiProviders] = useState([]);
  const [tiTestResults, setTiTestResults] = useState({});
  const [testingProvider, setTestingProvider] = useState(null);

  const loadJiraConfig = useCallback(async () => {
    try {
      const [jiraRes, otxRes, tiRes] = await Promise.all([
        api.get('/jira/config-status'),
        api.get('/threat-intel/otx/status').catch(() => ({ data: null })),
        api.get('/threat-intel/providers').catch(() => ({ data: [] })),
      ]);
      setJiraConfig(jiraRes.data);
      setMappingText(JSON.stringify(jiraRes.data.status_mapping || {}, null, 2));
      setOtxStatus(otxRes.data);
      setTiProviders(Array.isArray(tiRes.data) ? tiRes.data : []);
    } catch (err) {
      console.error('Failed to load integration config status:', err);
    }
  }, []);

  const handleTestOtx = async () => {
    setTestingOtx(true);
    setOtxActionResult(null);
    try {
      const res = await api.post('/threat-intel/providers/otx/test');
      setOtxActionResult({
        success: res.data.connected,
        message: res.data.connected
          ? `Connected to AlienVault OTX${res.data.details?.username ? ` as ${res.data.details.username}` : ''}.`
          : res.data.error || 'AlienVault OTX connection test failed.',
      });
      loadJiraConfig();
    } catch (err) {
      setOtxActionResult({
        success: false,
        message: err.response?.data?.detail || 'AlienVault OTX connection check failed.',
      });
    } finally {
      setTestingOtx(false);
    }
  };

  const handleSyncOtx = async () => {
    setSyncingOtx(true);
    setOtxActionResult(null);
    try {
      const res = await api.post('/threat-intel/sync/otx-pulses?limit=20&max_pages=3');
      setOtxActionResult({
        success: true,
        message: `Synced ${res.data.pulses_fetched} OTX pulses and normalized ${res.data.indicators_extracted} indicators.`,
      });
      loadJiraConfig();
    } catch (err) {
      setOtxActionResult({
        success: false,
        message: err.response?.data?.detail || 'AlienVault OTX pulse sync failed.',
      });
    } finally {
      setSyncingOtx(false);
    }
  };

  const handleToggleOtx = async () => {
    if (!otxStatus) return;
    setTogglingOtx(true);
    setOtxActionResult(null);
    try {
      const res = await api.patch('/threat-intel/otx/config', { enabled: !otxStatus.enabled });
      setOtxStatus(res.data);
      setOtxActionResult({
        success: true,
        message: `AlienVault OTX integration ${res.data.enabled ? 'enabled' : 'disabled'}.`,
      });
      loadJiraConfig();
    } catch (err) {
      setOtxActionResult({
        success: false,
        message: err.response?.data?.detail || 'Failed to update OTX setting.',
      });
    } finally {
      setTogglingOtx(false);
    }
  };

  const handleTestProvider = async (providerName) => {
    setTestingProvider(providerName);
    try {
      const res = await api.post(`/threat-intel/providers/${providerName}/test`);
      setTiTestResults((prev) => ({ ...prev, [providerName]: res.data }));
      loadJiraConfig();
    } catch (err) {
      setTiTestResults((prev) => ({
        ...prev,
        [providerName]: { connected: false, error: err.response?.data?.detail || 'Provider test failed.' },
      }));
    } finally {
      setTestingProvider(null);
    }
  };

  useEffect(() => {
    loadJiraConfig();
  }, [loadJiraConfig]);

  const handleTestConnection = async () => {
    setTestingConn(true);
    setConnResult(null);
    try {
      const res = await api.post('/jira/test-connection');
      setConnResult(res.data);
    } catch (err) {
      setConnResult({
        connected: false,
        error: err.response?.data?.detail || 'Connection test failed.',
      });
    } finally {
      setTestingConn(false);
    }
  };

  const handleSaveMapping = async () => {
    setSavingMapping(true);
    setMappingMsg(null);
    try {
      const parsed = JSON.parse(mappingText);
      const res = await api.put('/jira/status-mapping', { status_mapping: parsed });
      setMappingText(JSON.stringify(res.data, null, 2));
      setMappingMsg({ type: 'success', text: 'Jira workflow status mapping updated successfully.' });
    } catch (err) {
      setMappingMsg({
        type: 'error',
        text: err.response?.data?.detail || err.message || 'Invalid JSON status mapping.',
      });
    } finally {
      setSavingMapping(false);
    }
  };

  return (
    <div className="space-y-6 pb-12">
      <div>
        <h1 className="text-xl font-bold text-white flex items-center gap-2">
          <SettingsIcon className="w-5 h-5 text-soc-cyan" />
          Platform Settings &amp; Environment
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          System configuration, authentication policies, telemetry storage status, and Live Jira Cloud integration
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Analyst Session Details */}
        <div className="p-5 rounded-xl bg-soc-card border border-soc-border">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2 mb-4">
            <ShieldCheck className="w-4 h-4 text-soc-cyan" />
            Active Analyst Profile
          </h2>
          <div className="space-y-3 text-xs">
            <div className="flex justify-between py-1.5 border-b border-soc-border">
              <span className="text-slate-400">Username</span>
              <span className="font-mono text-slate-200">{user?.username}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-soc-border">
              <span className="text-slate-400">Assigned Role</span>
              <span className="font-mono text-soc-cyan uppercase">{user?.role}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-soc-border">
              <span className="text-slate-400">Contact Email</span>
              <span className="font-mono text-slate-200">{user?.email}</span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-slate-400">Account Status</span>
              <span className="text-soc-emerald font-semibold">Active / Authorized</span>
            </div>
          </div>
        </div>

        {/* Database & Storage */}
        <div className="p-5 rounded-xl bg-soc-card border border-soc-border">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2 mb-4">
            <Database className="w-4 h-4 text-soc-cyan" />
            Telemetry Storage Engine
          </h2>
          <div className="space-y-3 text-xs">
            <div className="flex justify-between py-1.5 border-b border-soc-border">
              <span className="text-slate-400">Database Driver</span>
              <span className="font-mono text-slate-200">SQLite (PostgreSQL Ready)</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-soc-border">
              <span className="text-slate-400">Simulation Guard</span>
              <span className="text-soc-amber font-mono">ENABLED (Strict Labeling)</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-soc-border">
              <span className="text-slate-400">Timestamp Normalization</span>
              <span className="font-mono text-slate-200">ISO 8601 (UTC)</span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-slate-400">Local Disk Storage</span>
              <span className="font-mono text-slate-400">Drive E:\</span>
            </div>
          </div>
        </div>
      </div>

      {/* Live Atlassian Jira Cloud Integration Panel */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-soc-border">
          <div>
            <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <Kanban className="w-4 h-4 text-soc-cyan" />
              Atlassian Jira Cloud REST API v3 Integration
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Credentials are read exclusively from backend environment variables (<code className="font-mono">.env</code>) and never exposed to the browser.
            </p>
          </div>

          {isAdmin ? (
            <button
              onClick={handleTestConnection}
              disabled={testingConn}
              className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 transition-colors disabled:opacity-50 shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${testingConn ? 'animate-spin' : ''}`} />
              <span>{testingConn ? 'Verifying Jira Cloud...' : 'Test Live Connection'}</span>
            </button>
          ) : (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-soc-bg border border-soc-border text-[11px] font-mono text-slate-400">
              <Lock className="w-3 h-3" /> Admin required for integration checks
            </span>
          )}
        </div>

        {jiraConfig && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="space-y-2.5 p-4 rounded-xl bg-soc-bg border border-soc-border">
              <div className="flex justify-between py-1 border-b border-soc-border">
                <span className="text-slate-400">Configuration State</span>
                <span className={`font-mono font-bold ${jiraConfig.configured ? 'text-emerald-400' : 'text-red-400'}`}>
                  {jiraConfig.configured ? 'CONFIGURED' : 'NOT CONFIGURED'}
                </span>
              </div>
              <div className="flex justify-between py-1 border-b border-soc-border">
                <span className="text-slate-400">Jira Cloud Base URL</span>
                <span className="font-mono text-slate-200">{jiraConfig.base_url || 'Unset'}</span>
              </div>
              <div className="flex justify-between py-1 border-b border-soc-border">
                <span className="text-slate-400">Project Key</span>
                <span className="font-mono text-soc-cyan font-bold">{jiraConfig.project_key || 'Unset'}</span>
              </div>
              <div className="flex justify-between py-1 border-b border-soc-border">
                <span className="text-slate-400">Service Account Email</span>
                <span className="font-mono text-slate-200">{jiraConfig.user_email || 'Unset'}</span>
              </div>
              <div className="flex justify-between py-1 border-b border-soc-border">
                <span className="text-slate-400">Webhook Secret Verification</span>
                <span className="font-mono text-slate-300">
                  {jiraConfig.webhook_configured ? 'Enabled' : 'Disabled'}
                </span>
              </div>
              <div className="flex justify-between py-1">
                <span className="text-slate-400">Background Reconciliation</span>
                <span className="font-mono text-slate-300">
                  {jiraConfig.background_sync_enabled ? 'Enabled' : 'Manual / Webhook Only'}
                </span>
              </div>

              {jiraConfig.missing_fields?.length > 0 && (
                <div className="pt-2 text-red-400 font-mono text-[11px]">
                  Missing env vars: {jiraConfig.missing_fields.join(', ')}
                </div>
              )}
              {jiraConfig.configuration_error && (
                <div className="pt-1 text-red-400 font-mono text-[11px]">
                  {jiraConfig.configuration_error}
                </div>
              )}
            </div>

            {/* Admin-Editable Workflow Status Mapping */}
            <div className="space-y-2.5 p-4 rounded-xl bg-soc-bg border border-soc-border flex flex-col justify-between">
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-200">Jira Status → Incident Status Mapping</span>
                  <span className="text-[10px] font-mono text-slate-500">JSON</span>
                </div>
                <textarea
                  rows={7}
                  disabled={!isAdmin}
                  value={mappingText}
                  onChange={(e) => setMappingText(e.target.value)}
                  className="w-full bg-soc-card border border-soc-border rounded-lg p-2.5 font-mono text-[11px] text-slate-200 disabled:opacity-60"
                />
              </div>

              {mappingMsg && (
                <p className={`text-[11px] font-mono ${mappingMsg.type === 'success' ? 'text-emerald-400' : 'text-red-400'}`}>
                  {mappingMsg.text}
                </p>
              )}

              {isAdmin && (
                <div className="flex justify-end pt-1">
                  <button
                    onClick={handleSaveMapping}
                    disabled={savingMapping}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-card hover:bg-soc-hover border border-soc-border text-xs font-semibold text-soc-cyan disabled:opacity-50"
                  >
                    <Save className="w-3.5 h-3.5" />
                    <span>{savingMapping ? 'Saving...' : 'Save Status Mapping'}</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Live Connection Test Outcome */}
        {connResult && (
          <div
            className={`p-3.5 rounded-xl border text-xs font-mono space-y-1 ${
              connResult.connected
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                : 'bg-red-500/10 border-red-500/30 text-red-300'
            }`}
          >
            <div className="flex items-center gap-2 font-bold">
              {connResult.connected ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              ) : (
                <XCircle className="w-4 h-4 text-red-400" />
              )}
              <span>
                {connResult.connected
                  ? `Connected to Jira Cloud Project "${connResult.project_name || connResult.project_key}" as ${connResult.authenticated_user}`
                  : `Jira Cloud Connection Failed: ${connResult.error}`}
              </span>
            </div>
            {connResult.available_statuses?.length > 0 && (
              <div className="text-[11px] text-slate-300 pt-1">
                Discovered Jira Project Statuses: {connResult.available_statuses.join(', ')}
              </div>
            )}
          </div>
        )}
      </div>

      {/* AlienVault OTX Threat Intelligence Integration Panel */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-soc-border">
          <div>
            <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <Radar className="w-4 h-4 text-soc-cyan" />
              AlienVault OTX Threat Intelligence Integration
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Configured exclusively via <code className="font-mono">backend/.env</code> (<code className="font-mono">OTX_ENABLED</code>, <code className="font-mono">OTX_API_KEY</code>, <code className="font-mono">OTX_BASE_URL</code>). API keys never leave the backend.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {isAdmin && otxStatus && (
              <button
                onClick={handleToggleOtx}
                disabled={togglingOtx}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-semibold transition-colors disabled:opacity-50 ${
                  otxStatus.enabled
                    ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300 hover:bg-emerald-500/25'
                    : 'bg-soc-bg border-soc-border text-slate-300 hover:text-white'
                }`}
              >
                <Power className="w-3.5 h-3.5" />
                <span>{togglingOtx ? 'Updating...' : otxStatus.enabled ? 'Enabled (Click to Disable)' : 'Disabled (Click to Enable)'}</span>
              </button>
            )}
            {isAdmin && (
              <button
                onClick={handleTestOtx}
                disabled={testingOtx}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-cyan text-slate-950 font-bold text-xs hover:bg-cyan-400 disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${testingOtx ? 'animate-spin' : ''}`} />
                <span>{testingOtx ? 'Testing OTX...' : 'Test Connection'}</span>
              </button>
            )}
            <button
              onClick={handleSyncOtx}
              disabled={syncingOtx}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-bg hover:bg-soc-hover border border-soc-border text-xs font-semibold text-slate-200 disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 text-soc-cyan ${syncingOtx ? 'animate-spin' : ''}`} />
              <span>{syncingOtx ? 'Syncing Pulses...' : 'Manual Sync Now'}</span>
            </button>
            <Link
              to="/threat-intel"
              className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-soc-bg hover:bg-soc-hover border border-soc-border text-xs font-semibold text-soc-cyan"
            >
              <span>Indicator Lookup &amp; Pulses</span>
              <ExternalLink className="w-3 h-3" />
            </Link>
          </div>
        </div>

        {otxStatus && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="space-y-2 p-4 rounded-xl bg-soc-bg border border-soc-border">
              <div className="flex justify-between py-1 border-b border-soc-border">
                <span className="text-slate-400">Connection Status</span>
                <span
                  className={`font-mono font-bold ${
                    otxStatus.status === 'CONNECTED'
                      ? 'text-emerald-400'
                      : otxStatus.status === 'DEGRADED'
                      ? 'text-amber-400'
                      : 'text-slate-400'
                  }`}
                >
                  {otxStatus.status}
                </span>
              </div>
              <div className="flex justify-between py-1 border-b border-soc-border">
                <span className="text-slate-400">API Base URL</span>
                <span className="font-mono text-slate-200">{otxStatus.base_url}</span>
              </div>
              <div className="flex justify-between py-1 border-b border-soc-border">
                <span className="text-slate-400">OTX API Key Status</span>
                <span className={`font-mono ${otxStatus.api_key_present ? 'text-emerald-400' : 'text-amber-400'}`}>
                  {otxStatus.api_key_present ? 'Configured in backend/.env (Masked)' : 'Missing (Set OTX_API_KEY in backend/.env)'}
                </span>
              </div>
              <div className="flex justify-between py-1">
                <span className="text-slate-400">Integration Enabled</span>
                <span className="font-mono text-slate-200">{otxStatus.enabled ? 'Enabled' : 'Disabled'}</span>
              </div>
            </div>

            <div className="space-y-2 p-4 rounded-xl bg-soc-bg border border-soc-border">
              <div className="flex justify-between py-1 border-b border-soc-border">
                <span className="text-slate-400">Subscribed Pulses Stored</span>
                <span className="font-mono text-emerald-400 font-bold">{otxStatus.total_pulses}</span>
              </div>
              <div className="flex justify-between py-1 border-b border-soc-border">
                <span className="text-slate-400">OTX Indicators Retrieved</span>
                <span className="font-mono text-soc-cyan font-bold">{otxStatus.total_indicators}</span>
              </div>
              <div className="flex justify-between py-1 border-b border-soc-border">
                <span className="text-slate-400">Last Successful Sync</span>
                <span className="font-mono text-slate-300">
                  {otxStatus.last_success_at ? new Date(otxStatus.last_success_at).toISOString().replace('T', ' ').slice(0, 19) + 'Z' : 'Never'}
                </span>
              </div>
              <div className="flex justify-between py-1">
                <span className="text-slate-400">Last Watermark</span>
                <span className="font-mono text-slate-400 truncate max-w-[200px]">{otxStatus.last_watermark || 'None'}</span>
              </div>
            </div>
          </div>
        )}

        {otxStatus?.last_error && !otxActionResult && (
          <div className="p-3 rounded-lg border border-red-500/30 bg-red-500/10 text-red-300 text-xs font-mono">
            Last OTX Error: {otxStatus.last_error}
          </div>
        )}

        {otxActionResult && (
          <div
            className={`p-3 rounded-lg border text-xs font-mono ${
              otxActionResult.success
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                : 'bg-red-500/10 border-red-500/30 text-red-300'
            }`}
          >
            {otxActionResult.message}
          </div>
        )}
      </div>

      {/* External Threat Intelligence Providers Panel */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <div className="pb-3 border-b border-soc-border">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <Radar className="w-4 h-4 text-purple-400" />
            External Threat Intelligence Providers
          </h2>
          <p className="text-[11px] text-slate-400 mt-0.5">
            API keys reside exclusively in <code className="font-mono">backend/.env</code>. Private IPs are excluded before any provider request.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          {tiProviders.map((prov) => {
            const testRes = tiTestResults[prov.provider_name];
            return (
              <div key={prov.provider_name} className="p-4 rounded-xl bg-soc-bg border border-soc-border space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="font-bold text-white">{prov.display_name}</span>
                  <span className={`font-mono text-[10px] font-bold ${prov.status === 'CONNECTED' ? 'text-emerald-400' : prov.status === 'DEGRADED' ? 'text-amber-400' : 'text-slate-400'}`}>
                    {prov.status}
                  </span>
                </div>
                <div className="space-y-1 font-mono text-[11px] text-slate-400">
                  <div>Enabled: <span className="text-slate-200">{prov.enabled ? 'Yes' : 'No'}</span> • Configured: <span className="text-slate-200">{prov.configured ? 'Yes' : 'No'}</span></div>
                  <div>Last Sync: <span className="text-slate-300">{prov.last_success_at ? new Date(prov.last_success_at).toISOString().replace('T', ' ').slice(0, 19) + 'Z' : 'Never'}</span></div>
                  {prov.missing_fields?.length > 0 && (
                    <div className="text-amber-400">Missing: {prov.missing_fields.join(', ')}</div>
                  )}
                  {prov.last_error && <div className="text-red-400 truncate" title={prov.last_error}>Error: {prov.last_error}</div>}
                </div>
                {isAdmin && (
                  <div className="pt-1 flex items-center justify-between gap-2">
                    <button
                      onClick={() => handleTestProvider(prov.provider_name)}
                      disabled={testingProvider === prov.provider_name}
                      className="px-3 py-1 rounded bg-soc-card hover:bg-soc-hover border border-soc-border text-[11px] font-semibold text-soc-cyan disabled:opacity-50"
                    >
                      {testingProvider === prov.provider_name ? 'Testing...' : 'Test Connection'}
                    </button>
                    {testRes && (
                      <span className={`font-mono text-[10px] truncate ${testRes.connected ? 'text-emerald-400' : 'text-red-400'}`}>
                        {testRes.connected ? 'OK' : testRes.error}
                      </span>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
