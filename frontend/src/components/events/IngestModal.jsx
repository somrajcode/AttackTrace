import React, { useState } from 'react';
import { UploadCloud, FileText, CheckCircle2, AlertCircle, X, Sparkles, Trash2 } from 'lucide-react';
import api from '../../services/api';

export const IngestModal = ({ isOpen, onClose, onIngestSuccess }) => {
  const [file, setFile] = useState(null);
  const [isUploading, setIsUploading] = useState(false);
  const [isSeeding, setIsSeeding] = useState(false);
  const [isClearing, setIsClearing] = useState(false);
  const [message, setMessage] = useState(null);

  if (!isOpen) return null;

  const handleFileUpload = async (e) => {
    e.preventDefault();
    if (!file) return;

    setIsUploading(true);
    setMessage(null);

    const formData = new FormData();
    formData.append('file', file);

    try {
      const res = await api.post('/events/ingest/file', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      setMessage({
        type: 'success',
        text: `Successfully ingested ${res.data.total_ingested} of ${res.data.total_received} events.`,
      });
      setFile(null);
      if (onIngestSuccess) onIngestSuccess();
    } catch (err) {
      console.error(err);
      setMessage({
        type: 'error',
        text: err.response?.data?.detail || 'Failed to ingest file.',
      });
    } finally {
      setIsUploading(false);
    }
  };

  const handleSeedBaseline = async () => {
    setIsSeeding(true);
    setMessage(null);
    try {
      const res = await api.post('/events/seed-sample-data');
      setMessage({
        type: 'success',
        text: `Seeded ${res.data.total_ingested} baseline enterprise and attack events.`,
      });
      if (onIngestSuccess) onIngestSuccess();
    } catch (err) {
      console.error(err);
      setMessage({
        type: 'error',
        text: 'Failed to seed baseline data.',
      });
    } finally {
      setIsSeeding(false);
    }
  };

  const handleClearEvents = async () => {
    if (!window.confirm('Clear all simulated lab events from the database?')) return;
    setIsClearing(true);
    setMessage(null);
    try {
      const res = await api.delete('/events/clear');
      setMessage({
        type: 'success',
        text: res.data.message,
      });
      if (onIngestSuccess) onIngestSuccess();
    } catch (err) {
      console.error(err);
      setMessage({
        type: 'error',
        text: 'Failed to clear simulated events.',
      });
    } finally {
      setIsClearing(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4 z-50">
      <div className="bg-soc-card border border-soc-border rounded-xl w-full max-w-lg p-6 shadow-2xl">
        <div className="flex items-center justify-between pb-4 border-b border-soc-border">
          <div className="flex items-center gap-2">
            <UploadCloud className="w-5 h-5 text-soc-cyan" />
            <h2 className="text-base font-bold text-white">Ingest Security Telemetry</h2>
          </div>
          <button onClick={onClose} className="p-1 text-slate-400 hover:text-white rounded">
            <X className="w-5 h-5" />
          </button>
        </div>

        {message && (
          <div
            className={`mt-4 p-3 rounded-lg flex items-center gap-2 text-xs border ${
              message.type === 'success'
                ? 'bg-soc-emerald/10 border-soc-emerald/30 text-emerald-400'
                : 'bg-soc-red/10 border-soc-red/30 text-red-400'
            }`}
          >
            {message.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 flex-shrink-0" />
            ) : (
              <AlertCircle className="w-4 h-4 flex-shrink-0" />
            )}
            <span>{message.text}</span>
          </div>
        )}

        {/* Option A: One-click Sample Dataset */}
        <div className="mt-5 p-4 rounded-lg bg-soc-bg border border-soc-border">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-xs font-semibold text-white flex items-center gap-1.5">
                <Sparkles className="w-4 h-4 text-soc-cyan" />
                Demonstration Baseline Dataset
              </p>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Instant load of 130+ normal background and suspicious multi-stage lab logs.
              </p>
            </div>
            <button
              onClick={handleSeedBaseline}
              disabled={isSeeding}
              className="bg-soc-cyan/10 hover:bg-soc-cyan/20 text-soc-cyan border border-soc-cyan/30 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors disabled:opacity-50"
            >
              {isSeeding ? 'Seeding...' : 'Load Baseline'}
            </button>
          </div>
        </div>

        {/* Option B: Custom File Upload */}
        <form onSubmit={handleFileUpload} className="mt-5">
          <label className="block text-xs font-medium text-slate-300 mb-2">
            Upload Custom Log File (.json or .csv)
          </label>
          <div className="border-2 border-dashed border-soc-border hover:border-soc-cyan/50 rounded-lg p-5 text-center cursor-pointer transition-colors bg-soc-bg">
            <input
              type="file"
              accept=".json,.csv"
              onChange={(e) => setFile(e.target.files[0])}
              className="hidden"
              id="telemetry-upload"
            />
            <label htmlFor="telemetry-upload" className="cursor-pointer">
              <FileText className="w-8 h-8 text-slate-400 mx-auto mb-2" />
              {file ? (
                <p className="text-xs font-semibold text-soc-cyan font-mono">{file.name}</p>
              ) : (
                <>
                  <p className="text-xs text-slate-300 font-medium">
                    Click to select JSON or CSV telemetry file
                  </p>
                  <p className="text-[10px] text-slate-500 mt-1 font-mono">
                    Supports Windows Security, Sysmon, Linux auth, and NetFlow formats
                  </p>
                </>
              )}
            </label>
          </div>

          <div className="mt-4 flex items-center justify-between">
            <button
              type="button"
              onClick={handleClearEvents}
              disabled={isClearing}
              className="text-xs text-soc-red hover:text-red-400 flex items-center gap-1.5 font-mono px-2 py-1 rounded hover:bg-soc-red/10 transition-colors"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>{isClearing ? 'Clearing...' : 'Clear Lab Telemetry'}</span>
            </button>

            <button
              type="submit"
              disabled={!file || isUploading}
              className="bg-soc-cyan text-slate-950 font-semibold px-4 py-2 rounded-lg text-xs transition-colors disabled:opacity-40"
            >
              {isUploading ? 'Ingesting...' : 'Ingest File'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
