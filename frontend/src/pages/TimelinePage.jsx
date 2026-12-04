import React, { useState, useEffect } from 'react';
import { GitCommit, AlertOctagon, RefreshCw } from 'lucide-react';
import api from '../services/api';
import { AttackStoryTimeline } from '../components/timeline/AttackStoryTimeline';
import { EventDetailDrawer } from '../components/events/EventDetailDrawer';

export const TimelinePage = () => {
  const [incidents, setIncidents] = useState([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState(null);
  const [timelineNodes, setTimelineNodes] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedEvent, setSelectedEvent] = useState(null);

  useEffect(() => {
    api.get('/incidents')
      .then((res) => {
        setIncidents(res.data.items);
        if (res.data.items.length > 0) {
          setSelectedIncidentId(res.data.items[0].id);
        }
      })
      .catch((err) => console.error(err))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (!selectedIncidentId) return;
    setLoading(true);
    api.get(`/incidents/${selectedIncidentId}/timeline`)
      .then((res) => {
        setTimelineNodes(res.data);
      })
      .catch((err) => console.error(err))
      .finally(() => setLoading(false));
  }, [selectedIncidentId]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <GitCommit className="w-5 h-5 text-soc-cyan" />
            Attack Story Reconstruction
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Chronological multi-stage sequence linking identity compromise, execution, and credential dumping
          </p>
        </div>

        {incidents.length > 0 && (
          <div className="flex items-center gap-2 text-xs">
            <span className="text-slate-400">Select Incident:</span>
            <select
              value={selectedIncidentId || ''}
              onChange={(e) => setSelectedIncidentId(Number(e.target.value))}
              className="bg-soc-card border border-soc-border rounded-lg px-3 py-1.5 text-slate-200 font-mono font-semibold focus:outline-none focus:border-soc-cyan"
            >
              {incidents.map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.incident_code} — {inc.primary_user || inc.primary_host} ({inc.severity})
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {loading ? (
        <div className="py-20 text-center text-slate-400 font-mono text-xs">
          Reconstructing attack chronology and identifying telemetry gaps...
        </div>
      ) : (
        <div className="bg-soc-card border border-soc-border rounded-xl p-6 shadow-lg">
          <AttackStoryTimeline
            nodes={timelineNodes}
            onSelectEvent={async (evt) => {
              const res = await api.get(`/events/${evt.id}`);
              setSelectedEvent(res.data);
            }}
          />
        </div>
      )}

      {/* Event Details Drawer */}
      <EventDetailDrawer event={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </div>
  );
};
