import React from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { Layout } from './components/layout/Layout';
import { ProtectedRoute } from './components/common/ProtectedRoute';
import { LoginPage } from './pages/LoginPage';
import { DashboardPage } from './pages/DashboardPage';
import { EventsPage } from './pages/EventsPage';
import { AlertsPage } from './pages/AlertsPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { IncidentDetailPage } from './pages/IncidentDetailPage';
import { TimelinePage } from './pages/TimelinePage';
import { ResponsePage } from './pages/ResponsePage';
import { MitrePage } from './pages/MitrePage';
import { ReplayLabPage } from './pages/ReplayLabPage';
import { KqlLibraryPage } from './pages/KqlLibraryPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { JiraDashboardPage } from './pages/JiraDashboardPage';
import { ThreatIntelPage } from './pages/ThreatIntelPage';

function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />

      {/* Protected SOC Analyst Routes */}
      <Route
        path="/"
        element={
          <ProtectedRoute>
            <Layout />
          </ProtectedRoute>
        }
      >
        <Route index element={<DashboardPage />} />
        <Route path="events" element={<EventsPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="incidents" element={<IncidentsPage />} />
        <Route path="incidents/:id" element={<IncidentDetailPage />} />
        <Route path="timeline" element={<TimelinePage />} />
        <Route path="jira" element={<JiraDashboardPage />} />
        <Route path="threat-intel" element={<ThreatIntelPage />} />
        <Route path="response" element={<ResponsePage />} />
        <Route path="mitre" element={<MitrePage />} />
        <Route path="replay" element={<ReplayLabPage />} />
        <Route path="kql" element={<KqlLibraryPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="settings" element={<SettingsPage />} />
      </Route>

      {/* Catch-all redirect */}
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export default App;
