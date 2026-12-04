import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  LayoutDashboard,
  Database,
  BellRing,
  AlertOctagon,
  GitCommit,
  ShieldAlert,
  Kanban,
  Radar,
  Grid3X3,
  PlaySquare,
  Terminal,
  FileText,
  Settings,
} from 'lucide-react';
import { AttackTraceLogo } from '../common/AttackTraceLogo';

const navItems = [
  { path: '/', label: 'Overview', icon: LayoutDashboard },
  { path: '/events', label: 'Security Events', icon: Database },
  { path: '/alerts', label: 'Alerts', icon: BellRing },
  { path: '/incidents', label: 'Incidents', icon: AlertOctagon },
  { path: '/timeline', label: 'Attack Timeline', icon: GitCommit },
  { path: '/jira', label: 'Jira Dashboard', icon: Kanban },
  { path: '/response', label: 'Response Center', icon: ShieldAlert },
  { path: '/threat-intel', label: 'Threat Intel', icon: Radar },
  { path: '/mitre', label: 'MITRE ATT&CK', icon: Grid3X3 },
  { path: '/replay', label: 'SOC Replay Lab', icon: PlaySquare },
  { path: '/kql', label: 'KQL Library', icon: Terminal },
  { path: '/reports', label: 'Reports', icon: FileText },
  { path: '/settings', label: 'Settings', icon: Settings },
];

export const Sidebar = () => {
  return (
    <aside className="w-64 bg-soc-card border-r border-soc-border flex flex-col flex-shrink-0 min-h-screen">
      {/* Brand Header */}
      <div className="h-16 flex items-center px-5 border-b border-soc-border gap-3">
        <AttackTraceLogo size={36} />
        <div>
          <h1 className="font-bold text-base tracking-wide text-white flex items-center gap-1.5">
            AttackTrace
          </h1>
          <p className="text-[10px] text-slate-400 uppercase tracking-widest font-mono">
            Threat Platform
          </p>
        </div>
      </div>

      {/* Navigation Links */}
      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        <div className="text-[11px] font-semibold text-slate-500 uppercase px-3 pb-2 tracking-wider">
          Operations
        </div>
        {navItems.slice(0, 7).map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.path}
              to={item.path}
              end={item.path === '/'}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-soc-cyan/10 text-soc-cyan border border-soc-cyan/30 font-semibold'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-soc-hover'
                }`
              }
            >
              <Icon className="w-4 h-4 flex-shrink-0" />
              <span>{item.label}</span>
            </NavLink>
          );
        })}

        <div className="text-[11px] font-semibold text-slate-500 uppercase px-3 pt-4 pb-2 tracking-wider">
          Intelligence & Tools
        </div>
        {navItems.slice(7).map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.path}
              to={item.path}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-soc-cyan/10 text-soc-cyan border border-soc-cyan/30 font-semibold'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-soc-hover'
                }`
              }
            >
              <Icon className="w-4 h-4 flex-shrink-0" />
              <span>{item.label}</span>
            </NavLink>
          );
        })}
      </nav>

      {/* Footer System Status */}
      <div className="p-3 border-t border-soc-border bg-soc-bg/40">
        <div className="flex items-center justify-between text-xs text-slate-400">
          <span className="flex items-center gap-1.5 font-mono">
            <span className="w-2 h-2 rounded-full bg-soc-emerald animate-pulse" />
            Engine Online
          </span>
          <span className="font-mono text-[10px] text-slate-500">v1.0.0</span>
        </div>
      </div>
    </aside>
  );
};
