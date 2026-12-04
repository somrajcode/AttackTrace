import React, { useState, useEffect } from 'react';
import { useAuth } from '../../context/AuthContext';
import { useTheme } from '../../context/ThemeContext';
import { LogOut, User as UserIcon, Activity, Clock, Sun, Moon } from 'lucide-react';

export const TopNavbar = () => {
  const { user, logout } = useAuth();
  const { toggleTheme, isDark } = useTheme();
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    const timer = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  const utcTime = now.toISOString().slice(11, 19) + ' UTC';
  const localTime = now.toLocaleTimeString([], { hour12: false });

  return (
    <header className="h-16 bg-soc-card border-b border-soc-border flex items-center justify-between px-6 z-10 transition-colors">
      {/* Left: Live Telemetry & Clock */}
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2 px-3 py-1 bg-soc-bg border border-soc-border rounded-full text-xs">
          <Activity className="w-3.5 h-3.5 text-soc-emerald animate-pulse" />
          <span className="font-mono text-xs opacity-90">Telemetry: Live</span>
        </div>

        <div
          className="flex items-center gap-2 px-3 py-1 bg-soc-bg border border-soc-border rounded-full text-xs font-mono"
          title="Live Local & UTC System Clock"
        >
          <Clock className="w-3.5 h-3.5 text-soc-cyan" />
          <span className="font-semibold">{localTime}</span>
          <span className="text-slate-500">|</span>
          <span className="text-slate-400 text-[11px]">{utcTime}</span>
        </div>
      </div>

      {/* Right: Theme Toggle, Analyst profile and actions */}
      <div className="flex items-center gap-3 sm:gap-4">
        {/* Light / Dark Mode Toggle Button */}
        <button
          onClick={toggleTheme}
          title={isDark ? 'Switch to Light Theme' : 'Switch to Dark Theme'}
          className="p-2 text-slate-400 hover:text-white dark:hover:text-amber-300 rounded-lg hover:bg-soc-hover border border-soc-border transition-colors flex items-center gap-1.5 text-xs font-mono"
        >
          {isDark ? (
            <>
              <Sun className="w-4 h-4 text-amber-400" />
              <span className="hidden md:inline text-[11px]">Light</span>
            </>
          ) : (
            <>
              <Moon className="w-4 h-4 text-soc-cyan" />
              <span className="hidden md:inline text-[11px]">Dark</span>
            </>
          )}
        </button>

        <div className="flex items-center gap-2.5 text-sm pl-2 border-l border-soc-border">
          <div className="w-8 h-8 rounded-full bg-soc-hover border border-soc-border flex items-center justify-center">
            <UserIcon className="w-4 h-4 text-soc-cyan" />
          </div>
          <div className="text-left">
            <p className="text-xs font-semibold">
              {user?.full_name || user?.username || 'SOC Analyst'}
            </p>
            <p className="text-[10px] font-mono uppercase text-soc-cyan">
              {user?.role === 'admin' ? 'Administrator' : 'SOC Analyst'}
            </p>
          </div>
        </div>

        <button
          onClick={logout}
          title="Sign out of analyst workbench"
          className="p-2 text-slate-400 hover:text-soc-red hover:bg-soc-hover rounded-lg transition-colors border border-transparent hover:border-soc-border"
        >
          <LogOut className="w-4 h-4" />
        </button>
      </div>
    </header>
  );
};
