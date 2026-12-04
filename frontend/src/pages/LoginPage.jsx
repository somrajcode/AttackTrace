import React, { useState } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { Shield, Lock, User, AlertCircle, ArrowRight, CheckCircle2, Sun, Moon } from 'lucide-react';
import { AttackTraceLogo } from '../components/common/AttackTraceLogo';

export const LoginPage = () => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  const { login } = useAuth();
  const { theme, toggleTheme, isDark } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();

  const from = location.state?.from?.pathname || '/';

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setIsSubmitting(true);

    try {
      await login(username, password);
      navigate(from, { replace: true });
    } catch (err) {
      console.error('Login error:', err);
      const detail = err.response?.data?.detail || 'Authentication failed. Please check credentials.';
      setError(detail);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleSelectDemoUser = (user, pass) => {
    setUsername(user);
    setPassword(pass);
    setError('');
  };

  return (
    <div className="min-h-screen bg-soc-bg flex flex-col justify-center items-center px-4 relative transition-colors">
      {/* Top Right Theme Toggle */}
      <div className="absolute top-5 right-5 z-20">
        <button
          type="button"
          onClick={toggleTheme}
          title={isDark ? 'Switch to Light Theme' : 'Switch to Dark Theme'}
          className="p-2 rounded-lg bg-soc-card border border-soc-border hover:bg-soc-hover transition-colors flex items-center gap-1.5 text-xs font-mono"
        >
          {isDark ? (
            <>
              <Sun className="w-4 h-4 text-amber-400" />
              <span className="text-[11px] text-slate-300">Light Mode</span>
            </>
          ) : (
            <>
              <Moon className="w-4 h-4 text-soc-cyan" />
              <span className="text-[11px] text-slate-700">Dark Mode</span>
            </>
          )}
        </button>
      </div>

      {/* Background ambient grid pattern */}
      <div className="absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-20 pointer-events-none" />

      <div className="relative w-full max-w-md">
        {/* Card Header & Brand */}
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center mb-4">
            <AttackTraceLogo size={68} />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            AttackTrace
          </h1>
          <p className="text-xs text-slate-400 mt-1 uppercase tracking-widest font-mono">
            Threat Investigation & Response Platform
          </p>
        </div>

        {/* Login Box */}
        <div className="bg-soc-card border border-soc-border rounded-xl p-6 shadow-2xl backdrop-blur-sm">
          <div className="flex items-center justify-between pb-4 mb-4 border-b border-soc-border">
            <h2 className="text-sm font-semibold text-slate-200">Analyst Authentication</h2>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-soc-bg border border-soc-border text-slate-400">
              SEC-AUTH-256
            </span>
          </div>

          {error && (
            <div className="mb-4 p-3 rounded-lg bg-soc-red/10 border border-soc-red/30 flex items-start gap-2.5 text-xs text-red-400">
              <AlertCircle className="w-4 h-4 flex-shrink-0 mt-0.5 text-soc-red" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Analyst Username
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                <input
                  type="text"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="analyst"
                  className="w-full bg-soc-bg border border-soc-border rounded-lg pl-9 pr-3 py-2 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-cyan transition-colors"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Security Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full bg-soc-bg border border-soc-border rounded-lg pl-9 pr-3 py-2 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-soc-cyan transition-colors"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={isSubmitting}
              className="w-full bg-soc-cyan/90 hover:bg-soc-cyan text-slate-950 font-semibold py-2.5 px-4 rounded-lg text-sm flex items-center justify-center gap-2 transition-all shadow-md hover:shadow-soc-cyan/20 disabled:opacity-50"
            >
              {isSubmitting ? (
                <span className="font-mono text-xs">Authenticating...</span>
              ) : (
                <>
                  <span>Sign In to SOC Workbench</span>
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>
          </form>

          {/* Quick Demo Credentials Autofill Chips (Essential for Interview Demonstrations) */}
          <div className="mt-6 pt-5 border-t border-soc-border">
            <p className="text-[11px] font-medium text-slate-400 mb-2 flex items-center justify-between">
              <span>Quick Demo Analyst Roles:</span>
              <span className="text-[10px] text-soc-cyan font-mono">Click to autofill</span>
            </p>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => handleSelectDemoUser('analyst', 'AttackTrace2026!')}
                className="p-2 rounded-lg bg-soc-bg border border-soc-border hover:border-soc-cyan/50 text-left transition-colors text-xs"
              >
                <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3 h-3 text-soc-cyan" />
                  SOC Analyst
                </div>
                <div className="text-[10px] text-slate-500 font-mono mt-0.5">analyst</div>
              </button>

              <button
                type="button"
                onClick={() => handleSelectDemoUser('admin', 'AdminTrace2026!')}
                className="p-2 rounded-lg bg-soc-bg border border-soc-border hover:border-soc-cyan/50 text-left transition-colors text-xs"
              >
                <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3 h-3 text-soc-amber" />
                  Admin
                </div>
                <div className="text-[10px] text-slate-500 font-mono mt-0.5">admin</div>
              </button>
            </div>
          </div>
        </div>

        {/* Disclaimer / Notice */}
        <p className="text-center text-[11px] text-slate-500 mt-6 font-mono">
          AttackTrace Identity-to-Endpoint Security Platform &bull; Lab Simulation Mode
        </p>
      </div>
    </div>
  );
};
