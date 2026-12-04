import React from 'react';

/**
 * Custom Bespoke AttackTrace Brand Mark
 * Combines an angled Cyber-Shield with a dual-node "Identity-to-Endpoint"
 * threat vector trace line, forming a fused stylized "AT" monogram.
 */
export const AttackTraceLogo = ({ size = 36, className = '', showGlow = true }) => {
  return (
    <div
      className={`relative inline-flex items-center justify-center flex-shrink-0 ${className}`}
      style={{ width: size, height: size }}
    >
      {showGlow && (
        <div
          className="absolute inset-0 bg-soc-cyan/25 rounded-xl blur-md -z-10 pointer-events-none"
          aria-hidden="true"
        />
      )}
      <svg
        width={size}
        height={size}
        viewBox="0 0 64 64"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="w-full h-full transition-transform hover:scale-105"
      >
        <defs>
          <linearGradient id="at-shield-border" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#38BDF8" />
            <stop offset="50%" stopColor="#0284C7" />
            <stop offset="100%" stopColor="#0369A1" />
          </linearGradient>
          <linearGradient id="at-shield-bg" x1="32" y1="4" x2="32" y2="60" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#1E293B" stopOpacity="0.9" />
            <stop offset="100%" stopColor="#0B0F19" stopOpacity="0.95" />
          </linearGradient>
          <linearGradient id="at-trace-line" x1="16" y1="18" x2="48" y2="46" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#38BDF8" />
            <stop offset="45%" stopColor="#67E8F9" />
            <stop offset="70%" stopColor="#F59E0B" />
            <stop offset="100%" stopColor="#EF4444" />
          </linearGradient>
          <filter id="at-glow" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="2" result="blur" />
            <feComposite in="SourceGraphic" in2="blur" operator="over" />
          </filter>
        </defs>

        {/* Outer Cyber-Hex Shield */}
        <polygon
          points="32,4 56,15 56,38 32,58 8,38 8,15"
          fill="url(#at-shield-bg)"
          stroke="url(#at-shield-border)"
          strokeWidth="2.5"
          strokeLinejoin="round"
        />

        {/* Inner Tactical Target Reticle Rings */}
        <polygon
          points="32,11 49,20 49,36 32,50 15,36 15,20"
          fill="none"
          stroke="#334155"
          strokeWidth="1"
          strokeDasharray="2 3"
          strokeLinejoin="round"
        />

        {/* Signature Threat Trace Vector (Identity -> Pipeline -> Endpoint Target) */}
        {/* Node 1: Identity Pivot (Top Left) */}
        <circle cx="23" cy="23" r="3.5" fill="#38BDF8" filter="url(#at-glow)" />
        <circle cx="23" cy="23" r="1.5" fill="#FFFFFF" />

        {/* Threat Trajectory Vector Line (Traversing Central Bridge) */}
        <path
          d="M 23 23 L 32 32 L 32 38 L 41 41"
          stroke="url(#at-trace-line)"
          strokeWidth="2.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          filter="url(#at-glow)"
        />

        {/* Stylized 'A' Apex Chevron */}
        <path
          d="M 24 37 L 32 19 L 40 37"
          stroke="#38BDF8"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
          opacity="0.85"
        />
        {/* Crossbar forming 'A' and Directional Reticle */}
        <line
          x1="26.5"
          y1="31"
          x2="37.5"
          y2="31"
          stroke="#67E8F9"
          strokeWidth="1.75"
          strokeLinecap="round"
        />

        {/* Node 2: Compromised Endpoint Target Pulse (Bottom Right) */}
        <circle cx="41" cy="41" r="4.5" fill="#EF4444" fillOpacity="0.25" />
        <circle cx="41" cy="41" r="3" fill="#EF4444" filter="url(#at-glow)" />
        <circle cx="41" cy="41" r="1.25" fill="#FFFFFF" />
      </svg>
    </div>
  );
};
