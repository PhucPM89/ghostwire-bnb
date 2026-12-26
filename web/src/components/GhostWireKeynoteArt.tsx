'use client';

export function GhostWireKeynoteArt() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 1200 540"
      className="pointer-events-none absolute inset-0 h-full w-full opacity-55"
      fill="none"
    >
      <defs>
        <radialGradient id="gw-emerald-glow" cx="74%" cy="32%" r="48%">
          <stop offset="0%" stopColor="#059669" stopOpacity="0.30" />
          <stop offset="50%" stopColor="#10b981" stopOpacity="0.08" />
          <stop offset="100%" stopColor="#080708" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="gw-circuit-a" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="#10b981" stopOpacity="0.1" />
          <stop offset="50%" stopColor="#34d399" stopOpacity="0.75" />
          <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.85" />
        </linearGradient>
        <linearGradient id="gw-circuit-b" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.1" />
          <stop offset="50%" stopColor="#10b981" stopOpacity="0.7" />
          <stop offset="100%" stopColor="#a7f3d0" stopOpacity="0.85" />
        </linearGradient>
      </defs>
      <rect width="1200" height="540" fill="url(#gw-emerald-glow)" />
      {/* Dual-Exit Disjoint 5-Hop Nym Sphinx Paths (Process A != Process B) */}
      <path d="M520 140 C660 110, 760 165, 900 130 T 1120 150" stroke="url(#gw-circuit-a)" strokeWidth="1.8" />
      <path d="M520 290 C670 330, 770 250, 910 295 T 1120 270" stroke="url(#gw-circuit-b)" strokeWidth="1.8" strokeDasharray="6 5" />
      {/* 3 Mix Layer Nodes per circuit */}
      {[
        { x: 640, y: 132 },
        { x: 780, y: 146 },
        { x: 930, y: 132 },
        { x: 640, y: 306 },
        { x: 780, y: 274 },
        { x: 930, y: 294 },
      ].map((pt, i) => (
        <g key={i}>
          <circle cx={pt.x} cy={pt.y} r="5" fill="#10b981" />
          <circle cx={pt.x} cy={pt.y} r="13" stroke="#34d399" strokeOpacity="0.35" strokeWidth="1" />
        </g>
      ))}
      <line x1="500" y1="215" x2="1140" y2="215" stroke="#10b981" strokeOpacity="0.15" strokeDasharray="3 8" />
    </svg>
  );
}
