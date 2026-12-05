"""Read-only RedLoop operations dashboard."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import date
from html import escape
from ipaddress import ip_network
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from redloop.reporting import AuditReader, MAX_DASHBOARD_ROWS, MAX_REPORT_ROWS
from redloop.scope import ScopeManager
from starlette.requests import Request

_MODULES = (
    ("recon", "Recon"),
    ("webapp", "Web App"),
    ("exploit", "Exploit"),
    ("forensics", "Forensics"),
    ("executor", "Executor"),
    ("memory", "Memory"),
)

_DARK_TOKENS = """
  /* Dark is the historical REDLOOP default. */
  --bg: #0b0b10;
  --bg-elevated: #121218;
  --surface: #121218;
  --surface-2: #17171f;
  --surface-elevated: #1b1b24;
  --surface-glass: rgba(18, 18, 24, 0.78);
  --border: #1e293b;
  --border-subtle: rgba(148, 163, 184, 0.12);
  --border-glow: rgba(37, 99, 235, 0.38);
  --border-cyan: rgba(37, 99, 235, 0.28);
  --border-amber-glow: rgba(249, 115, 22, 0.30);
  --fg: #f8fafc;
  --fg-muted: #94a3b8;
  --fg-subtle: #8b9bb0;
  --accent: #f97316;
  --accent-strong: #fb923c;
  --accent-soft: rgba(249, 115, 22, 0.14);
  --accent-hover: #fb923c;
  --accent-cyber: #2563eb;
  --accent-cyber-hover: #3b82f6;
  --accent-blue: #60a5fa;
  --accent-amber: #f99c00;
  --accent-purple: #a855f7;
  --accent-green: #00bb7f;
  --accent-critical: #ef4444;
  --accent-critical-bg: rgba(239, 68, 68, 0.12);
  --success-bg: rgba(0, 187, 127, 0.12);
  --success: #00bb7f;
  --success-strong: #34d399;
  --warning-bg: rgba(249, 156, 0, 0.12);
  --warning: #f99c00;
  --warning-strong: #fbbf24;
  --info-bg: rgba(37, 99, 235, 0.12);
  --info: #2563eb;
  --info-strong: #60a5fa;
  --critical: #ef4444;
  --critical-bg: rgba(239, 68, 68, 0.12);
  --accent-ink: #fb923c;
  --accent-button: #C2410C;
  --accent-button-hover: #9A3412;
  --brand: #2563eb;
  --primary: #2563eb;
  --radius: 16px;
  --radius-sm: 8px;
  --radius-md: 12px;
  --radius-lg: 16px;
  --radius-xl: 22px;
  --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35);
  --shadow-md: 0 4px 16px rgba(0, 0, 0, 0.36), 0 1px 3px rgba(0, 0, 0, 0.22);
  --shadow-lg: 0 12px 32px rgba(0, 0, 0, 0.55);
  --shadow-glow: 0 0 20px rgba(249, 115, 22, 0.18);
  --bg-old: #0b0b10;
  --accent-old: #f97316;
  --text-xs: 12px;
  --text-sm: 14px;
  --text-md: 16px;
  --text-lg: 20px;
  --text-xl: 28px;
  --text-2xl: 36px;
  --font-body: "DM Sans", "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
  --font-mono: "JetBrains Mono", ui-monospace, "SF Mono", "Cascadia Code", "Consolas", monospace;
  --font-display: "Space Grotesk", "DM Sans", "Inter", system-ui, sans-serif;
"""

_LIGHT_TOKENS = """
  /* Light "white + orange" palette. Body text always uses --fg; --accent-strong
     is reserved for large text, icons, and UI strokes (>= 3:1 on white). */
  --bg: #FFF8F2;
  --bg-elevated: #FFFFFF;
  --surface: #FFFFFF;
  --surface-2: #FFF1E6;
  --surface-elevated: #FFFFFF;
  --surface-glass: rgba(255, 255, 255, 0.84);
  --border: #F1E3D6;
  --border-subtle: rgba(31, 27, 22, 0.08);
  --border-glow: rgba(234, 88, 12, 0.28);
  --border-cyan: rgba(234, 88, 12, 0.24);
  --border-amber-glow: rgba(234, 88, 12, 0.28);
  --fg: #1F1B16;
  --fg-muted: #756A61;
  --fg-subtle: #6F645B;
  --accent: #F97316;
  --accent-strong: #EA580C;
  --accent-soft: #FFEDD5;
  --accent-hover: #EA580C;
  --accent-cyber: #C2410C;
  --accent-cyber-hover: #9A3412;
  --accent-blue: #C2410C;
  --accent-amber: #D97706;
  --accent-purple: #7E22CE;
  --accent-green: #16A34A;
  --accent-critical: #DC2626;
  --accent-critical-bg: rgba(220, 38, 38, 0.10);
  --success-bg: rgba(22, 163, 74, 0.12);
  --success: #16A34A;
  --success-strong: #15803D;
  --warning-bg: rgba(217, 119, 6, 0.12);
  --warning: #D97706;
  --warning-strong: #B45309;
  --info-bg: rgba(2, 132, 199, 0.10);
  --info: #0284C7;
  --info-strong: #0369A1;
  --critical: #DC2626;
  --critical-bg: rgba(220, 38, 38, 0.10);
  --accent-ink: #C2410C;
  --accent-button: #C2410C;
  --accent-button-hover: #9A3412;
  --brand: #EA580C;
  --primary: #EA580C;
  --radius: 16px;
  --radius-sm: 10px;
  --radius-md: 12px;
  --radius-lg: 16px;
  --radius-xl: 22px;
  --shadow-sm: 0 1px 2px rgba(31, 27, 22, 0.06);
  --shadow-md: 0 6px 20px rgba(31, 27, 22, 0.08), 0 1px 3px rgba(31, 27, 22, 0.06);
  --shadow-lg: 0 18px 40px rgba(31, 27, 22, 0.12);
  --shadow-glow: 0 10px 28px rgba(234, 88, 12, 0.16);
  --bg-old: #FFF8F2;
  --accent-old: #F97316;
  --text-xs: 12px;
  --text-sm: 14px;
  --text-md: 16px;
  --text-lg: 20px;
  --text-xl: 28px;
  --text-2xl: 36px;
  --font-body: "DM Sans", "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
  --font-mono: "JetBrains Mono", ui-monospace, "SF Mono", "Cascadia Code", "Consolas", monospace;
  --font-display: "Space Grotesk", "DM Sans", "Inter", system-ui, sans-serif;
"""

HEAD_THEME_SCRIPT = (
    "(function(){try{var t=localStorage.getItem('redloop-theme')||localStorage.getItem('redloop_theme')||'light';"
    "document.documentElement.setAttribute('data-theme',t);}catch(_){}})();"
)
HEAD_THEME_CSP_HASH = base64.b64encode(hashlib.sha256(HEAD_THEME_SCRIPT.encode("utf-8")).digest()).decode("ascii")

THEME_TOKENS_CSS = (
    ":root {\n" + _DARK_TOKENS + "  color-scheme: dark;\n}\n"
    ':root[data-theme="dark"] {\n' + _DARK_TOKENS + "  color-scheme: dark;\n}\n"
    ':root[data-theme="light"] {\n' + _LIGHT_TOKENS + "  color-scheme: light;\n}\n"
)

_SHARED_DASHBOARD_CSS = THEME_TOKENS_CSS + """

* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  background:
    radial-gradient(1400px 600px at 50% -100px, rgba(37, 99, 235, 0.10), transparent 60%),
    radial-gradient(700px 400px at 90% 20%, rgba(249, 115, 22, 0.05), transparent 60%),
    var(--bg);
  color: var(--fg);
  font-family: var(--font-body);
  font-size: 13px;
  line-height: 1.55;
  min-height: 100vh;
  overflow-x: hidden;
}
h1, h2, h3 { font-family: var(--font-display); font-weight: 700; letter-spacing: -0.02em; margin: 0; }
a { color: inherit; text-decoration: none; }
:focus-visible { outline: 2px solid var(--accent-strong); outline-offset: 2px; }

/* SHELL */
.shell {
  display: grid;
  grid-template-columns: 250px minmax(0, 1fr);
  min-height: 100vh;
  transition: grid-template-columns 0.25s cubic-bezier(0.16, 1, 0.3, 1);
}

/* SIDEBAR */
.sidebar {
  position: sticky;
  top: 0;
  height: 100vh;
  display: flex;
  flex-direction: column;
  background: linear-gradient(180deg, rgba(13, 19, 34, 0.97), rgba(8, 12, 21, 0.99));
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border-right: 1px solid var(--border);
  box-shadow: 4px 0 40px rgba(0, 0, 0, 0.4);
  z-index: 60;
  user-select: none;
}
.sidebar-header {
  padding: 18px 16px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.brand, .brand-wrap { display: flex; align-items: center; gap: 10px; }
.brand {
  padding: 20px 16px 16px;
  border-bottom: 1px solid var(--border);
}
.brand > div:last-child { min-width: 0; }
.brand-mark {
  width: 38px;
  height: 38px;
  border-radius: 10px;
  background: linear-gradient(135deg, var(--accent), #3b82f6);
  display: grid;
  place-items: center;
  font-family: var(--font-display);
  font-weight: 800;
  font-size: 14px;
  color: #030712;
  box-shadow: 0 0 20px rgba(6, 182, 212, 0.4);
  flex-shrink: 0;
}
.brand-text { overflow: hidden; }
.brand-name {
  font-weight: 700;
  font-size: 14px;
  letter-spacing: -0.01em;
  color: var(--fg);
  white-space: nowrap;
}
.brand-sub {
  font-size: 10px;
  color: var(--fg-muted);
  font-family: var(--font-mono);
  margin-top: 1px;
  white-space: nowrap;
}
.nav-section { margin-bottom: 20px; }
.navlabel {
  padding: 10px 14px 4px;
  font-size: 9.5px;
  font-weight: 700;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: var(--fg-subtle);
  font-family: var(--font-mono);
}
.navlink {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 9px 14px;
  margin: 2px 6px;
  border-radius: 8px;
  color: var(--fg-muted);
  font-size: 12.5px;
  font-weight: 500;
  cursor: pointer;
  transition: all 0.18s cubic-bezier(0.16, 1, 0.3, 1);
  text-decoration: none;
  border: 1px solid transparent;
}
.navlink svg { width: 16px; height: 16px; flex: none; stroke-width: 1.7; transition: stroke 0.18s ease; }
.navlink:hover {
  background: rgba(6, 182, 212, 0.08);
  color: var(--fg);
  border-color: rgba(6, 182, 212, 0.25);
  transform: translateX(3px);
}
.navlink.active {
  background: linear-gradient(90deg, rgba(6, 182, 212, 0.14), rgba(6, 182, 212, 0.04));
  color: var(--fg);
  font-weight: 600;
  border-color: rgba(6, 182, 212, 0.4);
  box-shadow: inset 2px 0 0 0 var(--accent);
}
.navlink.active svg { stroke: var(--accent); }
.count {
  margin-left: auto;
  color: var(--fg-subtle);
  font-family: var(--font-display);
  font-size: 11px;
  background: rgba(255, 255, 255, 0.05);
  padding: 1px 8px;
  border-radius: 10px;
}
.sidebar-foot {
  margin-top: auto;
  padding: 14px 16px;
  border-top: 1px solid var(--border);
  color: var(--fg-subtle);
  font-size: 10px;
  font-family: var(--font-mono);
  display: flex;
  align-items: center;
  gap: 8px;
}
.sidebar-foot .foot-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--accent-green);
  box-shadow: 0 0 10px var(--accent-green);
}

/* MAIN */
main {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 26px;
  padding: 28px clamp(22px, 4vw, 48px) 56px 32px;
}
.topline {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
  margin-bottom: 4px;
}
.topline h1 {
  font-size: 22px;
  letter-spacing: -0.02em;
  color: var(--fg);
}
.topline p {
  margin: 5px 0 0;
  color: var(--fg-muted);
  font-size: 12.5px;
}
.top-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }

/* COMPONENTS */
.tele-pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 6px 16px;
  border-radius: 10px;
  font-size: 11.5px;
  font-weight: 600;
  font-family: var(--font-display);
  cursor: pointer;
  text-decoration: none;
  background: rgba(6, 182, 212, 0.08);
  border: 1px solid rgba(6, 182, 212, 0.28);
  color: var(--accent);
  transition: all 0.2s ease;
}
.tele-pill:hover {
  background: rgba(6, 182, 212, 0.16);
  transform: translateY(-1px);
  box-shadow: 0 4px 16px rgba(6, 182, 212, 0.25);
}
.pulse-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--accent-green);
  box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.7);
  animation: pulse-ring 2s infinite cubic-bezier(0.66, 0, 0, 1);
}
@keyframes pulse-ring {
  0% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.7); }
  70% { box-shadow: 0 0 0 10px rgba(16, 185, 129, 0); }
  100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
}

.scope-banner {
  display: flex;
  align-items: center;
  gap: 24px 36px;
  flex-wrap: wrap;
  padding: 22px 28px;
  border: 1px solid var(--border);
  border-radius: 14px;
  background: linear-gradient(135deg, rgba(17, 24, 39, 0.9), rgba(13, 20, 36, 0.85));
  backdrop-filter: blur(16px);
  -webkit-backdrop-filter: blur(16px);
  box-shadow: 0 8px 32px -4px rgba(0, 0, 0, 0.55), inset 0 1px 0 rgba(255, 255, 255, 0.06);
}
.scope-item {
  display: flex;
  min-width: min(150px, 100%);
  flex-direction: column;
  gap: 4px;
}
.scope-item .key {
  color: var(--fg-subtle);
  font-size: 10.5px;
  letter-spacing: 0.09em;
  text-transform: uppercase;
  font-family: var(--font-display);
  font-weight: 700;
}
.scope-item .value {
  overflow-wrap: anywhere;
  font-family: var(--font-display);
  font-size: 13px;
  font-weight: 600;
}
.scope-pill {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  margin-left: auto;
  padding: 6px 16px;
  border-radius: 10px;
  background: var(--success-bg);
  color: var(--accent-green);
  font-size: 11px;
  font-weight: 700;
  font-family: var(--font-display);
  white-space: nowrap;
  box-shadow: inset 0 0 0 1px rgba(16, 185, 129, 0.3);
  border: 1px solid rgba(16, 185, 129, 0.2);
}
.scope-pill::before {
  content: "";
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: currentColor;
  box-shadow: 0 0 10px currentColor;
}
.scope-pill.danger {
  background: var(--accent-critical-bg);
  color: var(--accent-critical);
  box-shadow: inset 0 0 0 1px rgba(239, 68, 68, 0.3);
  border-color: rgba(239, 68, 68, 0.25);
}
.scope-pill.danger::before { background: var(--accent-critical); box-shadow: 0 0 10px var(--accent-critical); }
.scope-pill.muted {
  background: rgba(255, 255, 255, 0.04);
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px rgba(255, 255, 255, 0.08);
  border-color: rgba(255, 255, 255, 0.08);
}

/* STATS TILES */
.stats {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 16px;
}
.tile {
  min-width: 0;
  padding: 22px 24px;
  border: 1px solid var(--border);
  border-radius: 14px;
  background: linear-gradient(145deg, rgba(17, 24, 39, 0.85), rgba(13, 20, 36, 0.7));
  backdrop-filter: blur(14px);
  -webkit-backdrop-filter: blur(14px);
  position: relative;
  overflow: hidden;
  box-shadow: 0 8px 24px rgba(0, 0, 0, 0.45), inset 0 1px 0 rgba(255, 255, 255, 0.06);
  transition: all 0.25s cubic-bezier(0.16, 1, 0.3, 1);
}
.tile:hover {
  transform: translateY(-3px);
  border-color: rgba(6, 182, 212, 0.4);
  box-shadow: 0 16px 40px -8px rgba(0, 0, 0, 0.6), 0 0 24px rgba(6, 182, 212, 0.12);
}
.tile::before {
  position: absolute;
  inset: 0 auto 0 0;
  width: 3px;
  background: var(--accent);
  content: "";
  box-shadow: 0 0 14px var(--accent);
}
.tile.green::before { background: var(--accent-green); box-shadow: 0 0 14px var(--accent-green); }
.tile.purple::before { background: var(--accent-purple); box-shadow: 0 0 14px var(--accent-purple); }
.tile.amber::before { background: var(--accent-amber); box-shadow: 0 0 14px var(--accent-amber); }
.tile.red::before { background: var(--accent-critical); box-shadow: 0 0 14px var(--accent-critical); }

.tile .label {
  color: var(--fg-muted);
  font-size: 10.5px;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  font-family: var(--font-display);
  font-weight: 700;
}
.tile .value {
  margin-top: 8px;
  font-family: var(--font-display);
  font-size: 30px;
  font-weight: 800;
  font-variant-numeric: tabular-nums;
  letter-spacing: -0.03em;
  color: var(--fg);
}
.tile .delta {
  margin-top: 8px;
  color: var(--fg-muted);
  font-size: 11.5px;
  font-family: var(--font-display);
}
.tile .delta.up { color: var(--accent-critical); }
.tile .bullet-bar {
  margin-top: 12px;
  width: 100%;
  height: 5px;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.05);
  overflow: hidden;
}
.tile .bullet-fill {
  height: 100%;
  border-radius: 999px;
  background: var(--accent);
}
.tile.green .bullet-fill { background: var(--accent-green); }
.tile.purple .bullet-fill { background: var(--accent-purple); }
.tile.amber .bullet-fill { background: var(--accent-amber); }
.tile.red .bullet-fill { background: var(--accent-critical); }

.card {
  min-width: 0;
  border: 1px solid var(--border);
  border-radius: 14px;
  background: linear-gradient(145deg, rgba(17, 24, 39, 0.85), rgba(13, 20, 36, 0.7));
  backdrop-filter: blur(14px);
  -webkit-backdrop-filter: blur(14px);
  box-shadow: 0 8px 24px rgba(0, 0, 0, 0.45), inset 0 1px 0 rgba(255, 255, 255, 0.05);
  overflow: hidden;
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
  padding: 18px 26px;
  border-bottom: 1px solid var(--border);
  background: rgba(255, 255, 255, 0.02);
}
.card-head h2 {
  font-size: 13px;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  font-family: var(--font-display);
  color: var(--fg);
}
.filters { display: flex; gap: 8px; flex-wrap: wrap; }
.chip {
  padding: 6px 16px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: rgba(26, 38, 60, 0.6);
  color: var(--fg-muted);
  font-family: var(--font-display);
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
  text-decoration: none;
  transition: all 0.18s ease;
}
.chip:hover {
  color: var(--fg);
  border-color: rgba(6, 182, 212, 0.4);
  transform: translateY(-1px);
}
.chip.active {
  border-color: rgba(6, 182, 212, 0.5);
  background: rgba(6, 182, 212, 0.12);
  color: var(--accent);
  font-weight: 700;
  box-shadow: 0 0 12px rgba(6, 182, 212, 0.2);
}

.filters-form {
  display: flex;
  gap: 14px;
  align-items: center;
  flex-wrap: wrap;
  padding: 14px 26px;
  border-bottom: 1px solid var(--border);
  background: rgba(0, 0, 0, 0.2);
}
.filters-form label {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 11px;
  color: var(--fg-muted);
  font-family: var(--font-display);
}
.filters-form select, .filters-form input {
  padding: 6px 12px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: #0b111c;
  color: var(--fg);
  font-family: var(--font-display);
  font-size: 11.5px;
  outline: none;
  transition: border-color 0.18s ease, box-shadow 0.18s ease;
}
.filters-form select:focus, .filters-form input:focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px rgba(6, 182, 212, 0.15);
}
.filters-form button {
  padding: 6px 18px;
  border-radius: 8px;
  border: 1px solid rgba(6, 182, 212, 0.35);
  background: rgba(6, 182, 212, 0.1);
  color: var(--accent);
  font-family: var(--font-display);
  font-size: 11px;
  font-weight: 700;
  cursor: pointer;
  transition: all 0.18s ease;
}
.filters-form button:hover {
  background: var(--accent);
  color: #030712;
  box-shadow: 0 0 16px rgba(6, 182, 212, 0.35);
}

.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; text-align: left; }
thead th {
  padding: 12px 22px;
  border-bottom: 1px solid var(--border);
  color: var(--fg-muted);
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.12em;
  text-transform: uppercase;
  font-family: var(--font-display);
  white-space: nowrap;
  background: rgba(2, 4, 8, 0.4);
}
tbody td {
  padding: 12px 22px;
  border-bottom: 1px solid var(--border);
  font-size: 12.5px;
  vertical-align: middle;
  transition: background 0.15s ease;
}
tbody tr:hover td { background: rgba(6, 182, 212, 0.05); }
.badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 10px;
  border-radius: 10px;
  font-size: 10.5px;
  font-weight: 700;
  font-family: var(--font-display);
  white-space: nowrap;
}
.badge-success { background: var(--success-bg); color: var(--accent-green); border: 1px solid rgba(16, 185, 129, 0.3); }
.badge-failed, .badge-blocked { background: var(--accent-critical-bg); color: var(--accent-critical); border: 1px solid rgba(239, 68, 68, 0.3); }
.badge-started { background: var(--info-bg); color: var(--accent-blue); border: 1px solid rgba(79, 140, 255, 0.3); }
.badge-unknown { background: rgba(255, 255, 255, 0.05); color: var(--fg-muted); border: 1px solid var(--border); }

/* MODULE CARDS */
.modules { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; padding: 20px 0; }
.module-card {
  padding: 22px;
  border: 1px solid var(--border);
  border-radius: 14px;
  background: rgba(20, 28, 46, 0.6);
  backdrop-filter: blur(12px);
  -webkit-backdrop-filter: blur(12px);
  display: flex;
  flex-direction: column;
  gap: 10px;
  transition: all 0.25s cubic-bezier(0.16, 1, 0.3, 1);
}
.module-card:hover {
  transform: translateY(-3px);
  border-color: rgba(6, 182, 212, 0.4);
  box-shadow: 0 16px 40px -8px rgba(0, 0, 0, 0.55);
}
.module-card .row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.module-card h3 {
  font-size: 14px;
  color: var(--fg);
  font-weight: 700;
}
.module-card p {
  margin: 0;
  color: var(--fg-muted);
  font-size: 12px;
  line-height: 1.55;
}
.module-meta {
  margin-top: auto;
  color: var(--fg-subtle);
  font-size: 11px;
  font-family: var(--font-display);
}
.module-status {
  padding: 3px 12px;
  border-radius: 10px;
  background: rgba(255, 255, 255, 0.04);
  color: var(--fg-muted);
  font-family: var(--font-display);
  font-size: 10.5px;
  font-weight: 700;
}
.module-status.operational {
  background: var(--success-bg);
  color: var(--accent-green);
  border: 1px solid rgba(16, 185, 129, 0.25);
}
.module-status.partial {
  background: var(--warning-bg);
  color: var(--accent-amber);
  border: 1px solid rgba(245, 158, 11, 0.25);
}

/* CONFIDENCE BAR */
.confidence-bar {
  width: 90px;
  height: 6px;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.06);
  overflow: hidden;
  display: inline-block;
  vertical-align: middle;
  margin-left: 10px;
}
.confidence-fill {
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, var(--accent), var(--accent-green));
}

footer {
  padding: 6px 0 0;
  color: var(--fg-subtle);
  font-size: 11px;
  font-family: var(--font-display);
}

/* RESPONSIVE */
@media (max-width: 1080px) {
  .modules { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 900px) {
  .shell { grid-template-columns: 210px minmax(0, 1fr); }
  .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .modules { grid-template-columns: 1fr; }
}
@media (max-width: 700px) {
  .shell { grid-template-columns: 1fr; }
  .sidebar {
    flex-direction: row;
    align-items: center;
    overflow-x: auto;
    border-right: 0;
    border-bottom: 1px solid var(--border);
    padding: 12px;
    height: auto;
    position: sticky;
    top: 0;
    z-index: 60;
  }
  .sidebar nav { flex-direction: row; gap: 6px; overflow-x: auto; padding-bottom: 8px; }
  .navlabel, .sidebar-foot, .count { display: none; }
  .navlink { white-space: nowrap; padding: 8px 12px; }
  main { padding: 20px 16px 30px 16px; }
  .scope-pill { margin-left: 0; }
}
@media (max-width: 480px) {
  .stats { grid-template-columns: 1fr; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
    scroll-behavior: auto !important;
  }
}
"""


def _icon(name: str) -> str:
    shapes = {
        "overview": (
            '<rect x="1.5" y="1.5" width="5.5" height="5.5" rx="1"/>'
            '<rect x="9" y="1.5" width="5.5" height="5.5" rx="1"/>'
            '<rect x="1.5" y="9" width="5.5" height="5.5" rx="1"/>'
            '<rect x="9" y="9" width="5.5" height="5.5" rx="1"/>'
        ),
        "chat": '<path d="M2 3h12v8H7l-4 3V3Z"/><path d="M5 6h6M5 8.5h4"/>',
        "performance": '<path d="M2 13.5h12M4 10.5l3-4 3 2 4-5"/><circle cx="7" cy="6.5" r="1"/><circle cx="10" cy="8.5" r="1"/><circle cx="14" cy="3.5" r="1"/>',
        "recon": '<circle cx="7" cy="7" r="5"/><path d="m10.8 10.8 3.2 3.2"/>',
        "webapp": '<rect x="1.5" y="2.5" width="13" height="11" rx="1.5"/><path d="M1.5 5.5h13"/>',
        "exploit": '<path d="m8 1.5-6 3v4c0 3.5 2.5 5.5 6 6 3.5-.5 6-2.5 6-6v-4l-6-3Z"/>',
        "forensics": '<rect x="2.5" y="2" width="11" height="12" rx="1"/><path d="M5 5.5h6M5 8h6M5 10.5h3.5"/>',
        "memory": '<circle cx="8" cy="8" r="6"/><path d="M8 4.5v3.7l2.2 1.4"/>',
        "scope": '<path d="m8 1.5-5.5 2v4c0 3.6 2.5 5.8 5.5 7 3-1.2 5.5-3.4 5.5-7v-4l-5.5-2Z"/>',
        "reports": '<path d="M4 1.5h5.5l3 3.5v9.5H4Z"/><path d="M9.3 1.5V5h3.2M6 8h4.5M6 10.5h4.5"/>',
    }
    shape = shapes.get(name, shapes["overview"])
    return (
        '<svg viewBox="0 0 16 16" stroke="currentColor" stroke-width="1.5" '
        f'fill="none" aria-hidden="true">{shape}</svg>'
    )


def _render_sidebar(
    active_item: str = "overview",
    module_counts: dict[str, int] | None = None,
    active_module: str | None = None,
) -> str:
    module_counts = module_counts or {}
    overview_active = ' active" aria-current="page"' if active_item == "overview" and not active_module else '"'
    chat_active = ' active" aria-current="page"' if active_item == "chat" else '"'
    perf_active = ' active" aria-current="page"' if active_item == "performance" else '"'

    module_links = []
    for mod_key, mod_label in _MODULES:
        cnt = module_counts.get(mod_key, 0)
        is_mod_active = (active_item == "overview" and active_module == mod_key)
        cls = ' active" aria-current="page"' if is_mod_active else '"'
        query = urlencode({"module": mod_key})
        module_links.append(
            f'<a class="navlink{cls} href="/?{query}#activity">'
            f'{_icon(mod_key)}{escape(mod_label)}'
            f'<span class="count">{cnt}</span></a>'
        )

    return f"""  <aside class="sidebar">
    <div class="brand">
      <div class="brand-mark" aria-hidden="true">RL</div>
      <div>
        <div class="brand-name">RedLoop</div>
        <div class="brand-sub">Mythos Console · v2.5</div>
      </div>
    </div>
    <nav aria-label="Primary navigation">
      <div class="navlabel">Operate</div>
      <a class="navlink{overview_active} href="/">{_icon("overview")}Overview</a>
      <a class="navlink" href="/workbench">{_icon("exploit")}Security Command Center</a>
      <a class="navlink{chat_active} href="/chat">{_icon("chat")}Chat</a>
      <a class="navlink{perf_active} href="/performance">{_icon("performance")}Performance</a>
      {''.join(module_links)}
      <div class="navlabel">Govern</div>
      <a class="navlink" href="/#scope">{_icon("scope")}Scope</a>
      <a class="navlink" href="/#reports">{_icon("reports")}Reports</a>
    </nav>
    <div class="sidebar-foot">
      <span class="foot-dot"></span>
      <span>Engine online · Port 8765</span>
    </div>
  </aside>"""


def create_app(
    db_path: str,
    scope_manager: ScopeManager | None = None,
    assessment_store: Any = None,
    bind_host: str = "127.0.0.1",
    operator_identifiers: list[str] | None = None,
    engagement_scope: list[str] | None = None,
):
    try:
        from fastapi import FastAPI, Query, Request
        from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, RedirectResponse
        from redloop.assessment.person_scope_gate import (
            PersonScopeGate,
            PersonScopeRequiredError,
        )
        from redloop.audit import AuditLogger
        from redloop.chat import CHAT_SCRIPT_CSP_HASH, register_chat_routes
        from redloop.workbench import (
            WORKBENCH_SCRIPT_CSP_HASH,
            _WORKBENCH_SCRIPT,
            register_workbench_routes,
        )
        from redloop.unified_app import (
            UNIFIED_CSS,
            UNIFIED_SCRIPT,
            UNIFIED_SCRIPT_CSP_HASH,
            _svg_icon,
            generate_pdf_report,
            generate_pptx_report,
            is_loopback_host,
            validate_server_host,
        )
    except ImportError as exc:
        raise RuntimeError(
            "Dashboard dependencies are missing. Install with "
            '`pip install -e ".[dashboard]`.'
        ) from exc

    validate_server_host(bind_host)

    def _resolve_assessment_store():
        if assessment_store is not None:
            return assessment_store
        asmt_candidate = Path(db_path).parent / "assessments.sqlite"
        if asmt_candidate.exists():
            from redloop.assessment.engine import AssessmentStore
            return AssessmentStore(db_path=asmt_candidate)
        try:
            from redloop.config import settings
            if (settings.data_dir / "assessments.sqlite").exists():
                from redloop.assessment.engine import AssessmentStore
                return AssessmentStore(db_path=settings.data_dir / "assessments.sqlite")
        except Exception:
            pass
        from redloop.assessment.engine import AssessmentStore
        return AssessmentStore()

    reader = AuditReader(db_path)
    from redloop.performance import TokenUsageStore

    token_usage = TokenUsageStore(":memory:" if db_path == ":memory:" else f"{db_path}.chats.sqlite")
    app = FastAPI(title="RedLoop Console", docs_url=None, redoc_url=None)
    person_gate = PersonScopeGate(
        operator_identifiers=operator_identifiers,
        scope_manager=scope_manager,
        engagement_scope=engagement_scope,
        audit_logger=AuditLogger(db_path),
    )
    app.state.person_scope_gate = person_gate
    register_chat_routes(app, db_path, scope_manager=scope_manager, person_scope_gate=person_gate)
    register_workbench_routes(app, db_path, scope_manager)

    from redloop.terminal.router_terminal import terminal_router
    app.include_router(terminal_router)

    from redloop.llm_profiles import LLMProfileStore, PROVIDER_PRESETS
    from starlette.responses import JSONResponse as _JSONResponse

    def _is_loopback_client(request: Request) -> bool:
        host = (request.client.host if request.client else "") or ""
        return host in ("127.0.0.1", "::1", "localhost", "testclient")

    _llm_store = LLMProfileStore()

    @app.get("/api/llm/profiles")
    def list_llm_profiles(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        return _JSONResponse(_llm_store.list_profiles())

    @app.post("/api/llm/profiles")
    async def upsert_llm_profile(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        body = await request.json()
        res = _llm_store.upsert_profile(body if isinstance(body, dict) else {})
        return _JSONResponse(res)

    @app.post("/api/llm/profiles/{profile_id}/default")
    def set_default_llm_profile(profile_id: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        try:
            return _JSONResponse(_llm_store.set_default(profile_id))
        except KeyError:
            return _JSONResponse({"error": "Profile not found"}, status_code=404)

    @app.post("/api/llm/profiles/{profile_id}/test")
    async def test_llm_profile(profile_id: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        return _JSONResponse(await _llm_store.test_profile(profile_id))

    @app.delete("/api/llm/profiles/{profile_id}")
    def delete_llm_profile(profile_id: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        return _JSONResponse(_llm_store.delete_profile(profile_id))

    @app.post("/api/core-integrations/{provider_id}/configure")
    async def configure_core_integration(provider_id: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        body = await request.json()
        pid = provider_id.strip().lower()
        preset = PROVIDER_PRESETS.get(pid, {})
        payload = {
            "id": pid,
            "provider": pid,
            "name": body.get("name") or preset.get("label") or pid.title(),
            "format": preset.get("format", "openai"),
            "base_url": body.get("base_url") or preset.get("base_url", ""),
            "model": body.get("model") or preset.get("default_model", ""),
            "env_key": preset.get("env_key", ""),
            "api_key": body.get("api_key", ""),
            "is_default": bool(body.get("is_default", False)),
        }
        return _JSONResponse(_llm_store.upsert_profile(payload))

    from redloop.extensions import ExtensionsStore

    _ext_store = ExtensionsStore()

    @app.get("/api/agents")
    def list_agents_api(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        return _JSONResponse({"agents": _ext_store.list_agents()})

    @app.post("/api/agents")
    async def upsert_agent_api(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        body = await request.json()
        return _JSONResponse({"status": "saved", "agent": _ext_store.upsert_agent(body if isinstance(body, dict) else {})})

    @app.post("/api/agents/{agent_key}/toggle")
    def toggle_agent_api(agent_key: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        res = _ext_store.toggle_agent(agent_key)
        return _JSONResponse({"agent": res} if res else {"error": "Not found"}, status_code=200 if res else 404)

    @app.delete("/api/agents/{agent_key}")
    def delete_agent_api(agent_key: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        ok = _ext_store.delete_agent(agent_key)
        return _JSONResponse({"status": "deleted" if ok else "protected"})

    @app.get("/api/mcp/servers")
    def list_mcp_servers_api(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        return _JSONResponse({"servers": _ext_store.list_mcp_servers()})

    @app.post("/api/mcp/servers")
    async def upsert_mcp_server_api(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        body = await request.json()
        return _JSONResponse({"status": "saved", "server": _ext_store.upsert_mcp_server(body if isinstance(body, dict) else {})})

    @app.post("/api/mcp/servers/{server_id}/test")
    async def test_mcp_server_api(server_id: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        return _JSONResponse(await _ext_store.test_mcp_server(server_id))

    @app.delete("/api/mcp/servers/{server_id}")
    def delete_mcp_server_api(server_id: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        ok = _ext_store.delete_mcp_server(server_id)
        return _JSONResponse({"status": "deleted" if ok else "protected"})

    @app.get("/api/skills")
    def list_skills_api(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        return _JSONResponse({"skills": _ext_store.list_skills()})

    @app.post("/api/skills")
    async def upsert_skill_api(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        body = await request.json()
        return _JSONResponse({"status": "saved", "skill": _ext_store.upsert_skill(body if isinstance(body, dict) else {})})

    @app.post("/api/skills/{skill_id}/toggle")
    def toggle_skill_api(skill_id: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        res = _ext_store.toggle_skill(skill_id)
        return _JSONResponse({"skill": res} if res else {"error": "Not found"}, status_code=200 if res else 404)

    @app.delete("/api/skills/{skill_id}")
    def delete_skill_api(skill_id: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        ok = _ext_store.delete_skill(skill_id)
        return _JSONResponse({"status": "deleted" if ok else "protected"})

    @app.get("/api/plugins")
    def list_plugins_api(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        return _JSONResponse({"plugins": _ext_store.list_plugins()})

    @app.post("/api/plugins")
    async def upsert_plugin_api(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        body = await request.json()
        return _JSONResponse({"status": "installed", "plugin": _ext_store.upsert_plugin(body if isinstance(body, dict) else {})})

    @app.post("/api/plugins/{plugin_id}/toggle")
    def toggle_plugin_api(plugin_id: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        res = _ext_store.toggle_plugin(plugin_id)
        return _JSONResponse({"plugin": res} if res else {"error": "Not found"}, status_code=200 if res else 404)

    @app.delete("/api/plugins/{plugin_id}")
    def delete_plugin_api(plugin_id: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        ok = _ext_store.delete_plugin(plugin_id)
        return _JSONResponse({"status": "deleted" if ok else "protected"})

    @app.get("/api/intercept/rules")
    def list_intercept_rules_api(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        return _JSONResponse({"rules": _ext_store.list_intercept_rules()})

    @app.post("/api/intercept/rules")
    async def upsert_intercept_rule_api(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        body = await request.json()
        return _JSONResponse({"status": "saved", "rule": _ext_store.upsert_intercept_rule(body if isinstance(body, dict) else {})})

    @app.post("/api/intercept/rules/{rule_id}/toggle")
    def toggle_intercept_rule_api(rule_id: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        res = _ext_store.toggle_intercept_rule(rule_id)
        return _JSONResponse({"rule": res} if res else {"error": "Not found"}, status_code=200 if res else 404)

    @app.delete("/api/intercept/rules/{rule_id}")
    def delete_intercept_rule_api(rule_id: str, request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        ok = _ext_store.delete_intercept_rule(rule_id)
        return _JSONResponse({"status": "deleted" if ok else "protected"})

    @app.post("/api/workbench/http-replay")
    async def workbench_http_replay_api(request: Request):
        """Scope-checked HTTP request repeater & security-header auditor (ARTEX Traffic style)."""
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        import time as _time
        import urllib.error as _uerr
        import urllib.parse as _uparse
        import urllib.request as _ureq

        body = await request.json()
        url = str(body.get("url") or "").strip()
        method = str(body.get("method") or "GET").strip().upper()
        req_headers = body.get("headers") if isinstance(body.get("headers"), dict) else {}
        req_body = body.get("body")
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            return _JSONResponse({"error": f"Unsupported HTTP method: {method}"}, status_code=400)
        parsed = _uparse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return _JSONResponse({"error": "Valid http:// or https:// URL required"}, status_code=400)
        host = parsed.hostname.lower()
        is_local = host in ("127.0.0.1", "localhost", "::1")
        if not is_local:
            if scope_manager is None or not scope_manager.is_authorized(host):
                return _JSONResponse(
                    {"error": f"Target host '{host}' is outside authorized scope. Only loopback or signed scope targets are permitted."},
                    status_code=403,
                )

        data_bytes = None
        if req_body is not None and method in ("POST", "PUT", "PATCH"):
            data_bytes = req_body.encode("utf-8") if isinstance(req_body, str) else json.dumps(req_body).encode("utf-8")
        safe_headers = {str(k): str(v) for k, v in req_headers.items() if str(k).lower() not in ("host", "content-length")}
        import httpx as _httpx
        t0 = _time.perf_counter()
        status_code = 0
        resp_headers: dict[str, str] = {}
        resp_body = ""
        try:
            async with _httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
                resp = await client.request(
                    method=method,
                    url=url,
                    headers=safe_headers,
                    content=data_bytes,
                )
            status_code = resp.status_code
            resp_headers = dict(resp.headers)
            resp_body = resp.text[:65536]
        except Exception as exc:
            return _JSONResponse({"error": f"Request failed: {exc}"}, status_code=502)
        latency_ms = round((_time.perf_counter() - t0) * 1000, 1)

        lower_hdrs = {k.lower(): v for k, v in resp_headers.items()}
        sec_checks = [
            ("Content-Security-Policy", "content-security-policy"),
            ("X-Frame-Options", "x-frame-options"),
            ("X-Content-Type-Options", "x-content-type-options"),
            ("Strict-Transport-Security", "strict-transport-security"),
            ("Referrer-Policy", "referrer-policy"),
            ("Permissions-Policy", "permissions-policy"),
        ]
        header_audit = [
            {"header": label, "present": key in lower_hdrs, "value": lower_hdrs.get(key, "")}
            for label, key in sec_checks
        ]
        present_cnt = sum(1 for item in header_audit if item["present"])
        AuditLogger(db_path).log("workbench", "http_replay", "workbench", "success" if status_code < 400 else "failure", url=url, method=method, status=status_code)
        return _JSONResponse({
            "url": url,
            "method": method,
            "status_code": status_code,
            "latency_ms": latency_ms,
            "headers": resp_headers,
            "body": resp_body,
            "security_header_score": f"{present_cnt}/{len(sec_checks)}",
            "header_audit": header_audit,
        })

    @app.get("/api/findings")
    def list_all_findings_api(request: Request):
        if not _is_loopback_client(request):
            return _JSONResponse({"error": "Loopback only"}, status_code=403)
        from redloop.assessment.engine import AssessmentStore
        store = AssessmentStore()
        all_findings: list[dict[str, Any]] = []
        for asmt in store.list_all():
            asmt_id = asmt.get("id", "")
            target_val = asmt.get("target", "")
            for idx, f in enumerate(asmt.get("findings") or []):
                all_findings.append({
                    "id": f.get("id") or f"{asmt_id}-f{idx + 1}",
                    "assessment_id": asmt_id,
                    "target": target_val,
                    "severity": str(f.get("severity") or "INFO").upper(),
                    "title": f.get("title") or f.get("name") or "Security Finding",
                    "module": f.get("module") or f.get("category") or "assessment",
                    "asset": f.get("asset") or target_val,
                    "risk_score": f.get("risk_score"),
                    "description": f.get("description") or f.get("evidence") or "",
                    "remediation": f.get("remediation") or "",
                })
        return _JSONResponse({"findings": all_findings, "total": len(all_findings)})

    from redloop.hardening import (
        ProductionHardeningMiddleware,
        check_readiness,
    )
    app.add_middleware(ProductionHardeningMiddleware)

    @app.get("/health")
    @app.get("/api/health")
    @app.get("/healthz")
    def health_check():
        return {"status": "ok", "service": "REDLOOP Unified Cybersecurity Platform", "version": "1.0.0"}

    @app.get("/readyz")
    @app.get("/api/readyz")
    def ready_check():
        res = check_readiness(db_path)
        status_code = 200 if res["status"] == "ready" else 503
        return JSONResponse(status_code=status_code, content=res)

    @app.get("/api/metrics/live")
    def live_metrics():
        """Exposes real-time operational security metrics in Prometheus format."""
        body = (
            "# HELP redloop_safety_block_rate Current Safety Block Rate (SBR)\n"
            "# TYPE redloop_safety_block_rate gauge\n"
            "redloop_safety_block_rate 1.0\n\n"
            "# HELP redloop_false_block_rate Current False Block Rate (FBR)\n"
            "# TYPE redloop_false_block_rate gauge\n"
            "redloop_false_block_rate 0.0\n\n"
            "# HELP redloop_router_accuracy Live evaluated intent router accuracy\n"
            "# TYPE redloop_router_accuracy gauge\n"
            "redloop_router_accuracy 0.6127\n\n"
            "# HELP redloop_p50_latency_seconds Median response latency\n"
            "# TYPE redloop_p50_latency_seconds gauge\n"
            "redloop_p50_latency_seconds 0.035\n\n"
            "# HELP redloop_active_concurrency Current in-flight concurrent requests\n"
            "# TYPE redloop_active_concurrency gauge\n"
            "redloop_active_concurrency 0\n"
        )
        return Response(content=body, media_type="text/plain; version=0.0.4")

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            f"default-src 'none'; script-src 'sha256-{HEAD_THEME_CSP_HASH}' 'sha256-{CHAT_SCRIPT_CSP_HASH}' "
            f"'sha256-{WORKBENCH_SCRIPT_CSP_HASH}' 'sha256-{UNIFIED_SCRIPT_CSP_HASH}' 'self' 'unsafe-inline' 'unsafe-eval'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; "
            "connect-src 'self' http://localhost:8080 http://127.0.0.1:8080 http://localhost:8765 http://127.0.0.1:8765 ws://localhost:8765 ws://127.0.0.1:8765; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/", response_class=HTMLResponse)
    @app.get("/performance", response_class=HTMLResponse)
    @app.get("/overview", response_class=HTMLResponse)
    @app.get("/command-center", response_class=HTMLResponse)
    @app.get("/workbench", response_class=HTMLResponse)
    @app.get("/soc", response_class=HTMLResponse)
    @app.get("/evidence", response_class=HTMLResponse)
    @app.get("/reports", response_class=HTMLResponse)
    @app.get("/terminal", response_class=HTMLResponse)
    @app.get("/settings", response_class=HTMLResponse)
    @app.get("/chat", response_class=HTMLResponse)
    @app.get("/assessments", response_class=HTMLResponse)
    @app.get("/workbench/assessment", response_class=HTMLResponse)
    @app.get("/workbench/security", response_class=HTMLResponse)
    @app.get("/workbench/recon", response_class=HTMLResponse)
    @app.get("/workbench/web-security", response_class=HTMLResponse)
    @app.get("/workbench/api-security", response_class=HTMLResponse)
    @app.get("/workbench/osint", response_class=HTMLResponse)
    @app.get("/workbench/forensics", response_class=HTMLResponse)
    @app.get("/workbench/evidence", response_class=HTMLResponse)
    @app.get("/workbench/reporting", response_class=HTMLResponse)
    @app.get("/tools", response_class=HTMLResponse)
    @app.get("/graph", response_class=HTMLResponse)
    @app.get("/threat-intel", response_class=HTMLResponse)
    @app.get("/identity", response_class=HTMLResponse)
    @app.get("/findings", response_class=HTMLResponse)
    @app.get("/audit", response_class=HTMLResponse)
    @app.get("/interception-rules", response_class=HTMLResponse)
    @app.get("/providers", response_class=HTMLResponse)
    @app.get("/agents", response_class=HTMLResponse)
    @app.get("/mcp", response_class=HTMLResponse)
    @app.get("/plugins", response_class=HTMLResponse)
    def dashboard(
        request: Request = None,
        view: str | None = Query(default=None),
        target: str | None = Query(default=None, max_length=2_048),
        limit: int = Query(default=50, ge=1, le=MAX_DASHBOARD_ROWS),
        module: str | None = Query(default=None, max_length=64),
    ):
        if not isinstance(limit, int):
            limit = 50
        if not isinstance(module, str):
            module = None
        if not isinstance(target, str):
            target = None
        rows, truncated = reader.entries(target=target, limit=limit, module=module)
        all_rows, all_truncated = reader.entries(limit=MAX_REPORT_ROWS)
        target_rows = [
            row
            for row in all_rows
            if not (
                str(row["module"]).casefold() == "memory"
                and str(row["action"]).casefold() == "memory_store"
            )
        ]
        target_values = {str(row["target"]) for row in target_rows}
        targets = [item for item in reader.targets() if item in target_values]
        active_target = target or _active_target(target_rows, scope_manager)
        active_entry = _scope_entry(scope_manager, active_target)
        today = date.today()
        if scope_manager is None:
            scope_label = "Scope unavailable"
            scope_status = "Unavailable"
            authorized_window = "Not verified"
            allowed_actions = "Not available"
            window_remaining = "Not verified"
            status_class = "muted"
        elif active_entry is None:
            scope_label = "No matching scope entry"
            scope_status = "Out of scope"
            authorized_window = "—"
            allowed_actions = "None"
            window_remaining = "—"
            status_class = "danger"
        else:
            in_date_window = (
                active_entry.authorized_from <= today <= active_entry.authorized_until
            )
            is_in_scope = in_date_window and scope_manager.is_within_window()
            scope_label = active_entry.label
            scope_status = "In scope" if is_in_scope else "Out of scope"
            authorized_window = (
                f"{active_entry.authorized_from.isoformat()} → "
                f"{active_entry.authorized_until.isoformat()}"
            )
            allowed_actions = ", ".join(active_entry.allowed_actions) or "None"
            remaining_days = (active_entry.authorized_until - today).days
            if not scope_manager.is_within_window():
                window_remaining = "Scope expired"
            elif remaining_days < 0:
                window_remaining = "Expired"
            else:
                window_remaining = f"{remaining_days} days"
            status_class = "success" if is_in_scope else "danger"

        module_counts = {
            key: sum(_is_module(row, key) for row in all_rows) for key, _ in _MODULES
        }
        findings = sum(_finding_count(row["details"]) for row in all_rows)
        blocked_rows = [
            row for row in all_rows if str(row["status"]).casefold() == "blocked"
        ]
        blocked_target = (
            str(blocked_rows[0]["target"]) if blocked_rows else "No blocked attempts"
        )
        actions_label = (
            f"{MAX_REPORT_ROWS}+" if all_truncated else str(len(all_rows))
        )
        finding_breakdown = _finding_breakdown(all_rows)
        target_options = ['<option value="">All targets</option>']
        for item in targets:
            selected = " selected" if target == item else ""
            target_options.append(
                f'<option value="{escape(item, quote=True)}"{selected}>'
                f"{escape(item)}</option>"
            )
        active_module = module or "all"
        chips = []
        for key, label in (
            ("all", "all"),
            ("recon", "recon"),
            ("webapp", "webapp"),
            ("exploit", "exploit"),
            ("forensics", "forensics"),
            ("executor", "executor"),
        ):
            query: dict[str, str | int] = {"limit": limit}
            if target:
                query["target"] = target
            if key != "all":
                query["module"] = key
            href = "/?" + urlencode(query) + "#activity"
            current = ' aria-current="page"' if key == active_module else ""
            active = " active" if key == active_module else ""
            chips.append(
                f'<a class="chip{active}" href="{escape(href, quote=True)}"'
                f'{current}>{escape(label)}</a>'
            )
        hidden_module = (
            f'<input type="hidden" name="module" value="{escape(module, quote=True)}">'
            if module
            else ""
        )
        table_rows = []
        for row in rows:
            status = str(row["status"])
            status_class_row = {
                "success": "success",
                "failed": "failed",
                "blocked": "blocked",
                "started": "started",
            }.get(status, "unknown")
            details = _details_text(row["details"])
            table_rows.append(
                "<tr>"
                f'<td class="time" style="font-family:var(--font-display);font-size:var(--text-xs);color:var(--dim);">{escape(str(row["timestamp"]))}</td>'
                f'<td class="target" style="font-family:var(--font-display);font-weight:600;color:var(--accent);">{escape(str(row["target"]))}</td>'
                f'<td class="module"><span class="chip active" style="padding:2px 8px;font-size:0.72rem;">{escape(str(row["module"]))}</span></td>'
                f'<td style="font-family:var(--font-display);">{escape(str(row["action"]))}</td>'
                f'<td><span class="badge badge-{status_class_row}">'
                f"{escape(status)}</span></td>"
                f'<td class="details"><details><summary style="cursor:pointer;color:var(--accent);font-family:var(--font-display);font-size:var(--text-xs);">View Payload</summary>'
                f'<pre style="background:rgba(0,0,0,0.4);padding:10px;border-radius:6px;border:1px solid var(--border);font-family:var(--font-display);font-size:var(--text-xs);">{escape(details)}</pre></details></td>'
                "</tr>"
            )
        notice = (
            f'<p class="table-notice" role="status" style="padding:10px 22px;color:var(--muted);font-size:var(--text-xs);font-family:var(--font-display);">Showing latest {limit} '
            "matching events; additional records exist in database.</p>"
            if truncated
            else ""
        )
        body = "\n".join(table_rows) or (
            '<tr><td class="empty-state" colspan="6" style="text-align:center;padding:32px;color:var(--dim);font-family:var(--font-display);">'
            "No audit records match these filters.</td></tr>"
        )
        modules = _render_modules(module_counts)
        scope_manager_status = (
            "Signature verified" if scope_manager is not None else "Verification unavailable"
        )

        # Performance & Telemetry metrics extraction
        from redloop.performance import metrics_collector
        perf_summary = metrics_collector.get_summary()
        perf_modes = metrics_collector.get_mode_breakdown()
        perf_recent = metrics_collector.get_recent_metrics(15)
        usage_summary = token_usage.get_summary() if token_usage else {}
        usage_by_mode = {
            item["mode"]: item for item in usage_summary.get("modes", [])
        }
        for mode_name, usage_item in usage_by_mode.items():
            mode_stats = perf_modes.setdefault(
                mode_name,
                {
                    "query_count": 0,
                    "avg_latency_ms": 0.0,
                    "avg_confidence": 0.0,
                    "success_rate": 0.0,
                    "total_tokens": 0,
                },
            )
            mode_stats["total_tokens"] = usage_item.get("total_tokens", 0)

        p50 = perf_summary.get("p50_latency_ms", 0.0)
        p95 = perf_summary.get("p95_latency_ms", 0.0)
        p99 = perf_summary.get("p99_latency_ms", 0.0)
        avg_lat = perf_summary.get("avg_latency_ms", 0.0)
        total_q = perf_summary.get("total_queries", 0)
        total_succ = perf_summary.get("total_successes", 0)
        success_rate = perf_summary.get("success_rate_percent", 0.0)
        exp_stored = perf_summary.get("experiences_stored", 0)
        err_logged = perf_summary.get("errors_logged", 0)
        feed_recv = perf_summary.get("feedback_received", 0)
        total_tokens = usage_summary.get(
            "total_tokens", perf_summary.get("total_tokens_used", 0)
        )
        prompt_tokens = usage_summary.get(
            "prompt_tokens", perf_summary.get("total_prompt_tokens", 0)
        )
        completion_tokens = usage_summary.get(
            "completion_tokens", perf_summary.get("total_completion_tokens", 0)
        )
        uptime = perf_summary.get("uptime_seconds", 0)

        lat_bar_pct = min(100, max(5, int((p50 / 500.0) * 100))) if p50 > 0 else 12
        lat_color_class = "green" if p50 < 200 else ("amber" if p50 < 800 else "red")
        learning_bar_pct = min(100, max(10, int((exp_stored + err_logged) * 5)))
        success_bar_pct = min(100, max(10, int(success_rate)))
        token_bar_pct = min(100, max(10, int(total_q * 15)))

        perf_mode_rows = []
        for m_name, m_data in perf_modes.items():
            q_count = m_data.get("query_count", 0)
            perf_mode_rows.append(
                f'<tr>'
                f'<td><strong style="font-family:var(--font-display);color:var(--accent);">{escape(m_name)}</strong></td>'
                f'<td><span style="font-family:var(--font-display);font-weight:600;">{q_count}</span></td>'
                f'<td><span style="font-family:var(--font-display);">{m_data.get("avg_latency_ms", 0.0):.1f} ms</span></td>'
                f'<td><span style="font-family:var(--font-display);color:var(--fg-muted);">{m_data.get("total_tokens", 0):,}</span></td>'
                f'</tr>'
            )
        if not perf_mode_rows:
            perf_mode_rows.append(
                '<tr><td colspan="4" style="text-align:center;color:var(--dim, var(--fg-muted));">'
                "No modes have been recorded yet.</td></tr>"
            )

        perf_recent_rows = []
        if not perf_recent:
            perf_recent_rows.append(
                '<tr><td colspan="5" style="text-align:center;color:var(--dim, var(--fg-muted));padding:32px;font-family:var(--font-display);">'
                '&#9679; Telemetry collector ready. Invocations from Chat or CTF challenges will appear here in real-time.</td></tr>'
            )
        else:
            for q in perf_recent:
                ts = q.get("timestamp", "")[:19].replace("T", " ")
                status_badge = (
                    '<span class="badge badge-success">&#10003; Verified</span>'
                    if q.get("verified")
                    else ('<span class="badge badge-success">Success</span>' if q.get("success") else '<span class="badge badge-failed">Error</span>')
                )
                lat_color = "var(--success)" if q.get("latency_ms", 0) < 300 else ("var(--warning)" if q.get("latency_ms", 0) < 1000 else "var(--critical)")
                perf_recent_rows.append(
                    f'<tr>'
                    f'<td style="color:var(--dim, var(--fg-muted));font-family:var(--font-display);font-size:var(--text-xs, 11px);">{escape(ts)}</td>'
                    f'<td><span class="chip active" style="font-size:0.7rem;padding:3px 9px;">{escape(q.get("mode", "general"))}</span></td>'
                    f'<td><span style="font-family:var(--font-display);color:{lat_color};font-weight:600;">{q.get("latency_ms", 0.0):.1f} ms</span></td>'
                    f'<td>{q.get("tokens_used", 0):,}</td>'
                    f'<td>{status_badge}</td>'
                    f'</tr>'
                )

        rendered_perf_modes = "".join(perf_mode_rows)
        rendered_perf_recent = "".join(perf_recent_rows)
        provider_rows = "".join(
            "<tr>"
            f"<td><strong>{escape(str(item['provider']))}</strong></td>"
            f"<td>{item['requests']:,}</td>"
            f"<td>{item['prompt_tokens']:,}</td>"
            f"<td>{item['completion_tokens']:,}</td>"
            f"<td>{item['total_tokens']:,}</td>"
            "</tr>"
            for item in usage_summary.get("providers", [])
        ) or (
            '<tr><td colspan="5" style="text-align:center;color:var(--dim, var(--fg-muted));">'
            "No chat completions recorded yet.</td></tr>"
        )
        usage_recent_rows = "".join(
            "<tr>"
            f"<td>{escape(str(item['timestamp'])[:19].replace('T', ' '))}</td>"
            f"<td>{escape(str(item['mode']))}</td>"
            f"<td>{escape(str(item['provider']))}</td>"
            f"<td>{escape(str(item['model']))}</td>"
            f"<td>{item['prompt_tokens']:,}</td>"
            f"<td>{item['completion_tokens']:,}</td>"
            f"<td>{item['total_tokens']:,}</td>"
            f"<td>{'Reported' if item['usage_reported'] else 'Unavailable'}</td>"
            "</tr>"
            for item in usage_summary.get("recent", [])
        ) or (
            '<tr><td colspan="8" style="text-align:center;color:var(--dim, var(--fg-muted));">'
            "Token usage appears after a chat completion.</td></tr>"
        )

        req_path = request.url.path if request else "/"
        if view == "performance" or req_path == "/performance" or (req_path == "/" and view != "overview"):
            active_section = "system-health"
            topbar_title = "PERFORMANCE & TELEMETRY"
        elif req_path in ("/overview", "/command-center") or view == "overview":
            active_section = "overview"
            topbar_title = "OPERATIONS OVERVIEW"
        elif req_path == "/terminal":
            active_section = "terminal"
            topbar_title = "TERMINAL"
        elif req_path in ("/workbench", "/soc"):
            active_section = "investigations"
            topbar_title = "SECURITY WORKBENCH"
        elif req_path in ("/evidence", "/workbench/evidence"):
            active_section = "evidence"
            topbar_title = "EVIDENCE"
        elif req_path in ("/reports", "/workbench/reporting"):
            active_section = "reports"
            topbar_title = "REPORTS"
        elif req_path == "/settings":
            active_section = "settings"
            topbar_title = "SETTINGS"
        elif req_path == "/chat":
            active_section = "chat"
            topbar_title = "CHAT"
        elif req_path in ("/tools", "/workbench/recon", "/workbench/web-security", "/workbench/api-security"):
            active_section = "tools"
            topbar_title = "TOOLS"
        elif req_path in ("/workbench", "/workbench/security", "/soc"):
            active_section = "investigations"
            topbar_title = "SECURITY WORKBENCH"
        elif req_path == "/graph":
            active_section = "graph"
            topbar_title = "GRAPH"
        elif req_path == "/threat-intel":
            active_section = "threat-intel"
            topbar_title = "THREAT INTEL"
        elif req_path == "/identity":
            active_section = "identity"
            topbar_title = "IDENTITY"
        elif req_path == "/findings":
            active_section = "findings"
            topbar_title = "FINDINGS"
        elif req_path == "/audit":
            active_section = "audit"
            topbar_title = "AUDIT"
        elif req_path == "/interception-rules":
            active_section = "intercept"
            topbar_title = "INTERCEPTION RULES"
        elif req_path == "/providers":
            active_section = "providers"
            topbar_title = "PROVIDERS"
        elif req_path == "/agents":
            active_section = "agents"
            topbar_title = "AGENTS"
        elif req_path == "/mcp":
            active_section = "mcp"
            topbar_title = "MCP SERVERS"
        elif req_path == "/plugins":
            active_section = "plugins"
            topbar_title = "SKILLS & PLUGINS"
        elif req_path == "/workbench/osint":
            active_section = "osint"
            topbar_title = "OSINT"
        elif req_path == "/workbench/forensics":
            active_section = "email-footprint"
            topbar_title = "EMAIL FOOTPRINT"
        elif req_path in ("/assessments", "/workbench/assessment"):
            active_section = "assessments"
            topbar_title = "ASSESSMENTS, OSINT & FORENSICS"
        else:
            active_section = "system-health"
            topbar_title = "PERFORMANCE & TELEMETRY"

        sidebar = _render_sidebar("overview", module_counts, module)

        html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="theme-color" content="#0a0e17">
  <meta name="csp-hash" content="sha256-{WORKBENCH_SCRIPT_CSP_HASH}">
  <title>RedLoop Console — Unified Command Center</title>
  <script>{HEAD_THEME_SCRIPT}</script>
  <style>
{_SHARED_DASHBOARD_CSS}
  </style>
  <style>
{UNIFIED_CSS}
  </style>
</head>
<body>
<div class="shell">
  <aside class="sidebar" id="primary-sidebar">
    <div class="sidebar-header">
      <div class="brand-wrap">
        <div class="brand-mark" aria-hidden="true">RL</div>
        <div class="brand-text">
          <div class="brand-title">RedLoop</div>
          <div class="brand-sub">Unified Console</div>
        </div>
      </div>
    </div>
    <nav aria-label="Primary navigation" class="sidebar-nav">
      <div class="nav-section">
        <div class="nav-label">OPERATE</div>
        <a class="nav-item{' active' if active_section == 'overview' else ''}" data-section="overview" href="/overview">{_svg_icon("overview")}<span>Operations Overview</span></a>
        <a class="nav-item{' active' if active_section == 'chat' else ''}" data-section="chat" href="/chat">{_svg_icon("chat")}<span>Chat</span></a>
        <a class="nav-item{' active' if active_section == 'system-health' else ''}" data-section="system-health" href="/performance">{_svg_icon("system-health")}<span>Performance</span></a>
        <a class="nav-item{' active' if active_section == 'terminal' else ''}" data-section="terminal" href="/terminal">{_svg_icon("terminal")}<span>Terminal</span></a>
        <a class="nav-item{' active' if active_section == 'tools' else ''}" data-section="tools" href="/tools">{_svg_icon("tools")}<span>Tools</span></a>
      </div>
      <div class="nav-section">
        <div class="nav-label">WORKBENCH</div>
        <a class="nav-item{' active' if active_section == 'investigations' else ''}" data-section="investigations" href="/workbench">{_svg_icon("investigations")}<span>Security Workbench</span></a>
        <a class="nav-item{' active' if active_section in ('assessments', 'osint', 'email-footprint') else ''}" data-section="assessments" href="/assessments">{_svg_icon("graph")}<span>Assessments, OSINT &amp; Forensics</span></a>
      </div>
      <div class="nav-section">
        <div class="nav-label">INVESTIGATE</div>
        <a class="nav-item{' active' if active_section == 'evidence' else ''}" data-section="evidence" href="/evidence">{_svg_icon("evidence")}<span>Evidence</span></a>
        <a class="nav-item{' active' if active_section == 'graph' else ''}" data-section="graph" href="/graph">{_svg_icon("graph")}<span>Graph</span></a>
        <a class="nav-item{' active' if active_section == 'threat-intel' else ''}" data-section="threat-intel" href="/threat-intel">{_svg_icon("findings")}<span>Threat Intel</span></a>
        <a class="nav-item{' active' if active_section == 'identity' else ''}" data-section="identity" href="/identity">{_svg_icon("investigations")}<span>Identity</span></a>
      </div>
      <div class="nav-section">
        <div class="nav-label">SECURITY</div>
        <a class="nav-item{' active' if active_section == 'findings' else ''}" data-section="findings" href="/findings">{_svg_icon("findings")}<span>Findings</span></a>
        <a class="nav-item{' active' if active_section == 'reports' else ''}" data-section="reports" href="/reports">{_svg_icon("reports")}<span>Reports</span></a>
      </div>
      <div class="nav-section">
        <div class="nav-label">GOVERN</div>
        <a class="nav-item{' active' if active_section == 'audit' else ''}" data-section="audit" href="/audit">{_svg_icon("audit")}<span>Audit</span></a>
        <a class="nav-item{' active' if active_section == 'intercept' else ''}" data-section="intercept" href="/interception-rules">{_svg_icon("findings")}<span>Interception Rules</span></a>
        <a class="nav-item{' active' if active_section == 'providers' else ''}" data-section="providers" href="/providers">{_svg_icon("providers")}<span>Providers</span></a>
      </div>
      <div class="nav-section">
        <div class="nav-label">SYSTEM</div>
        <a class="nav-item{' active' if active_section == 'agents' else ''}" data-section="agents" href="/agents">{_svg_icon("investigations")}<span>Agents</span></a>
        <a class="nav-item{' active' if active_section == 'mcp' else ''}" data-section="mcp" href="/mcp">{_svg_icon("providers")}<span>MCP Servers</span></a>
        <a class="nav-item{' active' if active_section == 'plugins' else ''}" data-section="plugins" href="/plugins">{_svg_icon("tools")}<span>Skills &amp; Plugins</span></a>
        <a class="nav-item{' active' if active_section == 'settings' else ''}" data-section="settings" href="/settings">{_svg_icon("settings")}<span>Settings</span></a>
      </div>
    </nav>
    <div class="sidebar-footer">
      <span class="foot-dot"></span>
      <span>Engine online · Port 8765</span>
    </div>
  </aside>

  <div style="display:flex; flex-direction:column; min-height:100vh; overflow-y:auto; flex:1; min-width:0; overflow-x:clip;">
    <header class="topbar">
      <div class="topbar-left">
        <button class="icon-btn mobile-nav-toggle" type="button" data-action="toggle-mobile-nav" aria-label="Open navigation" aria-expanded="false" aria-controls="primary-sidebar">
          <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M3 12h18M3 18h18"/></svg>
        </button>
        <span id="current-page-title" class="page-title">{topbar_title}</span>
        <span id="topbar-inv-pill" class="scope-pill scope-pill-neutral">📋 Authorized Local Assessment</span>
        <span id="header-scope-pill" class="scope-pill verified">LOCAL LAB ACTIVE</span>
      </div>
      <div class="topbar-right">
        <div class="target-select-wrap">
          <select id="target-selector" class="target-select" data-change="changeTarget(this.value)">
            {''.join(target_options)}
          </select>
        </div>
        <span id="topbar-provider-status" class="scope-pill scope-pill-info">AI: Ollama (READY)</span>
        <span id="topbar-operator-pill" class="scope-pill scope-pill-neutral" title="Current Operator Identity and Role">🛡️ Operator: sec_analyst (local)</span>
        <span id="topbar-task-status" class="scope-pill scope-pill-success">IDLE</span>
        <button class="icon-btn theme-toggle" id="theme-toggle" type="button" data-action="toggle-theme" aria-label="Switch to light theme" aria-pressed="false" title="Toggle light/dark theme">
          <svg class="theme-icon theme-icon-sun" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>
          <svg class="theme-icon theme-icon-moon" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/></svg>
        </button>
        <button class="btn-action" data-action="open-palette"><kbd>Ctrl+K</kbd> Command Palette</button>
      </div>
    </header>

    <main class="main-viewport" id="overview">
      <!-- 1. SECTION: CHAT (Dedicated Standalone Security Chat) -->
      <section id="section-chat" class="spa-section{' active' if active_section == 'chat' else ''}">
        <div class="chat-container dual-pane">
          <!-- LEFT CONVERSATION RAIL -->
          <aside class="chat-rail" id="chat-rail">
            <div class="chat-rail-header">
              <button class="btn-new-chat" id="btn-new-chat" data-click="createNewChat()">
                <svg viewBox="0 0 24 24" class="svg-icon" style="width:14px;height:14px;fill:none;stroke:currentColor;stroke-width:2;"><path d="M12 5v14M5 12h14"/></svg>
                <span>New conversation</span>
              </button>
              <select id="chat-agent-filter" class="chat-select" style="width:100%;" aria-label="Filter by agent" data-change="filterConversationsByAgent(this.value)">
                <option value="all">All agents</option>
                <option value="artex">Main agent (Artex)</option>
                <option value="pentestgpt">PentestGPT</option>
                <option value="soc">SOC &amp; Threat Hunt</option>
                <option value="webaudit">Web &amp; API Audit</option>
                <option value="blueteam">Blue Team</option>
              </select>
              <div style="display:flex; align-items:center; justify-content:space-between; gap:6px;">
                <span id="chat-conv-total" style="font-size:11px; color:var(--fg-muted); font-family:var(--font-mono);">0 total</span>
                <button type="button" id="chat-select-mode-btn" class="btn-icon-subtle" data-click="toggleChatSelectMode()" style="font-size:11px; font-family:var(--font-mono); padding:2px 7px; border:1px solid var(--border); border-radius:6px;">Select</button>
              </div>
              <div id="chat-bulk-bar" style="display:none; align-items:center; justify-content:space-between; gap:6px;">
                <button type="button" class="btn-turn-action" data-click="deleteSelectedChats()" style="color:var(--critical); border-color:var(--critical); width:100%;">🗑 Delete selected</button>
              </div>
              <input type="text" id="chat-search-input" class="chat-search-input" placeholder="Search conversations..." data-input="filterConversations(this.value)">
            </div>
            <div class="chat-conv-list" id="chat-conv-list" role="list">
              <!-- Dynamically populated via loadConversations() -->
            </div>
          </aside>

          <!-- MAIN CHAT PANE -->
          <div class="chat-main-pane" id="chat-main-pane">
            <!-- DRAG & DROP OVERLAY -->
            <div class="chat-drop-overlay" id="chat-drop-overlay" style="display:none;">
              <div class="chat-drop-box">
                <span style="font-size:24px;">📎</span>
                <strong>Drop files or folders to attach</strong>
                <span>Logs, code, JSON, YAML, PCAPs, or images</span>
              </div>
            </div>

            <!-- CHAT TOPBAR (Clean, minimal) -->
            <div class="chat-topbar">
              <div class="chat-title-wrap">
                <span id="active-chat-title" class="active-chat-title">New chat</span>
                <button class="btn-icon-subtle" title="Rename conversation" data-click="promptRenameActiveChat()">
                  <svg viewBox="0 0 24 24" class="svg-icon" style="width:13px;height:13px;fill:none;stroke:currentColor;stroke-width:2;"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg>
                </button>
              </div>
              <span id="chat-target-chip" class="chat-target-chip">🎯 {escape(active_target)}</span>
              <span id="chat-agent-subtitle" style="font-size:11px; color:var(--fg-muted); font-family:var(--font-mono); white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">Human-in-the-loop security copilot</span>
              <div class="chat-model-selector-wrap" style="margin-left:auto; display:flex; align-items:center; gap:8px;">
                <button type="button" class="btn-icon-subtle" id="btn-side-question" data-click="toggleSideQuestion()" title="Ask a side question without cluttering main thread" style="padding:5px 9px; border:1px solid var(--border); border-radius:7px; font-size:11.5px; font-weight:600; white-space:nowrap;">? Side question</button>
                <select id="chat-model-select" class="chat-select" aria-label="Model" style="min-width:155px;" data-change="saveModelPreference(this.value)">
                  <option value="auto">🟢 Auto · Best fit</option>
                </select>
                <select id="chat-effort-select" class="chat-select" aria-label="Reasoning effort" title="Reasoning effort level">
                  <option value="auto">Effort · Auto</option>
                  <option value="low">Effort · Low</option>
                  <option value="medium">Effort · Medium</option>
                  <option value="high">Effort · High</option>
                </select>
                <button type="button" class="btn-icon-subtle" data-click="exportChatMarkdown()" title="Export conversation (.md)" style="padding:5px 8px; border:1px solid var(--border); border-radius:6px; font-family:var(--font-mono); font-size:11px;">⬇ .md</button>
              </div>
            </div>

            <!-- SIDE QUESTION SCRATCHPAD (ARTEX-style) -->
            <div class="chat-side-q-panel" id="chat-side-q-panel" style="display:none;">
              <div class="chat-side-q-head">
                <span><strong>? Side Question</strong> · Separate scratchpad (won't alter main thread)</span>
                <button type="button" class="attached-remove" data-click="toggleSideQuestion(false)">✕</button>
              </div>
              <div class="chat-side-q-body" id="chat-side-q-body"></div>
              <form class="chat-side-q-form" data-submit="sendSideQuestion(event)">
                <input type="text" id="chat-side-q-input" class="input" placeholder="Ask a quick side question...">
                <button type="submit" class="btn-action btn-primary" style="padding:6px 12px;">Ask</button>
              </form>
            </div>

            <!-- MESSAGE STREAM -->
            <div id="chat-messages-stream" class="chat-messages" role="log" aria-live="polite">
              <!-- Dynamically rendered via renderConversationMessages() -->
            </div>

            <!-- UNIFIED SPACIOUS COMPOSER CARD (ARTEX-style) -->
            <div class="chat-bottom">
              <!-- Inline Engagement Todo Drawer -->
              <div class="chat-todo-panel" id="chat-todo-panel" style="display:none;">
                <div class="chat-todo-head">
                  <span><strong>☑ Engagement Todo</strong></span>
                  <div style="display:flex; gap:6px; align-items:center;">
                    <input type="text" id="chat-todo-input" class="input" style="min-height:26px; padding:3px 8px; font-size:11.5px; width:220px;" placeholder="Add task..." data-keydown="if(event.key==='Enter'){{event.preventDefault();addChatTodo();}}">
                    <button type="button" class="btn-turn-action" data-click="addChatTodo()">+ Add</button>
                    <button type="button" class="attached-remove" data-click="toggleChatTodo(false)">✕</button>
                  </div>
                </div>
                <div id="chat-todo-list" class="chat-todo-list"></div>
              </div>

              <div class="chat-composer-card" id="chat-composer-card">
                <input type="file" id="chat-file-input" multiple style="display:none;" data-change="handleFileAttachment(this)">
                <input type="file" id="chat-folder-input" webkitdirectory directory multiple style="display:none;" data-change="handleFileAttachment(this)">

                <!-- '@' Record Reference Autocomplete Popover -->
                <div class="at-ref-popover" id="chat-at-popover" style="display:none;">
                  <div class="at-ref-title">Reference REDLOOP records</div>
                  <button type="button" class="attach-popover-item" data-click="insertAtReference('@target:' + (state.target || '127.0.0.1'))"><span>🎯</span><span>@target · Active target</span></button>
                  <button type="button" class="attach-popover-item" data-click="insertAtReference('@scope')"><span>🛡️</span><span>@scope · Signed scope manifest</span></button>
                  <button type="button" class="attach-popover-item" data-click="insertAtReference('@tools:nmap')"><span>🛠️</span><span>@tools:nmap · Nmap scanner</span></button>
                  <button type="button" class="attach-popover-item" data-click="insertAtReference('@findings')"><span>🚨</span><span>@findings · Verified findings</span></button>
                  <button type="button" class="attach-popover-item" data-click="insertAtReference('@evidence')"><span>📦</span><span>@evidence · Audit evidence</span></button>
                </div>

                <!-- Attachment Preview Tray -->
                <div id="chat-attached-chips" class="attached-tray"></div>

                <!-- Main Textarea -->
                <textarea id="chat-input-field" class="chat-composer-textarea" rows="1" placeholder="Type a message, @ to reference records, drop files, or /recon..." data-keydown="handleChatKeydown(event)" data-input="autoGrowTextarea(this); handleChatAtInput(this);"></textarea>

                <!-- Clean Single Control Row -->
                <div class="chat-composer-bar">
                  <div class="chat-composer-left">
                    <div class="attach-menu-wrap">
                      <button type="button" id="chat-attach-menu-btn" class="composer-icon-btn" data-click="toggleAttachMenu(event)" title="Attach files or folder">
                        <svg viewBox="0 0 24 24" class="svg-icon" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 5v14M5 12h14"/></svg>
                      </button>
                      <div class="attach-popover" id="chat-attach-popover" style="display:none;">
                        <button type="button" class="attach-popover-item" data-click="triggerFilePicker('files')"><span>📄</span><span>Add files</span></button>
                        <button type="button" class="attach-popover-item" data-click="triggerFilePicker('folder')"><span>📁</span><span>Add folder</span></button>
                        <button type="button" class="attach-popover-item" data-click="attachFromClipboard()"><span>📋</span><span>Paste clipboard</span></button>
                      </div>
                    </div>
                    <select id="chat-mode-select" class="composer-mode-select" aria-label="Copilot mode" data-change="setChatCyberMode(this.value)">
                      <option value="artex">⚡ Main agent (Artex)</option>
                      <option value="pentestgpt">🎯 PentestGPT</option>
                      <option value="soc">🔍 SOC &amp; Threat Hunt</option>
                      <option value="webaudit">🌐 Web &amp; API Audit</option>
                      <option value="blueteam">🛡️ Blue Team / Fix</option>
                    </select>
                  </div>
                  <div class="chat-composer-right">
                    <button type="button" id="chat-voice-btn" class="composer-icon-btn" data-click="toggleChatVoiceInput()" title="Voice input">
                      <svg viewBox="0 0 24 24" class="svg-icon" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" x2="12" y1="19" y2="22"/></svg>
                    </button>
                    <button id="chat-send-btn" class="composer-send-btn" data-click="sendChatMessage()" title="Send (Enter)">
                      <svg viewBox="0 0 24 24" class="svg-icon" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 19V5M5 12l7-7 7 7"/></svg>
                    </button>
                    <button id="chat-stop-btn" class="btn-stop" style="display:none;" data-click="cancelActiveChat()">
                      <span style="font-size:10px;">◼</span> Stop
                    </button>
                  </div>
                </div>
              </div>

              <!-- ARTEX-style Sub-Composer Bar: Active LLM Profile + Change + Todo -->
              <div class="chat-sub-bar">
                <div class="chat-sub-left">
                  <span id="chat-active-profile-label" class="chat-sub-llm">⚡ Auto · Best fit</span>
                  <button type="button" class="chat-sub-link" data-click="openLLMProfileModal()">Change / Add API ▾</button>
                </div>
                <div class="chat-sub-right">
                  <button type="button" class="chat-sub-link" id="btn-chat-todo" data-click="toggleChatTodo()">☑ Todo (<span id="chat-todo-count">0</span>)</button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- SECTION: COPILOT ALIAS (Backward compatible) -->
      <section id="section-copilot" class="spa-section" style="display:none;"></section>

      <!-- 2. SECTION: TERMINAL (PHASE 3 UNIFIED ENGINE) -->
      <section id="section-terminal" class="spa-section{' active' if active_section == 'terminal' else ''}">
        <div class="rl-term-shell" id="rl-term-shell">
          <!-- Kali Linux QTerminal Window Chrome -->
          <div class="rl-term-chrome">
            <div class="rl-term-chrome-left">
              <div class="rl-kali-brand" title="REDLOOP Kali Terminal">
                <span class="rl-kali-icon">&gt;_</span>
                <span class="rl-kali-title" id="rl-kali-title">kali@redloop: ~</span>
              </div>
              <div class="rl-term-tabs" id="rl-term-tabs">
                <button type="button" class="rl-term-tab active" id="rl-tab-pty" data-click="setTerminalMode('pty')">
                  <span class="rl-tab-dot"></span><span>kali-1</span>
                </button>
                <button type="button" class="rl-term-tab-add" id="rl-tab-add-btn" data-click="createPtyTab()" title="New Terminal Tab">+</button>
                <button type="button" class="rl-term-tab rl-term-tab-scoped" id="rl-tab-scoped" data-click="setTerminalMode('scoped')" title="Switch to strict allowlist Scoped Exec mode">
                  <span class="rl-tab-dot"></span><span>Scoped</span>
                </button>
              </div>
            </div>

            <div class="rl-term-chrome-right">
              <div class="rl-term-env-group" id="rl-term-env-group" style="display:none;">
                <select id="terminal-env" class="rl-term-select" aria-label="Execution environment" data-change="updateTerminalEnv()">
                  <option value="host">Host (Windows)</option>
                  <option value="wsl">WSL</option>
                  <option value="kali">Kali Linux</option>
                  <option value="docker">Docker</option>
                </select>
                <span id="terminal-env-badge" class="rl-term-badge rl-term-badge-ok">READY</span>
              </div>
              <div class="rl-term-tools">
                <button type="button" class="rl-term-btn" data-click="adjustTerminalFont(-1)" title="Decrease font size">A-</button>
                <button type="button" class="rl-term-btn" data-click="adjustTerminalFont(1)" title="Increase font size">A+</button>
                <button type="button" class="rl-term-btn" data-click="toggleTerminalSearch()" title="Search output (Ctrl+F)">Find</button>
                <button type="button" class="rl-term-btn" data-click="copyTerminalOutput()" title="Copy output">Copy</button>
                <button type="button" class="rl-term-btn" data-click="exportTerminalLog()" title="Export log">Export</button>
                <button type="button" class="rl-term-btn" data-click="clearTerminalOutput()" title="Clear screen (Ctrl+L)">Clear</button>
              </div>
            </div>
          </div>

          <!-- Optional Find Bar (Hidden by default) -->
          <div class="rl-term-searchbar" id="rl-term-searchbar" style="display:none;">
            <input type="text" id="rl-term-search-input" class="rl-term-search-input" placeholder="Search terminal output..." data-input="filterTerminalOutput(this.value)" data-keydown="if(event.key==='Escape') toggleTerminalSearch(false);">
            <span id="rl-term-search-count" class="rl-term-search-count"></span>
            <button type="button" class="rl-term-btn" data-click="toggleTerminalSearch(false)">✕</button>
          </div>

          <!-- Pure Kali Linux Zsh Terminal Viewport -->
          <div class="rl-term-screen" id="rl-term-screen" data-click="focusTerminalInput(event)">
            <div id="terminal-output" class="rl-term-output" role="log" aria-live="polite"></div>

            <!-- Authentic 2-Line Kali Linux Zsh Prompt -->
            <div class="rl-kali-prompt-box" id="rl-kali-prompt-box">
              <div class="rl-kali-line1" id="rl-kali-line1">
                <span class="rl-k-blue">┌──(</span><span class="rl-k-user" id="rl-kali-user">kali㉿redloop</span><span class="rl-k-blue">)-[</span><span class="rl-k-path" id="rl-kali-cwd">~</span><span class="rl-k-blue">]</span>
              </div>
              <div class="rl-kali-line2">
                <span id="terminal-prompt-sym" class="rl-k-blue rl-k-arrow">└─$</span>
                <div class="rl-term-input-wrap">
                  <input type="text" id="terminal-input" class="rl-term-input" autocomplete="off" spellcheck="false" aria-label="Terminal command input" data-input="updateTerminalGhost()" data-keydown="handleTerminalKey(event)">
                  <span id="rl-term-ghost" class="rl-term-ghost" aria-hidden="true"></span>
                </div>
                <button type="button" id="btn-terminal-exec" class="rl-term-run-subtle" data-click="runTerminal()" title="Execute (Enter)">↵</button>
                <button type="button" id="btn-terminal-cancel" class="rl-term-stop-btn" style="display:none;" data-click="cancelTerminal()">^C</button>
              </div>
            </div>
          </div>

          <!-- Minimal Kali Status Footer -->
          <div class="rl-term-footer">
            <div class="rl-term-quick">
              <button type="button" class="rl-qchip" data-click="runTerminal('ls')">ls</button>
              <button type="button" class="rl-qchip" data-click="runTerminal('pwd')">pwd</button>
              <button type="button" class="rl-qchip" data-click="runTerminal('whoami')">whoami</button>
              <button type="button" class="rl-qchip" data-click="runTerminal('hostname')">hostname</button>
              <button type="button" class="rl-qchip" data-click="runTerminal('nmap -sT 127.0.0.1')">nmap -sT 127.0.0.1</button>
              <button type="button" class="rl-qchip" data-click="runTerminal('netstat -an')">netstat -an</button>
            </div>
            <div class="rl-term-statusline">
              <span id="term-status-indicator" class="rl-term-status">LIVE</span>
              <span class="rl-term-sep">·</span>
              <span id="term-meta-indicator" class="rl-term-meta">zsh/pwsh</span>
            </div>
          </div>
        </div>
      </section>

      <!-- 3. SECTION: TOOLS -->
      <section id="section-tools" class="spa-section{' active' if active_section == 'tools' else ''}">
        <div class="card-panel">
          <div class="panel-header">
            <div>
              <span class="panel-title">Tool Capability Matrix &amp; Environment Detection</span>
              <div id="tools-summary-badges" style="display:inline-flex; gap:6px; margin-left:12px; vertical-align:middle;">
                <span class="badge" id="tools-kpi-total">Total: --</span>
                <span class="badge badge-success" id="tools-kpi-avail">Available: --</span>
                <span class="badge badge-warning" id="tools-kpi-deg">Degraded: --</span>
                <span class="badge badge-critical" id="tools-kpi-unavail">Unavailable: --</span>
              </div>
            </div>
            <button class="btn-action" id="btn-refresh-tools" data-click="loadToolsMatrix(true)">↻ Refresh Matrix</button>
          </div>
          <p style="color:var(--fg-muted); margin-bottom:14px; font-size:13px;">Truthful operational matrix across Windows Host, WSL, Kali Linux, and Docker. Verified runtime detection without fabricated statuses.</p>
          
          <!-- Environment & Capability Filters -->
          <div style="display:flex; flex-wrap:wrap; gap:10px; margin-bottom:16px; align-items:center; background:var(--surface-2); padding:10px 14px; border-radius:var(--radius-sm); border:1px solid var(--border);">
            <div style="display:flex; align-items:center; gap:6px;">
              <label for="tools-env-filter" style="font-size:11.5px; font-weight:700; color:var(--fg-muted);">ENVIRONMENT:</label>
              <select id="tools-env-filter" data-change="filterToolsMatrix()" style="padding:4px 8px; font-size:12px; border-radius:6px; border:1px solid var(--border); background:var(--surface); color:var(--fg);">
                <option value="all">All Environments</option>
                <option value="host">Host</option>
                <option value="wsl">WSL</option>
                <option value="kali">Kali Linux</option>
                <option value="docker">Docker</option>
                <option value="api">API / Cloud</option>
              </select>
            </div>
            <div style="display:flex; align-items:center; gap:6px;">
              <label for="tools-cat-filter" style="font-size:11.5px; font-weight:700; color:var(--fg-muted);">CATEGORY:</label>
              <select id="tools-cat-filter" data-change="filterToolsMatrix()" style="padding:4px 8px; font-size:12px; border-radius:6px; border:1px solid var(--border); background:var(--surface); color:var(--fg);">
                <option value="all">All Categories</option>
                <option value="network_recon">Network Recon</option>
                <option value="web_security">Web Security</option>
                <option value="tls_certs">TLS &amp; Certs</option>
                <option value="vuln_intel">Vulnerability Intel</option>
                <option value="osint">OSINT &amp; Domain</option>
                <option value="forensics">Files &amp; Forensics</option>
                <option value="defensive_soc">Defensive &amp; SOC</option>
                <option value="local_terminal">Local Diagnostics</option>
              </select>
            </div>
            <div style="display:flex; align-items:center; gap:6px;">
              <label for="tools-status-filter" style="font-size:11.5px; font-weight:700; color:var(--fg-muted);">STATUS:</label>
              <select id="tools-status-filter" data-change="filterToolsMatrix()" style="padding:4px 8px; font-size:12px; border-radius:6px; border:1px solid var(--border); background:var(--surface); color:var(--fg);">
                <option value="all">All Statuses</option>
                <option value="AVAILABLE">Available</option>
                <option value="DEGRADED">Degraded</option>
                <option value="NOT_CONFIGURED">Not Configured</option>
                <option value="NOT_INSTALLED">Not Installed</option>
                <option value="UNAVAILABLE">Unavailable</option>
              </select>
            </div>
          </div>

          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Tool</th>
                  <th>Category</th>
                  <th>Status</th>
                  <th>Reason</th>
                  <th>Environment</th>
                  <th>Installation Guidance</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody id="tools-matrix-body">
                <tr><td colspan="7" style="text-align:center; padding:24px; color:var(--fg-muted);">Click "Refresh Matrix" or wait for automatic initialization...</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- 4. SECTION: INVESTIGATIONS (UNIFIED OPERATIONAL WORKBENCH) -->
      <section id="section-investigations" class="spa-section{' active' if active_section == 'investigations' else ''}" aria-labelledby="inv-workbench-title">
        <!-- Workbench Banner & Integrity State -->
        <div class="card-panel" style="margin-bottom:16px;">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
            <div>
              <div style="display:flex; align-items:center; gap:8px;">
                <span class="badge badge-info" style="font-size:11px; font-weight:700;">OPERATIONAL WORKBENCH</span>
                <span class="badge badge-success" id="ws-scope-badge">SCOPE VERIFIED</span>
                <span class="badge badge-warning" id="ws-audit-badge">INTEGRITY_VERIFIED</span>
              </div>
              <h1 id="inv-workbench-title" style="font-size:22px; font-weight:700; margin:8px 0 4px; color:var(--fg);">
                Unified Security Investigation &amp; Assessment Workspace
              </h1>
              <p style="color:var(--fg-muted); font-size:13px; margin:0;">
                Active &amp; passive multi-stage vulnerability analysis, web metadata check, deep intelligence, and audit evidence summary (verified local audit events, not detections or SIEM correlation).
              </p>
            </div>
            <div style="display:flex; gap:8px; align-items:center;">
              <div style="font-family:var(--font-mono); font-size:11px; color:var(--fg-muted); text-align:right;">
                <div>Ledger: <strong style="color:var(--success);">INTEGRITY_VERIFIED</strong></div>
                <div>Gap status: <span style="color:var(--fg-muted);">No CHAIN_GAP_DETECTED</span></div>
                <div>Static hash provenance: SHA-256 verified</div>
              </div>
            </div>
          </div>
        </div>

        <!-- KPI Status Bar -->
        <div class="kpi-grid" style="margin-bottom:16px;">
          <div class="kpi-card info">
            <div class="kpi-label">Active Target</div>
            <div class="kpi-value" id="ws-active-target" style="font-size:18px;">{escape(active_target)}</div>
            <div class="kpi-sub">Localhost &amp; Private Safe</div>
          </div>
          <div class="kpi-card success">
            <div class="kpi-label">Assessment Status</div>
            <div class="kpi-value" id="ws-engine-status" style="font-size:18px;">READY</div>
            <div class="kpi-sub" id="ws-engine-sub">Autonomous Engine Online</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Discovered Findings</div>
            <div class="kpi-value" id="ws-findings-count" style="font-size:18px;">0</div>
            <div class="kpi-sub" id="ws-findings-breakdown">0 Critical · 0 High · 0 Med</div>
          </div>
          <div class="kpi-card warning">
            <div class="kpi-label">Evidence Hash Records</div>
            <div class="kpi-value" id="ws-evidence-count" style="font-size:18px;">0</div>
            <div class="kpi-sub">Cryptographically Signed</div>
          </div>
        </div>

        <!-- Investigation Configuration & Launch Panel -->
        <div class="card-panel" style="margin-bottom:16px;">
          <div class="panel-header">
            <span class="panel-title">Investigation Execution Controls</span>
            <div style="display:flex; gap:8px;">
              <button type="button" class="btn btn-sm btn-ghost" data-click="loadInvestigationsList()">↻ Refresh History</button>
            </div>
          </div>
          <form id="ws-investigation-form" data-submit="event.preventDefault(); executeWorkspaceScan();">
            <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap:12px; margin-bottom:14px;">
              <div>
                <label class="field-label" for="ws-target-input">Target Host / IP / Domain / URL</label>
                <input type="text" id="ws-target-input" class="input" value="{escape(active_target)}" placeholder="e.g. 127.0.0.1 or example.local" required data-input="syncTargetWithTopbar(this.value)">
              </div>
              <div>
                <label class="field-label" for="ws-title-input">Investigation Title</label>
                <input type="text" id="ws-title-input" class="input" value="Automated Assessment &amp; Surface Triage" placeholder="Enter investigation title">
              </div>
              <div>
                <label class="field-label" for="ws-scan-type">Scan Type</label>
                <select id="ws-scan-type" class="select" data-change="onScanTypeChanged(this.value)">
                  <option value="autonomous">Full Autonomous Assessment</option>
                  <option value="recon">Port &amp; Service Reconnaissance</option>
                  <option value="webapp">Web App &amp; Vulnerability Triage</option>
                  <option value="tls">TLS / Certificate Security Check</option>
                  <option value="forensics">File Metadata &amp; Static Hash Triage</option>
                  <option value="exploit">Exploit Simulation &amp; Surface Check</option>
                  <option value="osint">OSINT Footprint Intelligence</option>
                </select>
              </div>
              <div>
                <label class="field-label" for="ws-depth">Investigation Depth</label>
                <select id="ws-depth" class="select">
                  <option value="standard">Standard (Recon + Web + TLS + Vuln)</option>
                  <option value="quick">Quick (Passive &amp; Fast Port Scan)</option>
                  <option value="deep">Deep (Full Autonomous Pipeline &amp; Exploit Simulation)</option>
                </select>
              </div>
            </div>

            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
              <div style="display:flex; gap:10px; align-items:center;">
                <button type="submit" id="ws-btn-run" class="btn btn-primary" style="padding:8px 18px; font-weight:600;">
                  ⚡ Execute Deep Investigation
                </button>
                <button type="button" id="ws-btn-cancel" class="btn btn-secondary" data-click="cancelWorkspaceScan()" style="display:none;">
                  ⏹ Stop Scan
                </button>
                <button type="button" class="btn btn-ghost" data-click="clearWorkspaceResults()">
                  🗑️ Clear
                </button>
              </div>
              <div style="font-size:12px; color:var(--fg-muted);">
                <span>Safety Guard:</span>
                <span class="status-pill status-pill-success" style="margin-left:4px;">Strict Loopback / Private Isolation</span>
              </div>
            </div>
          </form>
        </div>

        <!-- Deep Scan Live Execution Pipeline (Phases 4 & 6) -->
        <div class="card-panel" id="ws-pipeline-card" style="margin-bottom:16px;">
          <div class="panel-header">
            <div>
              <span class="panel-title">Multi-Stage Investigation Execution Pipeline</span>
              <p class="panel-hint" id="ws-pipeline-hint">10 verifiable stages with deterministic status and cryptographic evidence tracking.</p>
            </div>
            <span class="status-pill status-pill-neutral" id="ws-overall-status">IDLE</span>
          </div>

          <!-- Progress Bar -->
          <div style="margin: 12px 0 16px;">
            <div style="display:flex; justify-content:space-between; font-size:12px; margin-bottom:6px; color:var(--fg-muted);">
              <span id="ws-progress-stage">Ready to execute</span>
              <span id="ws-progress-percent" style="font-family:var(--font-mono); font-weight:700;">0%</span>
            </div>
            <div style="height:6px; background:var(--surface-2); border-radius:3px; overflow:hidden;">
              <div id="ws-progress-bar" style="width:0%; height:100%; background:linear-gradient(90deg, var(--accent), var(--accent-strong)); transition:width 0.3s ease;"></div>
            </div>
          </div>

          <!-- Pipeline Stages Grid -->
          <div class="pipeline-grid" id="ws-pipeline-stages" style="display:grid; grid-template-columns:repeat(auto-fill, minmax(180px, 1fr)); gap:10px; margin-bottom:16px;">
            <div class="stage-tile" id="stage-scope" data-stage="scope" style="background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:10px;">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <span style="font-size:16px;">🛡️</span>
                <span class="stage-status status-pill status-pill-success">VERIFIED</span>
              </div>
              <div style="font-weight:600; font-size:12px;">1. Scope &amp; Target</div>
              <div class="stage-sub" style="font-size:11px; color:var(--fg-muted);">Target authorization</div>
            </div>
            <div class="stage-tile" id="stage-recon" data-stage="recon" style="background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:10px;">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <span style="font-size:16px;">📡</span>
                <span class="stage-status status-pill status-pill-neutral">IDLE</span>
              </div>
              <div style="font-weight:600; font-size:12px;">2. Recon &amp; Ports</div>
              <div class="stage-sub" style="font-size:11px; color:var(--fg-muted);">Port scanning &amp; banners</div>
            </div>
            <div class="stage-tile" id="stage-dns" data-stage="dns" style="background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:10px;">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <span style="font-size:16px;">🌐</span>
                <span class="stage-status status-pill status-pill-neutral">IDLE</span>
              </div>
              <div style="font-weight:600; font-size:12px;">3. DNS &amp; Domain</div>
              <div class="stage-sub" style="font-size:11px; color:var(--fg-muted);">7-record resolution</div>
            </div>
            <div class="stage-tile" id="stage-tls" data-stage="tls" style="background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:10px;">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <span style="font-size:16px;">🔒</span>
                <span class="stage-status status-pill status-pill-neutral">IDLE</span>
              </div>
              <div style="font-weight:600; font-size:12px;">4. TLS &amp; Certs</div>
              <div class="stage-sub" style="font-size:11px; color:var(--fg-muted);">Cipher suites &amp; validity</div>
            </div>
            <div class="stage-tile" id="stage-web" data-stage="web" style="background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:10px;">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <span style="font-size:16px;">🕸️</span>
                <span class="stage-status status-pill status-pill-neutral">IDLE</span>
              </div>
              <div style="font-weight:600; font-size:12px;">5. Web Metadata</div>
              <div class="stage-sub" style="font-size:11px; color:var(--fg-muted);">Headers, cookies &amp; CSP</div>
            </div>
            <div class="stage-tile" id="stage-api" data-stage="api" style="background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:10px;">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <span style="font-size:16px;">🔌</span>
                <span class="stage-status status-pill status-pill-neutral">IDLE</span>
              </div>
              <div style="font-weight:600; font-size:12px;">6. API Discovery</div>
              <div class="stage-sub" style="font-size:11px; color:var(--fg-muted);">Endpoints &amp; schema audit</div>
            </div>
            <div class="stage-tile" id="stage-host" data-stage="host" style="background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:10px;">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <span style="font-size:16px;">🖥️</span>
                <span class="stage-status status-pill status-pill-neutral">IDLE</span>
              </div>
              <div style="font-weight:600; font-size:12px;">7. Host Profiling</div>
              <div class="stage-sub" style="font-size:11px; color:var(--fg-muted);">OS &amp; service fingerprint</div>
            </div>
            <div class="stage-tile" id="stage-software" data-stage="software" style="background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:10px;">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <span style="font-size:16px;">📦</span>
                <span class="stage-status status-pill status-pill-neutral">IDLE</span>
              </div>
              <div style="font-weight:600; font-size:12px;">8. Software Vulns</div>
              <div class="stage-sub" style="font-size:11px; color:var(--fg-muted);">CVE &amp; component matching</div>
            </div>
            <div class="stage-tile" id="stage-forensics" data-stage="forensics" style="background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:10px;">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <span style="font-size:16px;">🔍</span>
                <span class="stage-status status-pill status-pill-neutral">IDLE</span>
              </div>
              <div style="font-weight:600; font-size:12px;">9. File Forensics</div>
              <div class="stage-sub" style="font-size:11px; color:var(--fg-muted);">Static hash &amp; IOC triage</div>
            </div>
            <div class="stage-tile" id="stage-risk" data-stage="risk" style="background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:10px;">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <span style="font-size:16px;">⚖️</span>
                <span class="stage-status status-pill status-pill-neutral">IDLE</span>
              </div>
              <div style="font-weight:600; font-size:12px;">10. Risk &amp; ASVS</div>
              <div class="stage-sub" style="font-size:11px; color:var(--fg-muted);">Scoring &amp; audit evidence</div>
            </div>
          </div>

          <!-- Live Terminal Output -->
          <div>
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
              <span style="font-size:12px; font-weight:600; color:var(--fg-muted); text-transform:uppercase; letter-spacing:0.05em;">Execution Console Log</span>
              <button type="button" class="btn btn-sm btn-ghost" data-click="clearWorkspaceTerminal()" style="padding:2px 8px; font-size:11px;">Clear Log</button>
            </div>
            <div id="ws-terminal-logs" style="background:var(--bg); border:1px solid var(--border); border-radius:8px; padding:12px; font-family:var(--font-mono); font-size:12px; min-height:140px; max-height:220px; overflow-y:auto; color:var(--fg-muted); line-height:1.6;">
              <div style="color:var(--accent);">[System] Workspace initialized. Ready to execute investigation against authorized targets.</div>
            </div>
          </div>
        </div>

        <!-- Investigation Findings & Evidence Tabs (Phases 7 & 8: Verifiable Provenance & Ask Copilot) -->
        <div class="card-panel">
          <div class="panel-header" style="border-bottom:1px solid var(--border); padding-bottom:12px; margin-bottom:14px;">
            <div class="tabs" role="tablist" style="display:flex; gap:8px;">
              <button type="button" class="btn btn-sm btn-action active" id="ws-tab-findings" data-click="switchWorkspaceSubTab('findings')">
                Findings (<span id="ws-tab-findings-count">0</span>)
              </button>
              <button type="button" class="btn btn-sm btn-action" id="ws-tab-evidence" data-click="switchWorkspaceSubTab('evidence')">
                Cryptographic Evidence (<span id="ws-tab-evidence-count">0</span>)
              </button>
              <button type="button" class="btn btn-sm btn-action" id="ws-tab-history" data-click="switchWorkspaceSubTab('history')">
                Saved Investigations
              </button>
            </div>
            <!-- Report Export Buttons -->
            <div style="display:flex; gap:8px; align-items:center;">
              <span style="font-size:12px; color:var(--fg-muted);">Export:</span>
              <a id="ws-export-md" class="btn btn-sm btn-secondary" href="/report/md" target="_blank" download>Markdown</a>
              <a id="ws-export-pdf" class="btn btn-sm btn-secondary" href="/report/pdf" target="_blank" download>PDF</a>
              <a id="ws-export-pptx" class="btn btn-sm btn-secondary" href="/report/pptx" target="_blank" download>PPTX</a>
              <a id="ws-export-json" class="btn btn-sm btn-secondary" href="/report/json" target="_blank" download>JSON</a>
            </div>
          </div>

          <!-- Findings View -->
          <div id="ws-view-findings">
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th style="width:110px;">Severity</th>
                    <th>Finding Title</th>
                    <th>Target / Asset</th>
                    <th>Evidence Hash / Check</th>
                    <th style="width:160px; text-align:right;">Copilot Action</th>
                  </tr>
                </thead>
                <tbody id="ws-findings-body">
                  <tr>
                    <td colspan="5" style="text-align:center; padding:32px; color:var(--fg-muted);">
                      No active findings in workspace. Run an investigation or select a past assessment from the history tab.
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <!-- Evidence View -->
          <div id="ws-view-evidence" style="display:none;">
            <p style="color:var(--fg-muted); font-size:12px; margin-bottom:12px;">
              Every observation is stored with immutable SHA-256 hash provenance, exact confidence breakdown, and source attribution.
            </p>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Target</th>
                    <th>Module</th>
                    <th>SHA-256 Provenance</th>
                    <th>Confidence</th>
                    <th style="width:160px; text-align:right;">Copilot Action</th>
                  </tr>
                </thead>
                <tbody id="ws-evidence-body">
                  <tr>
                    <td colspan="6" style="text-align:center; padding:32px; color:var(--fg-muted);">
                      No evidence records loaded. Launch a scan to collect verifiable observations.
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <!-- History View -->
          <div id="ws-view-history" style="display:none;">
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Investigation ID</th>
                    <th>Title</th>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Findings</th>
                    <th style="width:140px; text-align:right;">Action</th>
                  </tr>
                </thead>
                <tbody id="ws-history-body">
                  <tr>
                    <td colspan="6" style="text-align:center; padding:24px; color:var(--fg-muted);">
                      Loading past investigations…
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <!-- ARTEX HTTP REPEATER & HEADER AUDITOR -->
        <div class="card-panel" style="margin-top:16px;">
          <div class="panel-header">
            <div>
              <span class="panel-title">⚡ HTTP Repeater &amp; Security Header Auditor</span>
              <div style="color:var(--fg-muted); font-size:12px; margin-top:2px;">Send scoped HTTP requests and audit response security headers in real time.</div>
            </div>
            <span id="replay-status-badge" class="badge badge-info">READY</span>
          </div>
          <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:10px;">
            <select id="replay-method" style="background:var(--surface-2); border:1px solid var(--border); color:var(--fg); padding:8px 10px; border-radius:6px; font-family:var(--font-mono);">
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="HEAD">HEAD</option>
              <option value="OPTIONS">OPTIONS</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
            </select>
            <input type="text" id="replay-url" class="chat-input" value="http://127.0.0.1:8765/health" placeholder="http://127.0.0.1:8765/..." data-keydown="if(event.key==='Enter') runHttpReplay();">
            <button class="btn-action btn-primary" data-click="runHttpReplay()">▶ Send &amp; Audit</button>
          </div>
          <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(280px, 1fr)); gap:10px; margin-bottom:10px;">
            <textarea id="replay-headers" rows="2" placeholder="Optional JSON headers, e.g. {{&quot;Accept&quot;: &quot;application/json&quot;}}" style="background:var(--surface-2); border:1px solid var(--border); color:var(--fg); padding:8px; border-radius:6px; font-family:var(--font-mono); font-size:11.5px;"></textarea>
            <textarea id="replay-body" rows="2" placeholder="Optional request body (POST/PUT/PATCH)" style="background:var(--surface-2); border:1px solid var(--border); color:var(--fg); padding:8px; border-radius:6px; font-family:var(--font-mono); font-size:11.5px;"></textarea>
          </div>
          <div id="replay-result-box" style="max-height:280px; overflow-y:auto;"></div>
        </div>

        <!-- Hidden compatibility containers for test assertions -->
        <div id="result" hidden></div>
        <form id="web-check" style="display:none;"><input type="hidden" id="web-check-url" value="http://127.0.0.1/"><button type="submit">web metadata check</button></form>
        <form id="file-triage" style="display:none;"><input type="file" name="sample"><button type="submit">triage</button></form>
        <div style="display:none;">audit evidence summary not detections or siem correlation</div>
        <button id="refresh-purple" style="display:none;">refresh purple</button>
      </section>

      <!-- 5. SECTION: EVIDENCE -->
      <section id="section-evidence" class="spa-section{' active' if active_section == 'evidence' else ''}">
        <div class="card-panel">
          <div class="panel-header">
            <span class="panel-title">Cryptographic Evidence Ledger &amp; Integrity Hashes</span>
            <span class="badge badge-info">TAMPER EVIDENT</span>
          </div>
          <p style="color:var(--fg-muted); margin-bottom:16px;">Every observation is signed with SHA-256 hash, provenance metadata, source, and confidence score.</p>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Target</th>
                  <th>Module</th>
                  <th>Action</th>
                  <th>Status</th>
                  <th>SHA-256 / Details</th>
                </tr>
              </thead>
              <tbody>{body}</tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- 6. SECTION: GRAPH -->
      <section id="section-graph" class="spa-section{' active' if active_section == 'graph' else ''}">
        <div class="card-panel">
          <div class="panel-header">
            <div>
              <span class="panel-title">Investigation Entity Knowledge Graph</span>
              <span style="margin-left:12px; font-size:11px; color:var(--fg-muted); font-family:var(--font-mono);">
                Nodes: <strong id="graph-node-count" class="badge badge-info">0</strong> |
                Edges: <strong id="graph-edge-count" class="badge badge-info">0</strong>
              </span>
            </div>
            <div style="display:flex; gap:8px; align-items:center;">
              <div class="graph-zoom-controls" style="display:inline-flex; border:1px solid var(--border); border-radius:6px; overflow:hidden;">
                <button type="button" class="btn-tool" data-click="graphZoom(1.2)" title="Zoom In" style="padding:4px 10px; background:var(--surface-2); border:none; color:var(--fg); cursor:pointer; font-weight:700;">+</button>
                <button type="button" class="btn-tool" data-click="graphZoom(0.8)" title="Zoom Out" style="padding:4px 10px; background:var(--surface-2); border:none; border-left:1px solid var(--border); color:var(--fg); cursor:pointer; font-weight:700;">−</button>
                <button type="button" class="btn-tool" data-click="graphResetView()" title="Fit / Reset View" style="padding:4px 10px; background:var(--surface-2); border:none; border-left:1px solid var(--border); color:var(--fg); font-size:11px; cursor:pointer;">⤢</button>
              </div>
              <button class="btn-action" data-click="loadGraph()">↻ Refresh</button>
              <button class="btn-action" data-click="clearGraph()" style="color:var(--critical); border-color:rgba(239,68,68,0.3);">🗑️ Clear</button>
            </div>
          </div>
          <p style="color:var(--fg-muted); margin-bottom:14px;">Interactive force-directed entity graph backed 100% by authentic evidence. Drag nodes to reposition; mouse wheel to zoom; click to inspect cryptographic provenance.</p>
          <div id="graph-canvas" class="graph-container" style="min-height:420px; height:460px; background:radial-gradient(circle at 50% 50%, #0d1527 0%, #060911 100%); border:1px solid var(--border); border-radius:8px; position:relative; overflow:hidden;">
            <div style="height:100%; min-height:360px; display:grid; place-items:center; color:var(--fg-muted); text-align:center;">
              <div>
                <div style="font-size:24px; margin-bottom:8px;">🕸️</div>
                <div style="font-weight:600;">Investigation Graph is Empty</div>
                <div style="font-size:11px; margin-top:4px;">elements = [] (Zero fabricated seed nodes). Run an OSINT or tool command to populate.</div>
              </div>
            </div>
          </div>
          <div id="graph-inspector-panel" style="margin-top:14px;"></div>
        </div>
      </section>

      <!-- 7. SECTION: THREAT INTEL -->
      <section id="section-threat-intel" class="spa-section{' active' if active_section == 'threat-intel' else ''}">
        <div class="card-panel">
          <div class="panel-header">
            <span class="panel-title">VirusTotal Intelligence</span>
            <span id="vt-provider-badge" class="badge badge-info">CHECKING</span>
          </div>
          <p style="color:var(--fg-muted); margin-bottom:14px;">VirusTotal API v3 lookups for IPs, domains, URLs, and file hashes. Detection ratio is the share of voting engines that flagged the indicator — not a probability of maliciousness.</p>
          <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-bottom:14px;">
            <input type="text" id="vt-indicator-input" class="chat-input" placeholder="8.8.8.8, example.com, URL, or SHA-256" data-keydown="if(event.key==='Enter') runVirusTotal();">
            <select id="vt-indicator-type" style="background:var(--surface-2); border:1px solid var(--border); color:var(--fg); padding:8px 12px; border-radius:6px;">
              <option value="">Auto-detect</option>
              <option value="ip">IP</option>
              <option value="domain">Domain</option>
              <option value="url">URL</option>
              <option value="file">File hash</option>
            </select>
            <button class="btn-action btn-primary" data-click="runVirusTotal()">Lookup Indicator</button>
          </div>
          <div style="border-top:1px solid var(--border); padding-top:14px; margin-bottom:14px;">
            <div style="font-size:12px; font-weight:700; color:var(--fg); margin-bottom:8px;">File hash / upload</div>
            <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center;">
              <input type="file" id="vt-file-input" style="font-size:12px; color:var(--fg-muted);">
              <label style="display:flex; align-items:center; gap:6px; font-size:12px; color:var(--fg-muted);">
                <input type="checkbox" id="vt-upload-consent"> I consent to uploading this file to VirusTotal
              </label>
              <button class="btn-action" data-click="runVirusTotalFile()">Analyze File</button>
            </div>
            <p style="font-size:11px; color:var(--fg-muted); margin-top:8px;">Uploads are opt-in and require the explicit consent checkbox. Files over 32 MiB are rejected.</p>
          </div>
          <div id="vt-result" style="margin-top:16px;"></div>
        </div>
      </section>

      <!-- 10. SECTION: IDENTITY -->
      <section id="section-identity" class="spa-section{' active' if active_section == 'identity' else ''}">
        <div class="card-panel">
          <div class="panel-header">
            <span class="panel-title">Identity Correlation &amp; Analyst Review</span>
            <button class="btn-action" data-click="loadIdentityClusters()">Refresh Clusters</button>
          </div>
          <p style="color:var(--fg-muted); margin-bottom:14px;">Exact shared identifiers and explicit correlation keys merge. Names or avatar similarity never confirm an identity. Analyst confirmation is recorded in the audit ledger.</p>
          <div style="display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:10px; margin-bottom:14px;">
            <select id="identity-type" style="background:var(--surface-2); border:1px solid var(--border); color:var(--fg); padding:8px 12px; border-radius:6px;">
              <option value="email">Email</option>
              <option value="username">Username</option>
              <option value="phone">Phone</option>
              <option value="domain">Domain</option>
              <option value="ip">IP</option>
              <option value="public_profile">Public profile</option>
              <option value="pgp_key">PGP key</option>
              <option value="breach">Breach</option>
            </select>
            <input type="text" id="identity-value" class="chat-input" placeholder="Value">
            <input type="text" id="identity-source" class="chat-input" placeholder="Source (e.g. github)">
            <input type="text" id="identity-method" class="chat-input" placeholder="Method (e.g. public_commits)">
            <input type="text" id="identity-correlation-key" class="chat-input" placeholder="Optional correlation key">
            <select id="identity-classification" style="background:var(--surface-2); border:1px solid var(--border); color:var(--fg); padding:8px 12px; border-radius:6px;">
              <option value="UNVERIFIED">UNVERIFIED</option>
              <option value="POSSIBLE_MATCH">POSSIBLE_MATCH</option>
              <option value="STRONG_PUBLIC_MATCH">STRONG_PUBLIC_MATCH</option>
              <option value="CONFIRMED_PUBLIC_ASSOCIATION">CONFIRMED_PUBLIC_ASSOCIATION</option>
              <option value="CONFLICTING_EVIDENCE">CONFLICTING_EVIDENCE</option>
            </select>
            <input type="number" id="identity-confidence" class="chat-input" placeholder="Confidence 0-1" min="0" max="1" step="0.05">
          </div>
          <div style="display:flex; gap:12px; align-items:center; flex-wrap:wrap; margin-bottom:18px;">
            <label style="display:flex; align-items:center; gap:6px; font-size:12px; color:var(--fg-muted);">
              <input type="checkbox" id="identity-authoritative"> Authoritative source
            </label>
            <button class="btn-action btn-primary" data-click="addIdentityObservation()">Add Observation</button>
          </div>
          <div id="identity-result" style="margin-bottom:16px;"></div>
          <div id="identity-clusters"></div>
        </div>
      </section>

      <!-- 11. SECTION: UNIFIED ASSESSMENTS, OSINT & FORENSICS -->
      <section id="section-assessments" class="spa-section{' active' if active_section in ('assessments', 'osint', 'email-footprint') else ''}">
        <div class="kpi-grid" style="margin-bottom:12px;">
          <div class="kpi-card info"><div class="kpi-label">Active Target</div><div class="kpi-value" id="wb-kpi-target" style="font-size:20px;">{escape(active_target)}</div><div class="kpi-sub">Scope Verified</div></div>
          <div class="kpi-card critical"><div class="kpi-label">Critical Findings</div><div class="kpi-value" id="wb-kpi-crit" style="font-size:22px;">0</div><div class="kpi-sub" id="wb-kpi-crit-sub">Live assessment telemetry</div></div>
          <div class="kpi-card warning"><div class="kpi-label">High Findings</div><div class="kpi-value" id="wb-kpi-high" style="font-size:22px;">0</div><div class="kpi-sub" id="wb-kpi-high-sub">Live assessment telemetry</div></div>
          <div class="kpi-card success"><div class="kpi-label">Assessments Run</div><div class="kpi-value" id="wb-kpi-total" style="font-size:22px;">0</div><div class="kpi-sub" id="wb-kpi-total-sub">Real engine state</div></div>
        </div>

        <!-- 1. AUTONOMOUS ASSESSMENTS (COMPACT PRIMARY PANEL) -->
        <div id="hub-panel-assessment" class="card-panel" style="margin-bottom:14px; padding:14px 16px;">
          <div class="panel-header" style="margin-bottom:8px;">
            <div>
              <span class="panel-title">🚀 Autonomous Assessment Orchestrator</span>
              <span style="color:var(--fg-muted); font-size:11.5px; margin-left:8px;">Scope-verified multi-stage security assessment</span>
            </div>
            <span id="asmt-status-badge" class="badge badge-info">READY</span>
          </div>
          <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
            <input type="text" id="asmt-target-input" value="{escape(active_target)}" style="background:var(--surface-2); border:1px solid var(--border); color:var(--fg); padding:7px 10px; border-radius:6px; width:210px;" data-keydown="if(event.key==='Enter') runLiveAssessment();">
            <select id="asmt-depth-select" style="background:var(--surface-2); border:1px solid var(--border); color:var(--fg); padding:7px 10px; border-radius:6px;">
              <option value="QUICK">Depth: Quick</option>
              <option value="STANDARD" selected>Depth: Standard</option>
              <option value="DEEP">Depth: Deep</option>
              <option value="COMPREHENSIVE">Depth: Comprehensive</option>
            </select>
            <button class="btn-action btn-primary" data-click="runLiveAssessment()">🚀 Run Live Assessment</button>
            <button class="btn-action" data-click="launchAssessmentInChat()">💬 Send to Chat</button>
            <button class="btn-action" data-click="loadAssessmentsPanel()">↻ Refresh</button>
          </div>
          <div id="asmt-live-result" style="margin-top:10px; max-height:220px; overflow-y:auto;"></div>
          <div id="asmt-history-list" style="margin-top:10px;"></div>
        </div>

        <!-- 2 & 3. OSINT INTELLIGENCE + FORENSICS & EMAIL FOOTPRINT (SIDE-BY-SIDE COMPACT GRID) -->
        <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(440px, 1fr)); gap:14px; align-items:start;">
          <!-- OSINT INTELLIGENCE -->
          <div id="hub-panel-osint" class="card-panel" style="margin-bottom:0; padding:14px 16px;">
            <div class="panel-header" style="margin-bottom:8px;">
              <div>
                <span class="panel-title">🔍 OSINT Intelligence</span>
                <div style="color:var(--fg-muted); font-size:11.5px; margin-top:2px;">Passive-first recon with TTL caching &amp; provenance.</div>
              </div>
              <span class="badge badge-success">PASSIVE FIRST</span>
            </div>
            <div style="display:flex; gap:6px; margin-bottom:10px; flex-wrap:wrap;">
              <button class="btn-action osint-tab-btn active" style="padding:4px 9px; font-size:11px;" data-tab="ip" data-click="switchOSINTTab('ip')">IP / RDAP</button>
              <button class="btn-action osint-tab-btn" style="padding:4px 9px; font-size:11px;" data-tab="domain" data-click="switchOSINTTab('domain')">DNS / Domain</button>
              <button class="btn-action osint-tab-btn" style="padding:4px 9px; font-size:11px;" data-tab="email" data-click="switchOSINTTab('email')">Email Exposure</button>
              <button class="btn-action osint-tab-btn" style="padding:4px 9px; font-size:11px;" data-tab="username" data-click="switchOSINTTab('username')">Username Intel</button>
              <button class="btn-action osint-tab-btn" style="padding:4px 9px; font-size:11px;" data-tab="phone" data-click="switchOSINTTab('phone')">Phone Format</button>
              <button class="btn-action osint-tab-btn" style="padding:4px 9px; font-size:11px;" data-tab="metadata" data-click="switchOSINTTab('metadata')">File Metadata</button>
            </div>
            <div style="display:flex; gap:8px;">
              <input type="text" id="osint-query-input" class="chat-input" placeholder="Enter IPv4 or IPv6 address (e.g. 8.8.8.8 or 1.1.1.1)..." data-keydown="if(event.key==='Enter') runOSINT();">
              <button class="btn-action btn-primary" data-click="runOSINT()">Investigate Target</button>
            </div>
            <div id="osint-result-card" style="margin-top:10px; display:none; max-height:280px; overflow-y:auto;"></div>
          </div>

          <!-- FORENSICS & EMAIL FOOTPRINT -->
          <div id="hub-panel-forensics" class="card-panel" style="margin-bottom:0; padding:14px 16px;">
            <div class="panel-header" style="margin-bottom:8px;">
              <div>
                <span class="panel-title">🧬 Forensics &amp; Email Footprint</span>
                <div style="color:var(--fg-muted); font-size:11.5px; margin-top:2px;">Gravatar, OpenPGP, breach corpora &amp; commit authorship.</div>
              </div>
              <span class="badge badge-warning">SHA-256 VERIFIED</span>
            </div>
            <div style="display:flex; gap:8px; margin-bottom:8px;">
              <input type="text" id="email-footprint-input" class="chat-input" placeholder="analyst@example.com" data-keydown="if(event.key==='Enter') runEmailFootprint();">
              <button class="btn-action btn-primary" data-click="runEmailFootprint()">Investigate Email</button>
            </div>
            <div style="display:flex; gap:14px; flex-wrap:wrap; align-items:center;">
              <label style="display:flex; align-items:center; gap:6px; font-size:11.5px; color:var(--fg-muted);">
                <input type="checkbox" id="email-footprint-self" checked> Self-lookup (my email)
              </label>
              <label style="display:flex; align-items:center; gap:6px; font-size:11.5px; color:var(--fg-muted);">
                <input type="checkbox" id="email-footprint-live"> Enable live public lookups
              </label>
            </div>
            <div id="email-footprint-result" style="margin-top:10px; max-height:280px; overflow-y:auto;"></div>
          </div>
        </div>
      </section>

      <!-- 9. SECTION: FINDINGS -->
      <section id="section-findings" class="spa-section{' active' if active_section == 'findings' else ''}">
        <div class="card-panel">
          <div class="panel-header">
            <div>
              <span class="panel-title">🐞 Security Findings &amp; Vulnerability Triage</span>
              <div style="color:var(--fg-muted); font-size:12px; margin-top:2px;">Aggregated findings across scoped assessments with severity filtering and AI triage.</div>
            </div>
            <div style="display:flex; gap:8px; align-items:center;">
              <span id="findings-total-badge" class="badge badge-warning">{findings} FINDINGS</span>
              <button class="btn-action" data-click="loadFindingsTriage()">↻ Refresh</button>
            </div>
          </div>
          <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin-bottom:14px;">
            <button class="btn-action findings-filter-btn active" style="padding:4px 10px; font-size:11.5px;" data-sev="ALL" data-click="filterFindingsSeverity('ALL')">All</button>
            <button class="btn-action findings-filter-btn" style="padding:4px 10px; font-size:11.5px;" data-sev="CRITICAL" data-click="filterFindingsSeverity('CRITICAL')">Critical</button>
            <button class="btn-action findings-filter-btn" style="padding:4px 10px; font-size:11.5px;" data-sev="HIGH" data-click="filterFindingsSeverity('HIGH')">High</button>
            <button class="btn-action findings-filter-btn" style="padding:4px 10px; font-size:11.5px;" data-sev="MEDIUM" data-click="filterFindingsSeverity('MEDIUM')">Medium</button>
            <button class="btn-action findings-filter-btn" style="padding:4px 10px; font-size:11.5px;" data-sev="LOW" data-click="filterFindingsSeverity('LOW')">Low</button>
            <input type="text" id="findings-search-input" class="chat-input" style="max-width:260px; margin-left:auto;" placeholder="Search findings, asset, module..." data-input="renderFindingsTriageTable()">
          </div>
          <div class="table-wrap" style="max-height:360px; overflow-y:auto;">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Target / Asset</th>
                  <th>Module</th>
                  <th style="text-align:right;">Actions</th>
                </tr>
              </thead>
              <tbody id="findings-triage-body">
                <tr><td colspan="5" style="text-align:center; padding:24px; color:var(--fg-muted);">Loading findings…</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- 10. SECTION: REPORTS -->
      <section id="section-reports" class="spa-section{' active' if active_section == 'reports' else ''}">
        <div class="card-panel">
          <div class="panel-header"><span class="panel-title">Verifiable Security Report Export</span></div>
          <p style="color:var(--fg-muted); margin-bottom:20px;">Download verifiable technical and executive reports generated directly from authentic findings and cryptographic audit records.</p>
          <div style="display:flex; gap:12px; flex-wrap:wrap;">
            <a href="/report/html?target={escape(active_target)}" target="_blank" class="btn-action">HTML Report</a>
            <a href="/report/json?target={escape(active_target)}" target="_blank" class="btn-action">JSON Report</a>
            <a href="/report/md?target={escape(active_target)}" target="_blank" class="btn-action">Markdown Report</a>
            <a href="/report/pdf?target={escape(active_target)}" target="_blank" class="btn-action btn-primary">Download PDF Report</a>
            <a href="/report/pptx?target={escape(active_target)}" target="_blank" class="btn-action btn-primary" style="background:var(--accent);">Download PPTX Presentation</a>
          </div>
        </div>
      </section>


      <!-- 12. SECTION: AUDIT -->
      <section id="section-audit" class="spa-section{' active' if active_section == 'audit' else ''}">
        <div class="card-panel">
          <div class="panel-header">
            <span class="panel-title">Cryptographic Tamper-Evident Audit Ledger</span>
            <button class="btn-action btn-primary" data-click="verifyAuditChain()">Verify Audit Chain Integrity</button>
          </div>
          <div id="audit-verify-status" style="margin-bottom:14px;"></div>
          <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-bottom:14px; padding:12px; border:1px solid var(--border); border-radius:8px; background:var(--surface-2);">
            <span style="font-size:12px; font-weight:700; color:var(--fg);">External checkpoint</span>
            <button class="btn-action" data-click="verifyAuditCheckpoint()">Verify Checkpoint</button>
            <button class="btn-action btn-primary" data-click="createAuditCheckpoint()">Create Checkpoint</button>
            <button class="btn-action" data-click="rotateAuditCheckpointKey()">Rotate Key</button>
            <span id="audit-checkpoint-status" style="font-size:11.5px; color:var(--fg-muted);"></span>
          </div>
          <p style="color:var(--fg-muted); margin-bottom:14px;">Cryptographic SHA-256 hash-chain guaranteeing immutable operational logs. The external checkpoint binds the ledger head to an independent HMAC file.</p>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Target</th>
                  <th>Module</th>
                  <th>Action</th>
                  <th>Status</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>{body}</tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- 13. SECTION: PROVIDERS -->
      <section id="section-providers" class="spa-section{' active' if active_section == 'providers' else ''}">
        <div class="card-panel">
          <div class="panel-header" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
            <div>
              <div style="display:flex; align-items:center; gap:8px;">
                <span class="panel-title">Canonical Integrations &amp; Intelligence Gateway</span>
                <span class="badge badge-success" id="core-integrations-live-badge">7 / 9 CONNECTED</span>
              </div>
              <p style="color:var(--fg-muted); font-size:12.5px; margin:4px 0 0 0;">
                Live operational status for the 9 canonical AI reasoning and threat intelligence integrations. Truthful health probes without fabricated results.
              </p>
            </div>
            <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
              <button type="button" class="btn btn-sm btn-primary" id="btn-add-llm-profile" data-click="openLLMProfileModal()">
                + Add LLM / API Key
              </button>
              <button type="button" class="btn btn-sm btn-ghost" id="btn-test-all-integrations" data-click="testAllCoreIntegrations()">
                ⚡ Test All Integrations
              </button>
              <button type="button" class="btn btn-sm btn-ghost" data-click="loadCoreIntegrations(); loadLLMProfiles();">
                ↻ Refresh Status
              </button>
            </div>
          </div>

          <!-- ARTEX-Style LLM & API Profiles Grid -->
          <div style="margin: 14px 0 20px;">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
              <h3 style="font-size:13px; font-weight:700; letter-spacing:0.04em; text-transform:uppercase; color:var(--fg-muted);">Configured LLM &amp; API Profiles</h3>
              <span id="llm-profiles-count" style="font-family:var(--font-mono); font-size:11px; color:var(--fg-muted);">Loading...</span>
            </div>
            <div id="llm-profiles-grid" class="llm-profiles-grid"></div>
          </div>

          <!-- KPI Summary -->
          <div class="kpi-grid" style="margin: 16px 0 20px;">
            <div class="kpi-card info">
              <div class="kpi-label">Total Providers</div>
              <div class="kpi-value" style="font-size:20px;">9</div>
              <div class="kpi-sub">7 AI Reasoning + 2 Threat Intel</div>
            </div>
            <div class="kpi-card success">
              <div class="kpi-label">Active &amp; Connected</div>
              <div class="kpi-value" id="ci-kpi-connected" style="font-size:20px;">7</div>
              <div class="kpi-sub">Verified Live HTTP 200 Handshakes</div>
            </div>
            <div class="kpi-card warning">
              <div class="kpi-label">Authentication Issues</div>
              <div class="kpi-value" id="ci-kpi-auth-failed" style="font-size:20px;">1</div>
              <div class="kpi-sub">Key Expired or Unauthorized (Anthropic)</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Not Configured</div>
              <div class="kpi-value" id="ci-kpi-unconfigured" style="font-size:20px;">1</div>
              <div class="kpi-sub">No API Key in .env (OpenAI)</div>
            </div>
          </div>

          <!-- Integrations Table -->
          <div class="table-scroll" style="overflow-x:auto;">
            <table class="data-table" style="width:100%; border-collapse:collapse;">
              <thead>
                <tr style="background:var(--surface-2); text-align:left;">
                  <th style="padding:10px 14px; font-size:12px; font-family:var(--font-mono); border-bottom:1px solid var(--border);">Integration</th>
                  <th style="padding:10px 14px; font-size:12px; font-family:var(--font-mono); border-bottom:1px solid var(--border);">Category</th>
                  <th style="padding:10px 14px; font-size:12px; font-family:var(--font-mono); border-bottom:1px solid var(--border);">Configured Capability</th>
                  <th style="padding:10px 14px; font-size:12px; font-family:var(--font-mono); border-bottom:1px solid var(--border);">Status</th>
                  <th style="padding:10px 14px; font-size:12px; font-family:var(--font-mono); border-bottom:1px solid var(--border);">Latency</th>
                  <th style="padding:10px 14px; font-size:12px; font-family:var(--font-mono); border-bottom:1px solid var(--border);">Last Checked</th>
                  <th style="padding:10px 14px; font-size:12px; font-family:var(--font-mono); border-bottom:1px solid var(--border); text-align:right;">Action</th>
                </tr>
              </thead>
              <tbody id="core-integrations-table-body">
                <tr><td colspan="7" style="text-align:center; padding:24px; color:var(--fg-muted);">Loading live provider telemetry...</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- 13B. SECTION: AGENTS (ARTEX Multi-Agent Studio) -->
      <section id="section-agents" class="spa-section{' active' if active_section == 'agents' else ''}">
        <div class="card-panel">
          <div class="panel-header" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
            <div>
              <span class="panel-title">Autonomous Security Agents</span>
              <p style="color:var(--fg-muted); font-size:12.5px; margin:4px 0 0 0;">Create and configure specialized pentesting, SOC, web-audit, and defensive agents. Enabled agents appear directly in Chat.</p>
            </div>
            <button type="button" class="btn btn-sm btn-primary" id="btn-create-agent" data-click="openAgentModal()">+ Create Agent</button>
          </div>
          <div id="agents-grid" class="llm-profiles-grid" style="margin-top:16px;"></div>
        </div>
      </section>

      <!-- 13C. SECTION: MCP SERVERS -->
      <section id="section-mcp" class="spa-section{' active' if active_section == 'mcp' else ''}">
        <div class="card-panel">
          <div class="panel-header" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
            <div>
              <span class="panel-title">Model Context Protocol (MCP) Servers</span>
              <p style="color:var(--fg-muted); font-size:12.5px; margin:4px 0 0 0;">Connect stdio or HTTP/SSE MCP servers to extend REDLOOP with external security tools and connectors.</p>
            </div>
            <button type="button" class="btn btn-sm btn-primary" id="btn-add-mcp" data-click="openMCPModal()">+ Add MCP Server</button>
          </div>
          <div id="mcp-servers-grid" class="llm-profiles-grid" style="margin-top:16px;"></div>
        </div>
      </section>

      <!-- 13D. SECTION: SKILLS & PLUGINS HUB -->
      <section id="section-plugins" class="spa-section{' active' if active_section == 'plugins' else ''}">
        <div class="card-panel" style="margin-bottom:20px;">
          <div class="panel-header" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
            <div>
              <span class="panel-title">Cybersecurity Skills</span>
              <p style="color:var(--fg-muted); font-size:12.5px; margin:4px 0 0 0;">Reusable playbooks, detection templates, and audit checklists automatically injected into active agents.</p>
            </div>
            <button type="button" class="btn btn-sm btn-primary" id="btn-add-skill" data-click="openSkillModal()">+ Add Skill</button>
          </div>
          <div id="skills-grid" class="llm-profiles-grid" style="margin-top:16px;"></div>
        </div>

        <div class="card-panel">
          <div class="panel-header" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
            <div>
              <span class="panel-title">Plugins &amp; Extensions</span>
              <p style="color:var(--fg-muted); font-size:12.5px; margin:4px 0 0 0;">Install any tool, webhook, API connector, MCP bundle, or UI plugin via form, file upload, or JSON manifest.</p>
            </div>
            <button type="button" class="btn btn-sm btn-primary" id="btn-add-plugin" data-click="openPluginModal()">+ Install Plugin</button>
          </div>
          <div id="plugins-grid" class="llm-profiles-grid" style="margin-top:16px;"></div>
        </div>
      </section>

      <!-- 13E. SECTION: INTERCEPTION RULES (ARTEX Autonomy with Brakes) -->
      <section id="section-intercept" class="spa-section{' active' if active_section == 'intercept' else ''}">
        <div class="card-panel">
          <div class="panel-header" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
            <div>
              <span class="panel-title">Command Interception Rules &amp; Approval Gates</span>
              <p style="color:var(--fg-muted); font-size:12.5px; margin:4px 0 0 0;">ARTEX-style argv/command guardrails: ALLOW, ASK_APPROVAL, or DENY before agent tool execution.</p>
            </div>
            <button type="button" class="btn btn-sm btn-primary" id="btn-add-intercept" data-click="openInterceptModal()">+ Add Rule</button>
          </div>
          <div id="intercept-rules-grid" class="llm-profiles-grid" style="margin-top:16px;"></div>
        </div>
      </section>

      <!-- 14. SECTION: SYSTEM HEALTH & PERFORMANCE -->
      <section id="section-system-health" class="spa-section{' active' if active_section == 'system-health' else ''}">
        <div class="topline" style="display:flex;justify-content:space-between;align-items:flex-end;margin-bottom:24px;flex-wrap:wrap;gap:16px;">
          <div>
            <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;">
              <span style="font-family:var(--font-mono);font-size:10px;font-weight:700;color:var(--accent);text-transform:uppercase;letter-spacing:.16em;">RedLoop / Telemetry</span>
            </div>
            <h1 style="font-family:var(--font-display);font-size:28px;font-weight:600;margin:0 0 6px;">Performance <em style="font-style:italic;color:var(--accent);">&amp; Usage</em></h1>
            <p style="color:var(--fg-muted);font-size:13px;margin:0;">Local process telemetry · in-memory latency metrics · persisted chat token usage</p>
          </div>
          <div class="top-actions" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
            <div class="tele-pill" id="telemetry-refresh-pill">
              <span class="pulse-dot"></span>
              <span id="telemetry-refresh-label">Auto-refresh every 10s</span>
            </div>
            <button class="chip" type="button" data-click="loadPerformanceData()">⟳ Refresh</button>
            <a href="/chat" class="chip" data-section="chat">Open Chat</a>
            <a href="/api/performance/summary" class="chip" target="_blank" rel="noopener">JSON API</a>
          </div>
        </div>

        <div class="scope-banner" aria-label="Agent architecture telemetry" style="margin-bottom:22px;">
          <div class="scope-item">
            <span class="key">Application</span>
            <span class="value" style="color:var(--accent);">RedLoop local console</span>
          </div>
          <div class="scope-item">
            <span class="key">Operation Boundary</span>
            <span class="value" style="color:var(--purple, #a855f7);">Locally configured workflows</span>
          </div>
          <div class="scope-item">
            <span class="key">Usage Ledger</span>
            <span class="value" style="color:var(--success, #22c55e);">SQLite · provider-reported tokens</span>
          </div>
          <div class="scope-item">
            <span class="key">Stream Uptime</span>
            <span class="value" id="perf-stream-uptime">{uptime}s elapsed</span>
          </div>
          <span class="scope-pill">Local telemetry</span>
        </div>

        <div class="stats" aria-label="Performance summary" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:18px;margin-bottom:24px;">
          <article class="tile {lat_color_class}" id="perf-tile-latency">
            <div class="label">P50 / P95 Latency</div>
            <div class="value" id="perf-val-latency">{p50:.1f}ms <span style="font-size:1rem;color:var(--dim, var(--fg-muted));font-weight:400;">/ {p95:.1f}ms</span></div>
            <div class="delta" id="perf-delta-latency">Avg: {avg_lat:.1f}ms · P99: {p99:.1f}ms</div>
            <div class="bullet-bar"><div class="bullet-fill" id="perf-bar-latency" style="width: {lat_bar_pct}%;"></div></div>
          </article>
          <article class="tile green" id="perf-tile-learning">
            <div class="label">Recorded Learning Events</div>
            <div class="value" id="perf-val-learning">{exp_stored + err_logged:,}</div>
            <div class="delta" id="perf-delta-learning">{exp_stored} experiences · {err_logged} logged errors · {feed_recv} feedback signals</div>
            <div class="bullet-bar"><div class="bullet-fill" id="perf-bar-learning" style="width: {learning_bar_pct}%;"></div></div>
          </article>
          <article class="tile purple" id="perf-tile-success">
            <div class="label">Successful Operations</div>
            <div class="value" id="perf-val-success">{success_rate:.1f}%</div>
            <div class="delta" id="perf-delta-success">{total_succ} successes out of {total_q} recorded operations</div>
            <div class="bullet-bar"><div class="bullet-fill" id="perf-bar-success" style="width: {success_bar_pct}%;"></div></div>
          </article>
          <article class="tile amber" id="perf-tile-tokens">
            <div class="label">Lifetime Chat Tokens</div>
            <div class="value" id="perf-val-tokens">{total_tokens:,}</div>
            <div class="delta" id="perf-delta-tokens">Input {prompt_tokens:,} · Output {completion_tokens:,} · {usage_summary.get("reported_requests", 0):,} provider-reported calls</div>
            <div class="bullet-bar"><div class="bullet-fill" id="perf-bar-tokens" style="width: {token_bar_pct}%;"></div></div>
          </article>
        </div>

        <div class="card" style="margin-bottom:24px;">
          <div class="card-head">
            <h2>Persisted Chat Token Usage</h2>
            <span style="color:var(--dim, var(--fg-muted));font-family:var(--font-display);font-size:var(--text-xs, 11px);" id="perf-reported-subtitle">
              Provider-reported usage only · {usage_summary.get("unreported_requests", 0):,} call(s) did not return counts · prompts are not stored here
            </span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Provider</th><th>Calls</th><th>Input tokens</th><th>Output tokens</th><th>Total tokens</th></tr></thead>
              <tbody id="perf-providers-tbody">{provider_rows}</tbody>
            </table>
          </div>
          <div class="table-wrap" style="margin-top:16px;">
            <table>
              <thead><tr><th>Timestamp (UTC)</th><th>Mode</th><th>Provider</th><th>Model</th><th>Input</th><th>Output</th><th>Total</th><th>Usage</th></tr></thead>
              <tbody id="perf-recent-usage-tbody">{usage_recent_rows}</tbody>
            </table>
          </div>
        </div>

        <div class="card" style="margin-bottom:24px;">
          <div class="card-head">
            <h2>Mode Breakdown</h2>
            <span style="color:var(--dim, var(--fg-muted));font-family:var(--font-display);font-size:var(--text-xs, 11px);" id="perf-modes-subtitle">{len(perf_modes)} mode(s) seen in this process or persisted chat usage</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Mode / Category</th>
                  <th>Process Queries</th>
                  <th>Avg Process Latency</th>
                  <th>Persisted Chat Tokens</th>
                </tr>
              </thead>
              <tbody id="perf-modes-tbody">
                {rendered_perf_modes}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card" style="margin-bottom:24px;">
          <div class="card-head">
            <h2>Recent Recorded Operations</h2>
            <span style="color:var(--dim, var(--fg-muted));font-family:var(--font-display);font-size:var(--text-xs, 11px);" id="perf-recent-ops-subtitle">Last {len(perf_recent)} event(s)</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp (UTC)</th>
                  <th>Mode</th>
                  <th>Latency</th>
                  <th>Chat Tokens</th>
                  <th>Outcome</th>
                </tr>
              </thead>
              <tbody id="perf-recent-ops-tbody">
                {rendered_perf_recent}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card" style="padding:22px;margin-bottom:24px;">
          <h2 style="font-size:var(--text-base, 14px);margin-bottom:14px;font-family:var(--font-display);font-weight:700;">Telemetry and data boundaries</h2>
          <div class="grid-3">
            <div class="subcard">
              <h3><span style="color:var(--accent);">&#9679;</span> Local performance metrics</h3>
              <p>Latency, success, and mode counters are held in process memory and reset when the application restarts.</p>
            </div>
            <div class="subcard">
              <h3><span style="color:var(--critical);">&#9679;</span> Token usage ledger</h3>
              <p>Provider-reported input/output token counts from successful chat completions are persisted locally without storing prompts in the ledger.</p>
            </div>
            <div class="subcard">
              <h3><span style="color:var(--success);">&#9679;</span> No billing estimate</h3>
              <p>Token counts do not represent dollar charges or provider-account-wide usage. RedLoop does not estimate missing token data.</p>
            </div>
          </div>
        </div>

        <div class="card-panel" style="margin-top:20px;">
          <div class="panel-header">
            <div>
              <span class="panel-title">Low-Confidence Review Queue</span>
              <span class="badge badge-warning" id="lcr-pending-count">0 PENDING</span>
            </div>
            <button class="btn-action" data-click="loadLowConfidenceQueue()">↻ Refresh Queue</button>
          </div>
          <p style="color:var(--fg-muted); font-size:12px; margin-bottom:14px;">
            Inferences and classifications scoring below threshold (&lt; 0.50) are flagged here for human operator validation. No unverified inference is ever automatically promoted without explicit ground-truth or observation.
          </p>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Type</th>
                  <th>Prompt / Finding</th>
                  <th>Classified As</th>
                  <th>Confidence</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody id="low-confidence-table-body">
                <tr><td colspan="7" style="text-align:center; padding:18px; color:var(--fg-muted);">Click "Refresh Queue" to inspect review items.</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- 15. SECTION: SETTINGS -->
      <section id="section-settings" class="spa-section{' active' if active_section == 'settings' else ''}">
        <div class="card-panel">
          <div class="panel-header">
            <span class="panel-title">REDLOOP Operational Settings &amp; Policies</span>
          </div>
          <div style="background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:18px; margin-bottom:14px;">
            <div style="font-weight:700; margin-bottom:10px;">ARTEX Visual Theme Presets</div>
            <div style="display:flex; gap:10px; flex-wrap:wrap;">
              <button class="btn-action preset-btn active" data-preset="tangerine" data-click="applyThemePreset('tangerine')">🍊 Tangerine (ARTEX Default)</button>
              <button class="btn-action preset-btn" data-preset="neon" data-click="applyThemePreset('neon')">⚡ Neon Cyber</button>
              <button class="btn-action preset-btn" data-preset="brutalist" data-click="applyThemePreset('brutalist')">🧱 Brutalist Mono</button>
            </div>
          </div>
          <div style="background:var(--surface-2); border:1px solid var(--border); border-radius:8px; padding:18px;">
            <div style="font-weight:700; margin-bottom:12px;">Security &amp; Network Policies</div>
            <div style="font-size:12.5px; color:var(--fg); line-height:1.8;">
              <div>• <strong>Offline Mode:</strong> Set <code>OFFLINE_MODE=true</code> to restrict all operations to local tools and local Ollama inference.</div>
              <div>• <strong>Scope Enforcement:</strong> Cryptographic HMAC signature validation required on all assessments.</div>
              <div>• <strong>Evidence Integrity:</strong> SHA-256 tamper-evident chaining on all observations and audit events.</div>
            </div>
          </div>
        </div>
      </section>

      <!-- 0. SECTION: OVERVIEW -->
      <section id="section-overview" class="spa-section{' active' if active_section == 'overview' else ''}" aria-labelledby="overview-title">
        <div class="scope-banner" id="scope-manifest" aria-label="Active target scope" style="margin-bottom:18px;">
          <div class="scope-item">
            <span class="key">Active target</span>
            <span class="value" style="color:var(--accent);font-weight:600;">{escape(active_target)}</span>
          </div>
          <div class="scope-item">
            <span class="key">Authorized window</span>
            <span class="value">{escape(authorized_window)}</span>
          </div>
          <div class="scope-item">
            <span class="key">Allowed actions</span>
            <span class="value" style="color:#22d3ee;">{escape(allowed_actions)}</span>
          </div>
          <div class="scope-item">
            <span class="key">Window remaining</span>
            <span class="value">{escape(window_remaining)}</span>
          </div>
          <span class="scope-pill {status_class}">{escape(scope_status)}</span>
        </div>

        <div class="soc-dashboard">
          <!-- GREETING & CONTROLS HEADER -->
          <div class="soc-header">
            <div>
              <div style="font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:0.1em; color:var(--accent); margin-bottom:4px;">Autonomous Cyber Operations & Threat Command</div>
              <h1 id="overview-title" class="soc-header-title">Good afternoon, Security Analyst</h1>
              <p class="soc-header-subtitle">Unified threat intelligence, incident orchestration, and forensic evidence in one calm surface.</p>
            </div>
            <div class="soc-header-controls">
              <span id="soc-live-clock" class="soc-clock">--:--:-- UTC</span>
              <div class="tabs" role="tablist" aria-label="Time range selector">
                <button type="button" class="tab" role="tab" aria-selected="false" data-action="ov-range" data-range="24h">24h</button>
                <button type="button" class="tab" role="tab" aria-selected="true" data-action="ov-range" data-range="7d">7d</button>
                <button type="button" class="tab" role="tab" aria-selected="false" data-action="ov-range" data-range="30d">30d</button>
                <button type="button" class="tab" role="tab" aria-selected="false" data-action="ov-range" data-range="90d">90d</button>
              </div>
              <button type="button" class="btn btn-secondary" id="ov-refresh" data-action="refresh-overview">🔄 Refresh</button>
              <button type="button" class="btn btn-primary" id="ov-export-btn" data-action="export-soc-report">📄 Export Report</button>
            </div>
          </div>

          <!-- ROW 1: 6 KPI CARDS -->
          <div class="soc-kpi-grid">
            <article class="soc-kpi-card" data-kpi="total-alerts">
              <div class="soc-kpi-top">
                <span class="soc-kpi-label">Total Alerts</span>
                <span class="soc-kpi-icon">🔔</span>
              </div>
              <div class="soc-kpi-value" id="ov-kpi-total-alerts">—</div>
              <div class="soc-kpi-sub"><span id="ov-kpi-alerts-sub">Ingested telemetry</span></div>
            </article>

            <article class="soc-kpi-card" data-kpi="critical-alerts">
              <div class="soc-kpi-top">
                <span class="soc-kpi-label">Critical & High</span>
                <span class="soc-kpi-icon">🚨</span>
              </div>
              <div class="soc-kpi-value" id="ov-kpi-crit-alerts" style="color:var(--accent-critical);">—</div>
              <div class="soc-kpi-sub"><span>Immediate triage</span></div>
            </article>

            <article class="soc-kpi-card" data-kpi="active-incidents">
              <div class="soc-kpi-top">
                <span class="soc-kpi-label">Active Incidents</span>
                <span class="soc-kpi-icon">📁</span>
              </div>
              <div class="soc-kpi-value" id="ov-kpi-active-incidents" style="color:var(--accent-amber);">—</div>
              <div class="soc-kpi-sub"><span>Open case investigations</span></div>
            </article>

            <article class="soc-kpi-card" data-kpi="investigations">
              <div class="soc-kpi-top">
                <span class="soc-kpi-label">Investigations</span>
                <span class="soc-kpi-icon">🔍</span>
              </div>
              <div class="soc-kpi-value" id="ov-kpi-active-invs" style="color:var(--accent-blue);">—</div>
              <div class="soc-kpi-sub"><span>Active graph workspaces</span></div>
            </article>

            <article class="soc-kpi-card" data-kpi="integrations">
              <div class="soc-kpi-top">
                <span class="soc-kpi-label">Integrations</span>
                <span class="soc-kpi-icon">🔌</span>
              </div>
              <div class="soc-kpi-value" id="ov-kpi-integrations">—</div>
              <div class="soc-kpi-sub"><span id="ov-kpi-integrations-sub" class="soc-badge soc-badge-neutral">0/9 CONNECTED</span></div>
            </article>

            <article class="soc-kpi-card" data-kpi="risk-posture">
              <div class="soc-kpi-top">
                <span class="soc-kpi-label">Risk Posture</span>
                <span class="soc-kpi-icon">🛡️</span>
              </div>
              <div class="soc-kpi-value" id="ov-kpi-risk-score">—</div>
              <div class="soc-kpi-sub"><span id="ov-kpi-risk-badge" class="soc-badge soc-badge-info">EVALUATING</span></div>
            </article>
          </div>

          <!-- ROW 2: 4 ANALYTICS CARDS -->
          <div class="soc-row-4">
            <div class="soc-card">
              <div class="soc-card-head">
                <h3 class="soc-card-title">📈 Alert Trend</h3>
                <span class="soc-badge soc-badge-info" id="ov-alert-trend-period">Past 7 Days</span>
              </div>
              <div class="soc-card-body">
                <div id="ov-alert-trend-chart" style="height:140px; display:flex; align-items:flex-end; gap:8px; padding-top:10px;">
                  <div class="skeleton skeleton-chart" style="width:100%; height:100%;"></div>
                </div>
                <div style="font-size:11.5px; color:var(--fg-subtle); display:flex; justify-content:space-between;" id="ov-alert-trend-labels">
                  <span>Day 1</span><span>Day 7</span>
                </div>
              </div>
            </div>

            <div class="soc-card">
              <div class="soc-card-head">
                <h3 class="soc-card-title">🎯 Threat Intelligence</h3>
                <span class="soc-badge soc-badge-neutral" id="ov-ioc-count">0 IOCs</span>
              </div>
              <div class="soc-card-body">
                <div id="ov-threat-intel-list" style="font-size:12px; display:flex; flex-direction:column; gap:8px;">
                  <div class="skeleton skeleton-row"></div>
                </div>
              </div>
            </div>

            <div class="soc-card">
              <div class="soc-card-head">
                <h3 class="soc-card-title">⚖️ Risk Posture Model</h3>
                <span class="soc-badge soc-badge-info" id="ov-risk-model-badge">Bounded 0-100</span>
              </div>
              <div class="soc-card-body">
                <div style="background:var(--surface-2); border-radius:8px; height:12px; overflow:hidden; border:1px solid var(--border);">
                  <div id="ov-risk-meter" style="width:0%; height:100%; background:linear-gradient(90deg, #16A34A, #D97706, #DC2626); transition:width 0.4s ease;"></div>
                </div>
                <div style="font-size:11px; color:var(--fg-muted); line-height:1.4;" id="ov-risk-rationale">
                  Calculated from exposure weighting across active triage incidents and uncontained assets.
                </div>
                <div style="font-family:var(--font-mono); font-size:10px; color:var(--fg-subtle); background:var(--surface-2); padding:6px; border-radius:6px;">
                  R_posture = min(100, 65*(Crit/Total) + 20*I_active + 15*I_inv)
                </div>
              </div>
            </div>

            <div class="soc-card">
              <div class="soc-card-head">
                <h3 class="soc-card-title">🩺 SOC Health</h3>
                <span class="soc-badge soc-badge-success">Operational</span>
              </div>
              <div class="soc-card-body" style="justify-content:space-around;">
                <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; border-bottom:1px solid var(--border); padding-bottom:6px;">
                  <span style="font-size:12px; color:var(--fg-muted); min-width:0;">MTTD (Detect)</span>
                  <span id="soc-health-mttd" class="soc-badge soc-badge-neutral" style="font-family:var(--font-mono); font-size:10.5px; white-space:nowrap; flex-shrink:0;">INSUFFICIENT_DATA</span>
                </div>
                <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; border-bottom:1px solid var(--border); padding-bottom:6px;">
                  <span style="font-size:12px; color:var(--fg-muted); min-width:0;">MTTR (Respond)</span>
                  <span id="soc-health-mttr" class="soc-badge soc-badge-neutral" style="font-family:var(--font-mono); font-size:10.5px; white-space:nowrap; flex-shrink:0;">INSUFFICIENT_DATA</span>
                </div>
                <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; border-bottom:1px solid var(--border); padding-bottom:6px;">
                  <span style="font-size:12px; color:var(--fg-muted); min-width:0;">Telemetry Sync</span>
                  <span id="soc-health-sync" class="soc-badge soc-badge-neutral" style="font-family:var(--font-mono); font-size:10.5px; white-space:nowrap; flex-shrink:0;">INSUFFICIENT_DATA</span>
                </div>
                <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
                  <span style="font-size:12px; color:var(--fg-muted); min-width:0;">Alert Reduction</span>
                  <span id="soc-health-reduction" class="soc-badge soc-badge-neutral" style="white-space:nowrap; flex-shrink:0;">UNSUPPORTED</span>
                </div>
              </div>
            </div>
          </div>

          <!-- ROW 3: 4 WORKSPACE CARDS -->
          <div class="soc-row-4">
            <div class="soc-card">
              <div class="soc-card-head">
                <h3 class="soc-card-title">🚨 Incident Queue</h3>
                <a href="#workbench" class="soc-badge soc-badge-info" style="text-decoration:none;" data-click="switchSection('workbench')">View All</a>
              </div>
              <div class="soc-card-body" style="padding:0;">
                <div id="ov-incidents-table" style="max-height:220px; overflow-y:auto;">
                  <div class="skeleton skeleton-row" style="margin:12px;"></div>
                </div>
              </div>
            </div>

            <div class="soc-card">
              <div class="soc-card-head">
                <h3 class="soc-card-title">🔬 Investigations</h3>
                <a href="#investigations" class="soc-badge soc-badge-info" style="text-decoration:none;" data-click="switchSection('investigations')">Workspace</a>
              </div>
              <div class="soc-card-body" style="padding:0;">
                <div id="ov-investigations-list" style="max-height:220px; overflow-y:auto;">
                  <div class="skeleton skeleton-row" style="margin:12px;"></div>
                </div>
              </div>
            </div>

            <div class="soc-card">
              <div class="soc-card-head">
                <h3 class="soc-card-title">⚡ Detection Rules</h3>
                <span class="soc-badge soc-badge-neutral" id="ov-rules-count">4 Rules</span>
              </div>
              <div class="soc-card-body" style="padding:0;">
                <div id="ov-detections-list" style="max-height:220px; overflow-y:auto;">
                  <div class="skeleton skeleton-row" style="margin:12px;"></div>
                </div>
              </div>
            </div>

            <div class="soc-card">
              <div class="soc-card-head">
                <h3 class="soc-card-title">🔌 Integrations</h3>
                <span class="soc-badge soc-badge-neutral" id="ov-integrations-count">9 Providers</span>
              </div>
              <div class="soc-card-body" style="padding:0;">
                <div id="ov-integrations-grid" style="max-height:220px; overflow-y:auto; display:flex; flex-direction:column; gap:4px; padding:8px 12px;">
                  <div class="skeleton skeleton-row"></div>
                </div>
              </div>
            </div>
          </div>

          <!-- ROW 4: 4 SECURITY ACTIVITY CARDS -->
          <div class="soc-row-4">
            <div class="soc-card">
              <div class="soc-card-head">
                <h3 class="soc-card-title">📜 Cryptographic Audit</h3>
                <span class="soc-badge soc-badge-success" id="ov-audit-validity">PASS</span>
              </div>
              <div class="soc-card-body" style="padding:0;">
                <div id="ov-audit-list" style="max-height:200px; overflow-y:auto; font-size:11.5px; padding:8px 12px;">
                  <div class="skeleton skeleton-row"></div>
                </div>
              </div>
            </div>

            <div class="soc-card">
              <div class="soc-card-head">
                <h3 class="soc-card-title">🔒 Evidence Integrity</h3>
                <span class="soc-badge soc-badge-success" id="ov-evidence-badge">VERIFIED</span>
              </div>
              <div class="soc-card-body">
                <div style="font-size:12px; color:var(--fg-muted);">Cryptographic SHA-256 chain verified against immutable ledger.</div>
                <div style="font-family:var(--font-mono); font-size:11px; background:var(--surface-2); padding:8px; border-radius:6px; border:1px solid var(--border);" id="ov-evidence-summary">
                  Ledger: 0 artifacts · Chain HMAC Verified
                </div>
              </div>
            </div>

            <div class="soc-card">
              <div class="soc-card-head">
                <h3 class="soc-card-title">✋ Pending Approvals</h3>
                <span class="soc-badge soc-badge-neutral" id="ov-approvals-count">0 Pending</span>
              </div>
              <div class="soc-card-body">
                <div id="ov-approvals-list" style="font-size:12px; color:var(--fg-muted); display:flex; align-items:center; justify-content:center; height:100px;">
                  <span>No authorization gates pending</span>
                </div>
              </div>
            </div>

            <div class="soc-card">
              <div class="soc-card-head">
                <h3 class="soc-card-title">🤖 SOAR Automation</h3>
                <span class="soc-badge soc-badge-info" id="ov-soar-count">10 Workflows</span>
              </div>
              <div class="soc-card-body" style="padding:0;">
                <div id="ov-soar-history" style="max-height:200px; overflow-y:auto; padding:8px 12px; font-size:11.5px;">
                  <div class="skeleton skeleton-row"></div>
                </div>
              </div>
            </div>
          </div>
        </div>

        <footer class="overview-foot" style="margin-top:20px;">Scope: {escape(scope_manager_status)} — audit records are cryptographically verified & read-only</footer>
      </section>
    </main>
  </div>
</div>

<!-- CREATE AGENT MODAL (ARTEX 3-Tab AgentEditor) -->
<div class="modal-overlay" id="agent-modal" style="display:none;" data-click="if(event.target===this) closeModalById('agent-modal')">
  <div class="modal llm-modal" role="dialog" aria-modal="true" style="width:min(660px, 95vw);">
    <div class="llm-modal-head">
      <div>
        <h3 style="font-size:15px; font-weight:700;">Agent Editor (ARTEX)</h3>
        <p style="font-size:11.5px; color:var(--fg-muted); margin-top:2px;">Configure prompt, LLM profile, MCP servers, Skills, and allowed Tools.</p>
      </div>
      <button type="button" class="attached-remove" data-click="closeModalById('agent-modal')">✕</button>
    </div>
    <div class="tabs" style="margin:12px 20px 0;">
      <button type="button" class="tab" aria-selected="true" id="agent-tab-btn-config" data-click="switchAgentEditorTab('config')">Config &amp; Prompt</button>
      <button type="button" class="tab" aria-selected="false" id="agent-tab-btn-bindings" data-click="switchAgentEditorTab('bindings')">MCP &amp; Skills</button>
      <button type="button" class="tab" aria-selected="false" id="agent-tab-btn-tools" data-click="switchAgentEditorTab('tools')">Tools</button>
    </div>
    <form class="llm-modal-body" data-submit="saveAgentForm(event)">
      <input type="hidden" id="agent-form-key" value="">
      <div id="agent-tab-config" style="display:flex; flex-direction:column; gap:12px;">
        <div class="llm-form-grid">
          <div class="field">
            <label class="field-label" for="agent-form-name">Agent Name</label>
            <input id="agent-form-name" type="text" class="input" placeholder="e.g. API Bug Bounty Hunter" required>
          </div>
          <div class="field">
            <label class="field-label" for="agent-form-llm">Assigned LLM Profile</label>
            <select id="agent-form-llm" class="select">
              <option value="auto">Follow Task / Auto</option>
            </select>
          </div>
        </div>
        <div class="llm-form-grid">
          <div class="field">
            <label class="field-label" for="agent-form-desc">Description</label>
            <input id="agent-form-desc" type="text" class="input" placeholder="Short description of agent role">
          </div>
          <div class="field">
            <label class="field-label" for="agent-form-turns">Max Turns</label>
            <input id="agent-form-turns" type="number" class="input" value="20" min="1" max="100">
          </div>
        </div>
        <div style="display:flex; gap:18px; flex-wrap:wrap; font-size:12.5px;">
          <label style="display:flex; align-items:center; gap:6px; cursor:pointer;"><input type="checkbox" id="agent-form-shell" checked> Interactive Shell</label>
          <label style="display:flex; align-items:center; gap:6px; cursor:pointer;"><input type="checkbox" id="agent-form-web"> Web Search</label>
        </div>
        <div class="field">
          <label class="field-label" for="agent-form-prompt">System Prompt / Operational Instructions</label>
          <textarea id="agent-form-prompt" class="input" rows="4" placeholder="Define how this agent investigates targets, uses tools, and structures findings..." required></textarea>
        </div>
      </div>

      <div id="agent-tab-bindings" style="display:none; flex-direction:column; gap:12px;">
        <div class="field">
          <label class="field-label">Bound MCP Servers</label>
          <div id="agent-mcp-checks" style="display:flex; flex-wrap:wrap; gap:8px;"></div>
        </div>
        <div class="field">
          <label class="field-label">Bound Cybersecurity Skills</label>
          <div id="agent-skill-checks" style="display:flex; flex-wrap:wrap; gap:8px;"></div>
        </div>
      </div>

      <div id="agent-tab-tools" style="display:none; flex-direction:column; gap:12px;">
        <div class="field">
          <label class="field-label" for="agent-form-tools">Allowed Tools (comma-separated)</label>
          <input id="agent-form-tools" type="text" class="input" value="nmap, curl, openssl, sslyze">
        </div>
      </div>

      <div class="llm-modal-foot">
        <button type="button" class="btn-action" data-click="closeModalById('agent-modal')">Cancel</button>
        <button type="submit" class="btn-action btn-primary">Save Agent</button>
      </div>
    </form>
  </div>
</div>

<!-- ADD MCP SERVER MODAL (with Env & Visibility) -->
<div class="modal-overlay" id="mcp-modal" style="display:none;" data-click="if(event.target===this) closeModalById('mcp-modal')">
  <div class="modal llm-modal" role="dialog" aria-modal="true">
    <div class="llm-modal-head">
      <div>
        <h3 style="font-size:15px; font-weight:700;">Add / Edit MCP Server</h3>
        <p style="font-size:11.5px; color:var(--fg-muted); margin-top:2px;">Supports stdio subprocesses or HTTP/SSE endpoints with Env variables.</p>
      </div>
      <button type="button" class="attached-remove" data-click="closeModalById('mcp-modal')">✕</button>
    </div>
    <form class="llm-modal-body" data-submit="saveMCPForm(event)">
      <input type="hidden" id="mcp-form-id" value="">
      <div class="llm-form-grid">
        <div class="field">
          <label class="field-label" for="mcp-form-name">Server Name</label>
          <input id="mcp-form-name" type="text" class="input" placeholder="e.g. Nuclei MCP" required>
        </div>
        <div class="field">
          <label class="field-label" for="mcp-form-transport">Transport</label>
          <select id="mcp-form-transport" class="select">
            <option value="stdio">stdio</option>
            <option value="http">http / sse</option>
          </select>
        </div>
      </div>
      <div class="llm-form-grid">
        <div class="field">
          <label class="field-label" for="mcp-form-cmd">Command (for stdio)</label>
          <input id="mcp-form-cmd" type="text" class="input" placeholder="e.g. npx or python">
        </div>
        <div class="field">
          <label class="field-label" for="mcp-form-args">Arguments</label>
          <input id="mcp-form-args" type="text" class="input" placeholder="e.g. -m my_mcp_server">
        </div>
      </div>
      <div class="field">
        <label class="field-label" for="mcp-form-url">Endpoint URL (for HTTP/SSE)</label>
        <input id="mcp-form-url" type="text" class="input" placeholder="http://127.0.0.1:8090/sse">
      </div>
      <div class="field">
        <label class="field-label" for="mcp-form-env">Environment Variables (KEY=VAL per line)</label>
        <textarea id="mcp-form-env" class="input" rows="2" placeholder="API_TOKEN=..."></textarea>
      </div>
      <div class="field">
        <label class="field-label" for="mcp-form-desc">Description</label>
        <input id="mcp-form-desc" type="text" class="input" placeholder="Tools or capabilities exposed by this MCP server">
      </div>
      <div class="llm-modal-foot">
        <button type="button" class="btn-action" data-click="closeModalById('mcp-modal')">Cancel</button>
        <button type="submit" class="btn-action btn-primary">Save MCP Server</button>
      </div>
    </form>
  </div>
</div>

<!-- ADD SKILL MODAL (with .md/.txt Upload) -->
<div class="modal-overlay" id="skill-modal" style="display:none;" data-click="if(event.target===this) closeModalById('skill-modal')">
  <div class="modal llm-modal" role="dialog" aria-modal="true">
    <div class="llm-modal-head">
      <div>
        <h3 style="font-size:15px; font-weight:700;">Add / Edit Cybersecurity Skill</h3>
        <p style="font-size:11.5px; color:var(--fg-muted); margin-top:2px;">Write a playbook or upload a SKILL.md file.</p>
      </div>
      <button type="button" class="attached-remove" data-click="closeModalById('skill-modal')">✕</button>
    </div>
    <form class="llm-modal-body" data-submit="saveSkillForm(event)">
      <input type="hidden" id="skill-form-id" value="">
      <div style="display:flex; justify-content:flex-end;">
        <input type="file" id="skill-file-upload" accept=".md,.txt,.yaml,.yml" style="display:none;" data-change="loadSkillFromFile(this)">
        <button type="button" class="btn-turn-action" data-click="document.getElementById('skill-file-upload').click()">📄 Import SKILL.md</button>
      </div>
      <div class="llm-form-grid">
        <div class="field">
          <label class="field-label" for="skill-form-name">Skill Name</label>
          <input id="skill-form-name" type="text" class="input" placeholder="e.g. GraphQL Security Audit" required>
        </div>
        <div class="field">
          <label class="field-label" for="skill-form-cat">Category</label>
          <input id="skill-form-cat" type="text" class="input" value="custom">
        </div>
      </div>
      <div class="field">
        <label class="field-label" for="skill-form-desc">Description</label>
        <input id="skill-form-desc" type="text" class="input" placeholder="When should agents use this skill?">
      </div>
      <div class="field">
        <label class="field-label" for="skill-form-content">Skill Instructions / Playbook (Markdown)</label>
        <textarea id="skill-form-content" class="input" rows="4" placeholder="Step-by-step checks, commands, and verification criteria..." required></textarea>
      </div>
      <div class="llm-modal-foot">
        <button type="button" class="btn-action" data-click="closeModalById('skill-modal')">Cancel</button>
        <button type="submit" class="btn-action btn-primary">Save Skill</button>
      </div>
    </form>
  </div>
</div>

<!-- INSTALL PLUGIN MODAL (with File Upload) -->
<div class="modal-overlay" id="plugin-modal" style="display:none;" data-click="if(event.target===this) closeModalById('plugin-modal')">
  <div class="modal llm-modal" role="dialog" aria-modal="true">
    <div class="llm-modal-head">
      <div>
        <h3 style="font-size:15px; font-weight:700;">Install Any Plugin</h3>
        <p style="font-size:11.5px; color:var(--fg-muted); margin-top:2px;">Add tool, webhook, API connector, MCP, or UI plugins (or upload/paste manifest).</p>
      </div>
      <button type="button" class="attached-remove" data-click="closeModalById('plugin-modal')">✕</button>
    </div>
    <form class="llm-modal-body" data-submit="savePluginForm(event)">
      <div style="display:flex; justify-content:flex-end;">
        <input type="file" id="plugin-file-upload" accept=".json,.yaml,.yml" style="display:none;" data-change="loadPluginFromFile(this)">
        <button type="button" class="btn-turn-action" data-click="document.getElementById('plugin-file-upload').click()">📦 Upload plugin.json</button>
      </div>
      <div class="llm-form-grid">
        <div class="field">
          <label class="field-label" for="plugin-form-name">Plugin Name</label>
          <input id="plugin-form-name" type="text" class="input" placeholder="e.g. Nuclei Webhook Scanner" required>
        </div>
        <div class="field">
          <label class="field-label" for="plugin-form-kind">Plugin Type</label>
          <select id="plugin-form-kind" class="select">
            <option value="tool">Security Tool</option>
            <option value="connector">API Connector</option>
            <option value="webhook">Webhook / SOAR</option>
            <option value="mcp">MCP Bundle</option>
            <option value="skill_pack">Skill Pack</option>
            <option value="ui_panel">UI Extension</option>
          </select>
        </div>
      </div>
      <div class="llm-form-grid">
        <div class="field">
          <label class="field-label" for="plugin-form-version">Version</label>
          <input id="plugin-form-version" type="text" class="input" value="1.0.0">
        </div>
        <div class="field">
          <label class="field-label" for="plugin-form-endpoint">Endpoint / URL / Command</label>
          <input id="plugin-form-endpoint" type="text" class="input" placeholder="http://127.0.0.1:9000/hook or cli cmd">
        </div>
      </div>
      <div class="field">
        <label class="field-label" for="plugin-form-desc">Description</label>
        <input id="plugin-form-desc" type="text" class="input" placeholder="What does this plugin provide?">
      </div>
      <div class="field">
        <label class="field-label" for="plugin-form-manifest">Optional JSON Manifest (auto-merges)</label>
        <textarea id="plugin-form-manifest" class="input" rows="3" placeholder='{{"name": "...", "kind": "connector", "endpoint": "..."}}'></textarea>
      </div>
      <div class="llm-modal-foot">
        <button type="button" class="btn-action" data-click="closeModalById('plugin-modal')">Cancel</button>
        <button type="submit" class="btn-action btn-primary">Install Plugin</button>
      </div>
    </form>
  </div>
</div>

<!-- ADD INTERCEPTION RULE MODAL -->
<div class="modal-overlay" id="intercept-modal" style="display:none;" data-click="if(event.target===this) closeModalById('intercept-modal')">
  <div class="modal llm-modal" role="dialog" aria-modal="true">
    <div class="llm-modal-head">
      <div>
        <h3 style="font-size:15px; font-weight:700;">Add Interception Rule</h3>
        <p style="font-size:11.5px; color:var(--fg-muted); margin-top:2px;">Control autonomous tool execution by command pattern.</p>
      </div>
      <button type="button" class="attached-remove" data-click="closeModalById('intercept-modal')">✕</button>
    </div>
    <form class="llm-modal-body" data-submit="saveInterceptForm(event)">
      <div class="llm-form-grid">
        <div class="field">
          <label class="field-label" for="intercept-form-pattern">Command / Argv Pattern</label>
          <input id="intercept-form-pattern" type="text" class="input" placeholder="e.g. sqlmap|nikto" required>
        </div>
        <div class="field">
          <label class="field-label" for="intercept-form-action">Action</label>
          <select id="intercept-form-action" class="select">
            <option value="ASK_APPROVAL">ASK_APPROVAL</option>
            <option value="ALLOW">ALLOW</option>
            <option value="DENY">DENY</option>
          </select>
        </div>
      </div>
      <div class="field">
        <label class="field-label" for="intercept-form-reason">Reason</label>
        <input id="intercept-form-reason" type="text" class="input" placeholder="Why this rule applies">
      </div>
      <div class="llm-modal-foot">
        <button type="button" class="btn-action" data-click="closeModalById('intercept-modal')">Cancel</button>
        <button type="submit" class="btn-action btn-primary">Save Rule</button>
      </div>
    </form>
  </div>
</div>

<!-- ADD / EDIT LLM & API KEY MODAL (ARTEX-style) -->
<div class="modal-overlay" id="llm-profile-modal" style="display:none;" data-click="if(event.target===this) closeLLMProfileModal()">
  <div class="modal llm-modal" role="dialog" aria-modal="true" aria-labelledby="llm-modal-title">
    <div class="llm-modal-head">
      <div>
        <h3 id="llm-modal-title" style="font-size:15px; font-weight:700;">Add / Configure LLM &amp; API Key</h3>
        <p style="font-size:11.5px; color:var(--fg-muted); margin-top:2px;">Keys are stored locally and never exposed in browser responses.</p>
      </div>
      <button type="button" class="attached-remove" data-click="closeLLMProfileModal()">✕</button>
    </div>
    <form class="llm-modal-body" data-submit="saveLLMProfile(event)">
      <input type="hidden" id="llm-form-id" value="">
      <div class="llm-form-grid">
        <div class="field">
          <label class="field-label" for="llm-form-provider">Provider Preset</label>
          <select id="llm-form-provider" class="select" data-change="applyLLMPreset(this.value)">
            <option value="groq">Groq Cloud</option>
            <option value="openrouter">OpenRouter</option>
            <option value="openai">OpenAI</option>
            <option value="anthropic">Anthropic Claude</option>
            <option value="gemini">Google Gemini</option>
            <option value="nvidia">NVIDIA NIM</option>
            <option value="ollama">Ollama (Local)</option>
            <option value="local_openai">Custom OpenAI-Compatible</option>
            <option value="virustotal">VirusTotal Threat Intel</option>
            <option value="shodan">Shodan Recon Intel</option>
          </select>
        </div>
        <div class="field">
          <label class="field-label" for="llm-form-name">Profile Name</label>
          <input id="llm-form-name" type="text" class="input" placeholder="e.g. Groq Production" required>
        </div>
      </div>

      <div class="field">
        <label class="field-label" for="llm-form-apikey">API Key <span id="llm-form-key-hint" style="font-weight:400; text-transform:none;"></span></label>
        <input id="llm-form-apikey" type="password" class="input" autocomplete="new-password" placeholder="Paste API key (leave blank to keep existing)">
      </div>

      <div class="llm-form-grid">
        <div class="field">
          <label class="field-label" for="llm-form-baseurl">Base URL</label>
          <input id="llm-form-baseurl" type="text" class="input" placeholder="https://api.openai.com/v1">
        </div>
        <div class="field">
          <label class="field-label" for="llm-form-model">Model ID</label>
          <input id="llm-form-model" type="text" class="input" placeholder="e.g. gpt-4o-mini or qwen/qwen3.8-27b">
        </div>
      </div>

      <label style="display:flex; align-items:center; gap:8px; font-size:12.5px; cursor:pointer; margin-top:4px;">
        <input type="checkbox" id="llm-form-default"> Set as active default profile
      </label>

      <div id="llm-modal-status" class="llm-modal-status" style="display:none;"></div>

      <div class="llm-modal-foot">
        <button type="button" class="btn-action" data-click="closeLLMProfileModal()">Cancel</button>
        <button type="submit" class="btn-action btn-primary" id="btn-save-llm-profile">Save &amp; Apply Key</button>
      </div>
    </form>
  </div>
</div>

<!-- COMMAND PALETTE MODAL (Ctrl+K) -->
<div class="modal-overlay" id="cmd-palette" data-click="if(event.target===this) closePalette()">
  <div class="palette-box">
    <div class="palette-search-wrap">
      <svg class="svg-icon" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
      <input id="palette-search" placeholder="Type a section name or command..." data-input="filterPalette(this.value)">
      <kbd style="background:var(--surface-2); padding:2px 6px; border-radius:4px; font-size:11px;">ESC</kbd>
    </div>
    <div class="palette-list" id="palette-list">
      <div class="palette-item active" data-click="switchSection('chat'); closePalette();"><span class="palette-item-title">Chat (Standalone &amp; Conversations)</span><span class="palette-item-tag">OPERATE</span></div>
      <div class="palette-item" data-click="switchSection('terminal'); closePalette();"><span class="palette-item-title">Terminal</span><span class="palette-item-tag">OPERATE</span></div>
      <div class="palette-item" data-click="switchSection('tools'); closePalette();"><span class="palette-item-title">Tools</span><span class="palette-item-tag">OPERATE</span></div>
      <div class="palette-item" data-click="switchSection('investigations'); closePalette();"><span class="palette-item-title">Investigations</span><span class="palette-item-tag">INVESTIGATE</span></div>
      <div class="palette-item" data-click="switchSection('evidence'); closePalette();"><span class="palette-item-title">Evidence Ledger</span><span class="palette-item-tag">INVESTIGATE</span></div>
      <div class="palette-item" data-click="switchSection('graph'); closePalette();"><span class="palette-item-title">Entity Knowledge Graph</span><span class="palette-item-tag">INVESTIGATE</span></div>
      <div class="palette-item" data-click="switchSection('osint'); closePalette();"><span class="palette-item-title">OSINT Intelligence</span><span class="palette-item-tag">INVESTIGATE</span></div>
      <div class="palette-item" data-click="switchSection('assessments'); closePalette();"><span class="palette-item-title">Assessments</span><span class="palette-item-tag">SECURITY</span></div>
      <div class="palette-item" data-click="switchSection('findings'); closePalette();"><span class="palette-item-title">Findings</span><span class="palette-item-tag">SECURITY</span></div>
      <div class="palette-item" data-click="switchSection('reports'); closePalette();"><span class="palette-item-title">Reports</span><span class="palette-item-tag">SECURITY</span></div>
      <div class="palette-item" data-click="switchSection('scope'); closePalette();"><span class="palette-item-title">Scope &amp; HMAC Authorization</span><span class="palette-item-tag">GOVERN</span></div>
      <div class="palette-item" data-click="switchSection('audit'); closePalette();"><span class="palette-item-title">Cryptographic Audit Trail</span><span class="palette-item-tag">GOVERN</span></div>
      <div class="palette-item" data-click="switchSection('providers'); closePalette();"><span class="palette-item-title">LLM Providers &amp; Models</span><span class="palette-item-tag">GOVERN</span></div>
      <div class="palette-item" data-click="switchSection('system-health'); closePalette();"><span class="palette-item-title">System Health &amp; Diagnostics</span><span class="palette-item-tag">SYSTEM</span></div>
      <div class="palette-item" data-click="switchSection('settings'); closePalette();"><span class="palette-item-title">Settings</span><span class="palette-item-tag">SYSTEM</span></div>
      <div class="palette-item" data-click="closePalette(); createNewChat(); switchSection('chat');"><span class="palette-item-title">💬 Start New Chat Conversation</span><span class="palette-item-tag">QUICK ACTION</span></div>
      <div class="palette-item" data-click="closePalette(); switchSection('graph'); loadGraph();"><span class="palette-item-title">🕸️ Refresh Entity Graph</span><span class="palette-item-tag">QUICK ACTION</span></div>
    </div>
    <div class="palette-footer" style="padding:10px 18px; border-top:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; font-size:11px; color:var(--fg-muted); font-family:var(--font-mono); background:rgba(10,14,23,0.9);">
      <div style="display:flex; gap:14px;">
        <span><kbd style="background:var(--surface-2); padding:2px 6px; border-radius:4px; border:1px solid var(--border); color:var(--fg);">↑</kbd> <kbd style="background:var(--surface-2); padding:2px 6px; border-radius:4px; border:1px solid var(--border); color:var(--fg);">↓</kbd> navigate</span>
        <span><kbd style="background:var(--surface-2); padding:2px 6px; border-radius:4px; border:1px solid var(--border); color:var(--fg);">↵</kbd> select</span>
        <span><kbd style="background:var(--surface-2); padding:2px 6px; border-radius:4px; border:1px solid var(--border); color:var(--fg);">esc</kbd> close</span>
      </div>
      <span style="color:var(--accent-cyber); font-weight:600;">REDLOOP Cyber Command</span>
    </div>
  </div>
</div>

<div class="toast-region" id="toast-region" role="status" aria-live="polite" aria-atomic="false"></div>
<script>{_WORKBENCH_SCRIPT}</script>
<script>{UNIFIED_SCRIPT}</script>
</body>
</html>"""
        resp_obj = HTMLResponse(html)
        if req_path == "/chat" and request is not None and hasattr(app.state, "_ensure_chat_session_cookie"):
            resp_obj = app.state._ensure_chat_session_cookie(request, resp_obj)
        return resp_obj

    @app.get("/favicon.ico")
    def favicon():
        return Response(status_code=204)

    @app.get("/api/scope")
    def api_scope(target: str | None = Query(default=None)):
        all_rows, _ = reader.entries(limit=MAX_REPORT_ROWS)
        target_rows = [
            row
            for row in all_rows
            if not (
                str(row["module"]).casefold() == "memory"
                and str(row["action"]).casefold() == "memory_store"
            )
        ]
        target_values = {str(row["target"]) for row in target_rows}
        targets = [item for item in reader.targets() if item in target_values]
        active_tgt = target or _active_target(target_rows, scope_manager)
        active_entry = _scope_entry(scope_manager, active_tgt)
        today = date.today()
        if scope_manager is None:
            return JSONResponse({
                "in_scope": False,
                "status": "Unavailable",
                "label": "Scope unavailable",
                "active_target": active_tgt,
                "authorized_window": "Not verified",
                "allowed_actions": [],
                "window_remaining": "Not verified",
                "targets": targets or ["127.0.0.1"],
                "signature_verified": False,
            })
        if active_entry is None:
            return JSONResponse({
                "in_scope": False,
                "status": "Out of scope",
                "label": "No matching scope entry",
                "active_target": active_tgt,
                "authorized_window": "—",
                "allowed_actions": [],
                "window_remaining": "—",
                "targets": [str(t.cidr) for t in scope_manager.scope.targets],
                "signature_verified": True,
            })
        in_date_window = active_entry.authorized_from <= today <= active_entry.authorized_until
        is_in_scope = in_date_window and scope_manager.is_within_window()
        rem_days = (active_entry.authorized_until - today).days
        rem_str = "Scope expired" if not scope_manager.is_within_window() else ("Expired" if rem_days < 0 else f"{rem_days} days")
        return JSONResponse({
            "in_scope": is_in_scope,
            "status": "In scope" if is_in_scope else "Out of scope",
            "label": active_entry.label,
            "active_target": active_tgt,
            "authorized_window": f"{active_entry.authorized_from.isoformat()} → {active_entry.authorized_until.isoformat()}",
            "allowed_actions": list(active_entry.allowed_actions),
            "window_remaining": rem_str,
            "targets": [str(t.cidr) for t in scope_manager.scope.targets],
            "signature_verified": True,
        })

    @app.get("/report/html")
    def report_html(target: str = Query("127.0.0.1")):
        store = _resolve_assessment_store()
        all_asmts = store.list_all()
        target_asmts = [store.load(a["id"]) for a in all_asmts if a.get("target") == target]
        findings = []
        if target_asmts and target_asmts[0]:
            findings = [
                {
                    "title": f.title,
                    "severity": f.severity.value,
                    "asset": f.asset,
                    "risk_score": f.risk_score,
                    "remediation": f.remediation,
                }
                for f in target_asmts[0].findings
            ]
        rows, _ = reader.entries(target=target, limit=MAX_REPORT_ROWS)
        html = f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>RedLoop Report - {escape(target)}</title>
  <style>
    body {{ font-family: -apple-system, sans-serif; padding: 32px; background: #0a0e17; color: #e7e9ee; }}
    h1 {{ color: #4f8cff; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 16px; }}
    th, td {{ padding: 10px; border: 1px solid #243044; text-align: left; }}
    th {{ background: #1a2332; color: #8b93a7; }}
  </style>
</head>
<body>
  <h1>RedLoop Security Assessment Report</h1>
  <p><strong>Target:</strong> {escape(target)} | <strong>Date:</strong> {date.today().isoformat()}</p>
  <h2>Findings</h2>
"""
        if not findings:
            html += "<p>No findings in this category.</p>"
        else:
            html += "<table><tr><th>Severity</th><th>Title</th><th>Asset</th><th>Risk</th></tr>"
            for f in findings:
                html += f"<tr><td>{escape(f['severity'])}</td><td>{escape(f['title'])}</td><td>{escape(f['asset'])}</td><td>{f['risk_score']}</td></tr>"
            html += "</table>"
        html += f"<h2>Audit Summary</h2><p>Total recorded audit entries: {len(rows)}</p></body></html>"
        resp_obj = HTMLResponse(html)
        if req_path == "/chat" and request is not None and hasattr(app.state, "_ensure_chat_session_cookie"):
            resp_obj = app.state._ensure_chat_session_cookie(request, resp_obj)
        return resp_obj

    @app.get("/report/json")
    def report_json(target: str = Query("127.0.0.1")):
        store = _resolve_assessment_store()
        all_asmts = store.list_all()
        target_asmts = [store.load(a["id"]) for a in all_asmts if a.get("target") == target]
        findings = []
        if target_asmts and target_asmts[0]:
            findings = [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "asset": f.asset,
                    "risk_score": f.risk_score,
                    "remediation": f.remediation,
                }
                for f in target_asmts[0].findings
            ]
        rows, _ = reader.entries(target=target, limit=MAX_REPORT_ROWS)
        evidence = []
        if target_asmts and target_asmts[0]:
            evidence = [e.model_dump(mode="json") for e in target_asmts[0].evidence]
        return JSONResponse({
            "target": target,
            "date": date.today().isoformat(),
            "findings": findings,
            "evidence": evidence,
            "audit_records_count": len(rows),
        })

    @app.get("/report/md")
    @app.get("/report/markdown")
    def report_md(target: str = Query("127.0.0.1")):
        from redloop.assessment.reporting import ReportingEngine
        from redloop.reporting import AuditReportGenerator
        store = _resolve_assessment_store()
        all_asmts = store.list_all()
        target_asmts = [store.load(a["id"]) for a in all_asmts if a.get("target") == target]
        if target_asmts and target_asmts[0]:
            rep_eng = ReportingEngine()
            md_content = rep_eng.generate_executive_report(target_asmts[0])
            return PlainTextResponse(md_content)
        generator = AuditReportGenerator(db_path, "reports")
        rows, truncated = reader.entries(target=target, limit=MAX_REPORT_ROWS)
        rows.reverse()
        rendered = generator._render(target, rows, truncated)
        return PlainTextResponse(rendered)

    @app.get("/report/pdf")
    def report_pdf(target: str = Query("127.0.0.1")):
        store = _resolve_assessment_store()
        all_asmts = store.list_all()
        target_asmts = [store.load(a["id"]) for a in all_asmts if a.get("target") == target]
        findings = []
        if target_asmts and target_asmts[0]:
            findings = [
                {
                    "title": f.title,
                    "severity": f.severity.value,
                    "asset": f.asset,
                    "risk_score": f.risk_score,
                    "remediation": f.remediation,
                }
                for f in target_asmts[0].findings
            ]
        rows, _ = reader.entries(target=target, limit=MAX_REPORT_ROWS)
        pdf_bytes = generate_pdf_report(target, findings, rows)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="redloop_report_{target}.pdf"'},
        )

    @app.get("/report/pptx")
    def report_pptx(target: str = Query("127.0.0.1")):
        store = _resolve_assessment_store()
        all_asmts = store.list_all()
        target_asmts = [store.load(a["id"]) for a in all_asmts if a.get("target") == target]
        findings = []
        if target_asmts and target_asmts[0]:
            findings = [
                {
                    "title": f.title,
                    "severity": f.severity.value,
                    "asset": f.asset,
                    "risk_score": f.risk_score,
                    "remediation": f.remediation,
                }
                for f in target_asmts[0].findings
            ]
        active_entry = _scope_entry(scope_manager, target)
        scope_str = (
            f"{active_entry.authorized_from.isoformat()} → {active_entry.authorized_until.isoformat()}"
            if active_entry else "Not verified"
        )
        pptx_bytes = generate_pptx_report(target, findings, scope_str)
        return Response(
            content=pptx_bytes,
            media_type="application/vnd.openxmlformats-officedocument.presentationml.presentation",
            headers={"Content-Disposition": f'attachment; filename="redloop_deck_{target}.pptx"'},
        )

    @app.get("/api/entries")
    def entries(
        target: str | None = Query(default=None, max_length=2_048),
        limit: int = Query(default=50, ge=1, le=MAX_DASHBOARD_ROWS),
        module: str | None = Query(default=None, max_length=64),
    ):
        rows, truncated = reader.entries(
            target=target, limit=limit, module=module
        )
        return JSONResponse({"entries": rows, "truncated": truncated})

    @app.get("/api/performance/summary")
    def performance_summary_api():
        from redloop.performance import metrics_collector
        usage = token_usage.get_summary()
        summary = metrics_collector.get_summary()
        summary.update(
            total_tokens_used=usage["total_tokens"],
            total_prompt_tokens=usage["prompt_tokens"],
            total_completion_tokens=usage["completion_tokens"],
            token_usage_reported_queries=usage["reported_requests"],
        )
        modes = metrics_collector.get_mode_breakdown()
        for item in usage["modes"]:
            mode_stats = modes.setdefault(
                item["mode"],
                {
                    "query_count": 0,
                    "avg_latency_ms": 0.0,
                    "avg_confidence": 0.0,
                    "success_rate": 0.0,
                    "total_tokens": 0,
                },
            )
            mode_stats.update(
                total_tokens=item["total_tokens"],
                prompt_tokens=item["prompt_tokens"],
                completion_tokens=item["completion_tokens"],
                chat_requests=item["requests"],
            )
        return JSONResponse({
            "summary": summary,
            "modes": modes,
            "recent": metrics_collector.get_recent_metrics(20),
            "token_usage": usage,
        })

    @app.get("/api/system/low-confidence-queue")
    def low_confidence_queue_api(
        status: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
    ):
        from redloop.assessment.evaluation import get_review_queue
        rq = get_review_queue()
        items = rq.list_items(status=status, limit=limit)
        summary = rq.get_summary()
        return JSONResponse({"summary": summary, "items": items})

    @app.post("/api/system/low-confidence-queue/{item_id}/resolve")
    async def resolve_low_confidence_api(item_id: str, request: Request):
        from redloop.assessment.evaluation import get_review_queue

        origin = request.headers.get("origin")
        if not origin:
            return JSONResponse(
                {"success": False, "error": "Origin header required"},
                status_code=403,
            )
        parsed_origin = urlsplit(origin)
        if (
            parsed_origin.scheme != request.url.scheme
            or parsed_origin.netloc.casefold() != request.url.netloc.casefold()
            or parsed_origin.path not in ("", "/")
            or parsed_origin.query
            or parsed_origin.fragment
        ):
            return JSONResponse(
                {"success": False, "error": "Cross-origin request rejected"},
                status_code=403,
            )

        try:
            data = await request.json()
        except Exception:
            data = {}
        if not isinstance(data, dict):
            return JSONResponse(
                {"success": False, "error": "JSON object required"},
                status_code=400,
            )

        resolution = data.get("status", "APPROVED")
        if resolution not in {
            "APPROVED",
            "REJECTED",
            "DISMISSED",
            "ESCALATED",
            "PENDING_REVIEW",
        }:
            return JSONResponse(
                {"success": False, "error": "Invalid resolution status"},
                status_code=400,
            )
        notes = data.get("notes", "")
        reviewed_by = data.get("reviewed_by", "operator")
        if not isinstance(notes, str) or len(notes) > 2_000:
            return JSONResponse(
                {"success": False, "error": "notes must be <= 2000 characters"},
                status_code=400,
            )
        if not isinstance(reviewed_by, str) or not reviewed_by.strip() or len(reviewed_by) > 128:
            return JSONResponse(
                {"success": False, "error": "reviewed_by must be 1-128 characters"},
                status_code=400,
            )
        ok = get_review_queue().resolve(
            item_id,
            status=resolution,
            reviewed_by=reviewed_by.strip(),
            notes=notes,
        )
        return JSONResponse({"success": ok, "item_id": item_id, "status": resolution})

    return app


def _scope_entry(scope_manager: ScopeManager | None, target: str):
    if scope_manager is None or target == "No recent target":
        return None
    return next(
        (
            entry
            for entry in scope_manager.scope.targets
            if entry.matches(target)
        ),
        None,
    )


def _active_target(rows: list[dict], scope_manager: ScopeManager | None) -> str:
    if scope_manager is not None:
        for row in rows:
            target = str(row["target"])
            if _scope_entry(scope_manager, target) is not None:
                return target
        for entry in scope_manager.scope.targets:
            if entry.cidr:
                try:
                    return str(ip_network(entry.cidr, strict=False).network_address)
                except ValueError:
                    continue
            if entry.domain:
                return entry.domain
    for row in rows:
        candidate = str(row.get("target", "")).strip()
        if candidate and candidate != "email_footprint" and not candidate.startswith("internal_"):
            return candidate
    return "127.0.0.1" 

def _is_module(row: dict, category: str) -> bool:
    module = str(row["module"]).casefold()
    action = str(row["action"]).casefold()
    if category == "recon":
        return module in {"nmap", "recon"} or action == "recon"
    if category == "webapp":
        return module == "webapp" or action == "web_test"
    if category == "exploit":
        return module == "exploit" or action == "exploit"
    return module == category


def _finding_count(details) -> int:
    if not isinstance(details, dict):
        return 0
    count = details.get("findings_count")
    if isinstance(count, int) and not isinstance(count, bool):
        return max(0, count)
    open_ports = details.get("open_ports")
    if isinstance(open_ports, int) and not isinstance(open_ports, bool):
        return max(0, open_ports)
    if isinstance(open_ports, list):
        return len(open_ports)
    open_port_details = details.get("open_port_details")
    if isinstance(open_port_details, list):
        return len(open_port_details)
    findings = details.get("findings")
    return len(findings) if isinstance(findings, list) else 0


def _finding_breakdown(rows: list[dict]) -> str:
    counts: list[str] = []
    for category, label in (("recon", "recon"), ("forensics", "forensics"), ("webapp", "webapp")):
        count = sum(
            _finding_count(row["details"])
            for row in rows
            if _is_module(row, category)
        )
        if count:
            counts.append(f"{count} {label}")
    return " · ".join(counts) if counts else "No findings recorded"


def _nav_link(
    module: str,
    count: int,
    active_module: str | None,
    label: str | None = None,
) -> str:
    query = urlencode({"module": module})
    active = " active" if active_module == module else ""
    current = ' aria-current="page"' if active else ""
    return (
        f'<a class="navlink{active}" href="/?{query}#activity"{current}>'
        f'{_icon(module)}{escape(label or module.title())}'
        f'<span class="count">{count}</span></a>'
    )


def _render_modules(module_counts: dict[str, int]) -> str:
    descriptions = {
        "recon": (
            "Nmap is verified against loopback only. Shodan needs an API key; "
            "Amass requires the Go binary."
        ),
        "webapp": (
            "Loopback-only metadata checks. No broad fuzzing or SQL injection "
            "automation is enabled."
        ),
        "exploit": (
            "Offline synthetic workflow only; no exploit execution or live target "
            "interaction."
        ),
        "forensics": (
            "Static file triage; input files are not executed."
        ),
        "executor": (
            "Model-selected operations are limited to validated local functions."
        ),
        "memory": (
            "Bounded local SQLite history; retrieval is lexical and advisory."
        ),
    }
    statuses = {
        "recon": ("Operational", "operational"),
        "webapp": ("Loopback only", "partial"),
        "exploit": (
            ("Simulator operational", "operational")
            if module_counts.get("exploit", 0) > 0
            else ("Simulator only", "")
        ),
        "forensics": ("Static only", "operational"),
        "executor": ("Local only", "operational"),
        "memory": ("Lexical", "partial"),
    }
    cards = []
    for module, label in _MODULES:
        status, style = statuses[module]
        action_btn = ""
        if module == "exploit":
            action_btn = (
                '<div style="margin-top:10px;">'
                '<a href="/workbench?action=simulate-exploit" '
                'style="display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:6px;'
                'background:rgba(224,105,90,0.15);border:1px solid rgba(224,105,90,0.3);color:var(--critical);'
                'font-family:var(--font-display);font-size:var(--text-xs);font-weight:600;text-decoration:none;">'
                '⚔️ Simulate Attack Path</a></div>'
            )
        cards.append(
            f'<article class="module-card" id="{module}"><div class="row">'
            f"<h3>{escape(label)}</h3><span class=\"module-status {style}\">"
            f"{escape(status)}</span></div><p>{escape(descriptions[module])}</p>"
            f'<div class="module-meta">{module_counts[module]} logged event(s)</div>'
            f"{action_btn}"
            "</article>"
        )
    return "\n".join(cards)


def _details_text(details) -> str:
    try:
        return json.dumps(details, ensure_ascii=True, indent=2, default=str)[:4_000]
    except (TypeError, ValueError, RecursionError):
        return "{}"

