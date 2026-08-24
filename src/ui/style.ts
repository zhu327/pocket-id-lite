/**
 * Pocket ID-inspired design tokens. The original frontend is Tailwind +
 * shadcn-svelte; this is a dependency-free vanilla HTML/CSS recreation.
 */

export const LOGO_PATH =
  'M-250.368,-706.48C-166.912,-706.48 -83.456,-706.48 0,-706.48C149.377,-706.48 270.906,-584.953 270.906,-435.576C270.906,-376.876 252.438,-321.028 217.506,-274.062C183.258,-228.019 136.385,-194.563 81.955,-177.305C76.939,-175.715 71.924,-174.124 66.908,-172.534C54.955,-231.481 43.003,-290.429 31.05,-349.376C34.355,-350.974 37.661,-352.571 40.966,-354.169C73.345,-369.822 94.269,-403.156 94.269,-439.094C94.269,-491.073 51.982,-533.36 0,-533.36C-51.978,-533.36 -94.267,-491.073 -94.267,-439.094C-94.267,-403.156 -73.344,-369.822 -40.963,-354.169C-37.718,-352.6 -34.473,-351.032 -31.228,-349.463C-50.48,-230.815 -69.733,-112.167 -88.985,6.48C-142.779,6.48 -196.574,6.48 -250.368,6.48Z';

export function logoSvg(size = 44): string {
  return `<svg class="logo" width="${size}" height="${size}" viewBox="-346.211 -706.48 712.96 712.96" role="img" aria-label="Logo" xmlns="http://www.w3.org/2000/svg"><path fill="currentColor" d="${LOGO_PATH}"></path></svg>`;
}

/** Animated cross mark, shown in the status indicator on error. */
export const CROSS_SVG =
  '<svg class="mark" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12" pathLength="1"/><path d="M18 6L6 18" pathLength="1"/></svg>';

/** Animated checkmark, shown in the status indicator on success. */
export const CHECK_SVG =
  '<svg class="mark" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 12.5l5.5 5.5L20 6.5" pathLength="1"/></svg>';

/** Right arrow between the logo and the client avatar on the consent page. */
export const ARROW_SVG =
  '<svg class="fig-arrow" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>';

/** Small lucide-style icons for the consent scope list. */
export function scopeIcon(name: string): string {
  const common =
    'width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"';
  switch (name) {
    case 'email':
      return `<svg ${common}><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 5L2 7"/></svg>`;
    case 'profile':
      return `<svg ${common}><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>`;
    default:
      return `<svg ${common}><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>`;
  }
}

export function baseCss(): string {
  return `
:root {
  color-scheme: light dark;
  --radius: 0.625rem;
  --background: oklch(1 0 0);
  --foreground: oklch(0.145 0 0);
  --card: oklch(1 0 0);
  --card-foreground: oklch(0.145 0 0);
  --popover: oklch(1 0 0);
  --popover-foreground: oklch(0.145 0 0);
  --primary: oklch(0.205 0 0);
  --primary-foreground: oklch(0.985 0 0);
  --secondary: oklch(0.97 0 0);
  --secondary-foreground: oklch(0.205 0 0);
  --muted: oklch(0.97 0 0);
  --muted-foreground: oklch(0.556 0 0);
  --accent: oklch(0.97 0 0);
  --accent-foreground: oklch(0.205 0 0);
  --destructive: oklch(0.577 0.245 27.325);
  --destructive-foreground: oklch(0.985 0 0);
  --warning: oklch(0.96 0.06 85);
  --warning-foreground: oklch(0.32 0.07 70);
  --border: oklch(0.922 0 0);
  --input: oklch(0.922 0 0);
  --ring: oklch(0.708 0 0);
  --sidebar: oklch(0.985 0 0);
  --sidebar-foreground: oklch(0.145 0 0);
  --sidebar-accent: oklch(0.97 0 0);
  --sidebar-border: oklch(0.922 0 0);
}
@media (prefers-color-scheme: dark) {
  :root {
    --background: oklch(0.145 0 0);
    --foreground: oklch(0.985 0 0);
    --card: oklch(0.205 0 0);
    --card-foreground: oklch(0.985 0 0);
    --popover: oklch(0.205 0 0);
    --popover-foreground: oklch(0.985 0 0);
    --primary: oklch(0.922 0 0);
    --primary-foreground: oklch(0.205 0 0);
    --secondary: oklch(0.269 0 0);
    --secondary-foreground: oklch(0.985 0 0);
    --muted: oklch(0.269 0 0);
    --muted-foreground: oklch(0.708 0 0);
    --accent: oklch(0.269 0 0);
    --accent-foreground: oklch(0.985 0 0);
    --destructive: oklch(0.704 0.191 22.216);
    --destructive-foreground: oklch(0.985 0 0);
    --warning: oklch(0.42 0.09 70);
    --warning-foreground: oklch(0.93 0.03 85);
    --border: oklch(1 0 0 / 10%);
    --input: oklch(1 0 0 / 15%);
    --ring: oklch(0.556 0 0);
    --sidebar: oklch(0.205 0 0);
    --sidebar-foreground: oklch(0.985 0 0);
    --sidebar-accent: oklch(0.269 0 0);
    --sidebar-border: oklch(1 0 0 / 10%);
  }
}
@font-face { font-family: 'Gloock'; src: url('/fonts/Gloock-Regular.woff') format('woff'); font-display: swap; }
*, *::before, *::after { box-sizing: border-box; border-color: var(--border); }
html, body { margin: 0; padding: 0; }
body {
  background: var(--background);
  color: var(--foreground);
  font-family: ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
::selection { background: color-mix(in oklab, var(--primary) 20%, transparent); }
a { color: inherit; text-decoration: none; }
button { cursor: pointer; font: inherit; }
input, select, textarea { font: inherit; }
button:focus-visible, a:focus-visible, [role='button']:focus-visible {
  outline: 2px solid var(--ring);
  outline-offset: 2px;
  border-radius: calc(var(--radius) - 4px);
}
.font-gloock { font-family: 'Gloock', Georgia, 'Times New Roman', serif; }
.logo { color: var(--foreground); display: block; }

/* Login / setup centered layout */
.auth-page {
  min-height: 100dvh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  /* Subtle top glow + dot grid, adapts to light/dark via tokens. */
  background-image:
    radial-gradient(ellipse 55% 42% at 50% 0%, color-mix(in oklab, var(--foreground) 5%, transparent), transparent 70%),
    radial-gradient(circle, color-mix(in oklab, var(--foreground) 6%, transparent) 1px, transparent 1px);
  background-size: 100% 100%, 24px 24px;
}
.auth-card {
  width: 100%;
  max-width: 460px;
  background: var(--card);
  color: var(--card-foreground);
  border: 1px solid var(--border);
  border-radius: calc(var(--radius) + 2px);
  box-shadow: 0 1px 2px rgb(0 0 0 / 0.04), 0 12px 32px rgb(0 0 0 / 0.09);
  padding: 40px 36px;
  text-align: center;
}
.auth-card p.muted { transition: color 0.25s ease; }
.auth-card h1 { font-family: 'Gloock', Georgia, serif; font-weight: 700; font-size: 30px; margin: 20px 0 8px; letter-spacing: -0.01em; }
.auth-card p.muted { color: var(--muted-foreground); margin: 0 0 24px; }
.auth-card.wide { max-width: 520px; }
.logo-wrap { display: flex; justify-content: center; }

/* Status indicator: muted tile with the logo; flips to a red cross on error
   and a green checkmark on success (same logic as the upstream login page). */
.indicator {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 16px;
  padding: 12px;
  background: var(--muted);
  color: var(--foreground);
  transition: background-color 0.3s ease, color 0.3s ease;
}
.indicator.state-error { background: oklch(0.89 0.06 20); color: oklch(0.5 0.2 25); }
.indicator.state-success { background: oklch(0.91 0.09 150); color: oklch(0.5 0.15 150); }
@media (prefers-color-scheme: dark) {
  .indicator.state-error { background: oklch(0.32 0.09 20); color: oklch(0.85 0.12 20); }
  .indicator.state-success { background: oklch(0.33 0.1 150); color: oklch(0.87 0.14 150); }
}
.mark path { stroke-dasharray: 1; stroke-dashoffset: 1; animation: drawStroke 0.3s ease forwards; }
.mark path:nth-of-type(2) { animation-delay: 0.18s; }
@keyframes drawStroke { to { stroke-dashoffset: 0; } }

/* Consent page: logo tile + client tile slide together on success. */
.consent-figures { display: flex; align-items: center; justify-content: center; gap: 12px; }
.fig-box {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 64px;
  height: 64px;
  border-radius: 16px;
  background: var(--muted);
  color: var(--foreground);
  transition: transform 0.5s ease-in, background-color 0.25s ease, color 0.25s ease;
}
.fig-box .avatar { background: color-mix(in oklab, var(--foreground) 9%, transparent); font-size: 14px; width: 40px; height: 40px; }
.fig-arrow { color: var(--muted-foreground); transition: opacity 0.35s ease; }
.consent-figures.state-done .fig-a { transform: translateX(84px); }
.consent-figures.state-done .fig-b { transform: translateX(-84px); }
.consent-figures.state-done .fig-arrow { opacity: 0; }
.fig-b.state-success { background: oklch(0.91 0.09 150); color: oklch(0.5 0.15 150); }
.fig-b.state-error { background: oklch(0.89 0.06 20); color: oklch(0.5 0.2 25); }
@media (prefers-color-scheme: dark) {
  .fig-b.state-success { background: oklch(0.33 0.1 150); color: oklch(0.87 0.14 150); }
  .fig-b.state-error { background: oklch(0.32 0.09 20); color: oklch(0.85 0.12 20); }
}
.account-card {
  display: flex;
  align-items: center;
  gap: 12px;
  text-align: left;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 14px 16px;
  margin: 4px 0 12px;
}
.account-card .avatar { width: 40px; height: 40px; font-size: 14px; flex-shrink: 0; }
.account-name { font-weight: 500; font-size: 14px; overflow-wrap: anywhere; }
.account-sub { font-size: 12px; color: var(--muted-foreground); overflow-wrap: anywhere; }
.consent-box { text-align: left; border: 1px solid var(--border); border-radius: var(--radius); padding: 16px 16px 8px; margin-bottom: 22px; }
.consent-box .consent-head { color: var(--muted-foreground); font-size: 13px; margin: 0 0 6px; }
.scope-item { display: flex; gap: 12px; align-items: center; padding: 8px 0; }
.scope-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--muted);
  border-radius: 10px;
  padding: 8px;
  flex-shrink: 0;
}
.scope-name { font-size: 13px; font-weight: 600; }
.scope-desc { font-size: 12px; color: var(--muted-foreground); }
.switch-link { display: block; margin-top: 18px; font-size: 12px; color: var(--muted-foreground); }
.switch-link:hover { text-decoration: underline; color: var(--foreground); }

/* Controls */
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  border: 1px solid transparent;
  border-radius: calc(var(--radius) - 2px);
  background: var(--primary);
  color: var(--primary-foreground);
  font-weight: 500;
  font-size: 14px;
  height: 40px;
  padding: 0 20px;
  box-shadow: 0 1px 2px rgb(0 0 0 / 0.1);
  transition: opacity 0.15s ease, transform 0.15s ease, background 0.15s ease, box-shadow 0.15s ease;
  white-space: nowrap;
}
.btn:hover { opacity: 0.9; box-shadow: 0 2px 4px rgb(0 0 0 / 0.14); }
.btn-secondary, .btn-outline { box-shadow: none; }
.btn-secondary:hover, .btn-outline:hover { box-shadow: none; }
.btn:active { transform: translateY(1px); }
.btn:disabled { opacity: 0.5; cursor: not-allowed; }
.btn-secondary { background: var(--secondary); color: var(--secondary-foreground); border-color: var(--border); }
.btn-outline { background: transparent; color: var(--foreground); border-color: var(--input); }
.btn-destructive { background: var(--destructive); color: var(--destructive-foreground); }
.btn-sm { height: 32px; padding: 0 12px; font-size: 13px; }
.btn-block { width: 100%; }
.btn-row { display: flex; gap: 12px; justify-content: center; margin-top: 28px; }
.btn-row .btn { flex: 1; }

.field { text-align: left; margin-bottom: 14px; }
.field label { display: block; font-size: 13px; font-weight: 500; margin-bottom: 6px; color: var(--foreground); }
.field input, .field select, .field textarea {
  width: 100%;
  height: 40px;
  border-radius: calc(var(--radius) - 2px);
  border: 1px solid var(--input);
  background: var(--background);
  color: var(--foreground);
  padding: 0 12px;
  outline: none;
  transition: border-color 0.15s ease, box-shadow 0.15s ease;
}
.field textarea { height: auto; min-height: 72px; padding: 8px 12px; resize: vertical; }
.field input:focus, .field select:focus, .field textarea:focus {
  border-color: var(--ring);
  box-shadow: 0 0 0 3px color-mix(in oklab, var(--ring) 25%, transparent);
}
/* Custom chevron so native selects match the rest of the design system. */
.field select {
  appearance: none;
  -webkit-appearance: none;
  padding-right: 34px;
  background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='14' height='14' viewBox='0 0 24 24' fill='none' stroke='%238e9199' stroke-width='2.5' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='m6 9 6 6 6-6'/%3E%3C/svg%3E");
  background-repeat: no-repeat;
  background-position: right 12px center;
}
.field label.checkbox {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 400;
}
.field input[type='checkbox'] {
  width: 16px;
  height: 16px;
  padding: 0;
  margin: 0;
  accent-color: var(--primary);
  flex-shrink: 0;
}
.field .hint { color: var(--muted-foreground); font-size: 12px; margin-top: 4px; }
.grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }

.alert {
  border-radius: calc(var(--radius) - 2px);
  padding: 10px 14px;
  font-size: 13px;
  margin-bottom: 16px;
}
.alert-error { background: color-mix(in oklab, var(--destructive) 10%, transparent); color: var(--destructive); border: 1px solid color-mix(in oklab, var(--destructive) 30%, transparent); border-left: 3px solid var(--destructive); }
.alert-success { background: color-mix(in oklab, oklch(0.7 0.17 150) 10%, transparent); color: oklch(0.45 0.14 150); border: 1px solid color-mix(in oklab, oklch(0.7 0.17 150) 30%, transparent); border-left: 3px solid oklch(0.55 0.14 150); }
.alert-info { background: color-mix(in oklab, oklch(0.55 0.2 250) 8%, transparent); color: oklch(0.5 0.16 250); border: 1px solid color-mix(in oklab, oklch(0.55 0.2 250) 25%, transparent); border-left: 3px solid oklch(0.55 0.2 250); }
@media (prefers-color-scheme: dark) {
  .alert-success, .badge-success, .muted.status-success { color: oklch(0.82 0.13 150); }
  .alert-info { color: oklch(0.82 0.11 250); }
  .alert-success { border-left-color: oklch(0.75 0.16 150); }
  .toast-success { border-left-color: oklch(0.75 0.16 150); }
  .toast-success .toast-icon { color: oklch(0.75 0.16 150); }
}

/* Admin layout */
.admin-shell { min-height: 100dvh; background: color-mix(in oklab, var(--muted) 40%, transparent); }
.admin-header {
  height: 64px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 24px;
  border-bottom: 1px solid var(--border);
  background: var(--background);
  position: sticky;
  top: 0;
  z-index: 10;
}
.admin-header .brand { display: flex; align-items: center; gap: 12px; }
.admin-header .brand h1 { font-family: 'Gloock', Georgia, serif; font-size: 22px; margin: 0; }
.admin-header .brand .divider { width: 1px; height: 20px; background: var(--border); }
.admin-header .user { display: flex; align-items: center; gap: 10px; font-size: 13px; color: var(--muted-foreground); }
.admin-body { display: flex; min-height: calc(100dvh - 64px); }
.sidebar {
  width: 250px;
  flex-shrink: 0;
  padding: 24px 16px;
  background: var(--sidebar);
  color: var(--sidebar-foreground);
  border-right: 1px solid var(--sidebar-border);
}
.sidebar .section-label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted-foreground); margin: 4px 12px 8px; }
.sidebar a {
  display: block;
  border-radius: calc(var(--radius) - 2px);
  padding: 7px 12px;
  color: var(--muted-foreground);
  font-size: 14px;
  margin-bottom: 2px;
  transition: background 0.12s ease, color 0.12s ease;
}
.sidebar a:hover { background: color-mix(in oklab, var(--sidebar-accent) 70%, transparent); color: var(--foreground); }
.sidebar a.active { background: var(--card); color: var(--foreground); font-weight: 500; box-shadow: 0 1px 2px rgb(0 0 0 / 0.05); }
.admin-main { flex: 1; padding: 28px; min-width: 0; }
.admin-footer { text-align: center; color: var(--muted-foreground); font-size: 12px; padding: 12px 0 20px; }

.card {
  background: var(--card);
  color: var(--card-foreground);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: 0 1px 2px rgb(0 0 0 / 0.03);
  padding: 22px;
  margin-bottom: 20px;
}
.card h2 { margin: 0 0 4px; font-size: 17px; font-weight: 600; }
.card h3 { margin: 18px 0 8px; font-size: 14px; font-weight: 600; }
.card .card-desc { color: var(--muted-foreground); margin: 0 0 18px; font-size: 13px; }
.page-title { font-family: 'Gloock', Georgia, serif; font-size: 28px; margin: 0 0 4px; }
.page-desc { color: var(--muted-foreground); margin: 0 0 22px; }

table.list { width: 100%; border-collapse: collapse; font-size: 13px; }
table.list th { text-align: left; font-weight: 500; color: var(--muted-foreground); padding: 8px 12px; border-bottom: 1px solid var(--border); white-space: nowrap; }
table.list td { padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: middle; }
table.list tr:last-child td { border-bottom: 0; }
table.list tbody tr { transition: background 0.12s ease; }
table.list tr:hover td { background: color-mix(in oklab, var(--muted) 55%, transparent); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
.muted { color: var(--muted-foreground); }
.muted.status-error { color: var(--destructive); }
.muted.status-success { color: oklch(0.55 0.14 150); }

.badge {
  display: inline-flex;
  align-items: center;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 500;
  padding: 2px 9px;
  border: 1px solid transparent;
}
.badge-default { background: var(--primary); color: var(--primary-foreground); }
.badge-outline { border-color: var(--input); color: var(--muted-foreground); }
.badge-destructive { background: color-mix(in oklab, var(--destructive) 12%, transparent); color: var(--destructive); border-color: color-mix(in oklab, var(--destructive) 30%, transparent); }
.badge-success { background: color-mix(in oklab, oklch(0.7 0.17 150) 12%, transparent); color: oklch(0.45 0.14 150); border-color: color-mix(in oklab, oklch(0.7 0.17 150) 30%, transparent); }

.avatar {
  width: 32px;
  height: 32px;
  border-radius: 50%;
  background: var(--muted);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 12px;
  font-weight: 600;
  color: var(--muted-foreground);
}
.actions { display: flex; gap: 8px; justify-content: flex-end; }
.toolbar { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; margin-bottom: 16px; }
.toolbar .spacer { flex: 1; }
.secret-box {
  background: var(--muted);
  border: 1px dashed var(--border);
  border-radius: calc(var(--radius) - 2px);
  padding: 12px 14px;
  font-family: ui-monospace, Menlo, monospace;
  font-size: 12px;
  word-break: break-all;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
/* Toasts (bottom-right stack) */
.toast-stack {
  position: fixed;
  right: 20px;
  bottom: 20px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  z-index: 100;
  max-width: min(380px, calc(100vw - 40px));
}
.toast {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  background: var(--popover);
  color: var(--popover-foreground);
  border: 1px solid var(--border);
  border-left-width: 3px;
  border-radius: var(--radius);
  box-shadow: 0 8px 24px rgb(0 0 0 / 0.14);
  padding: 12px 14px;
  font-size: 13px;
  animation: toastIn 0.22s cubic-bezier(0.21, 1.02, 0.73, 1);
}
.toast.toast-out { animation: toastOut 0.2s ease-in forwards; }
.toast-success { border-left-color: oklch(0.6 0.15 150); }
.toast-error { border-color: color-mix(in oklab, var(--destructive) 45%, transparent); border-left-color: var(--destructive); }
.toast-icon { flex-shrink: 0; display: inline-flex; margin-top: 1px; }
.toast-error .toast-icon { color: var(--destructive); }
.toast-success .toast-icon { color: oklch(0.6 0.15 150); }
@keyframes toastIn { from { opacity: 0; transform: translateX(24px); } to { opacity: 1; transform: none; } }
@keyframes toastOut { to { opacity: 0; transform: translateY(8px); } }

/* Confirm dialog (replaces window.confirm for destructive actions) */
.dialog-overlay {
  position: fixed;
  inset: 0;
  background: rgb(0 0 0 / 0.55);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
  z-index: 90;
  animation: fadeIn 0.15s ease-out;
}
.dialog {
  width: 100%;
  max-width: 430px;
  background: var(--card);
  color: var(--card-foreground);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: 0 16px 48px rgb(0 0 0 / 0.22);
  padding: 24px;
}
.dialog {
  animation: dialogIn 0.18s cubic-bezier(0.21, 1.02, 0.73, 1) both;
}
@keyframes dialogIn { from { opacity: 0; transform: scale(0.96) translateY(10px); } to { opacity: 1; transform: none; } }
.dialog h2 { margin: 0 0 8px; font-size: 16px; font-weight: 600; }
.dialog p { margin: 0; color: var(--muted-foreground); font-size: 13px; }
.dialog .dialog-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 22px; }

/* Copy-to-clipboard ghost button */
.copy-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 26px;
  height: 26px;
  border: 0;
  background: transparent;
  color: var(--muted-foreground);
  border-radius: 6px;
  padding: 0;
  flex-shrink: 0;
  vertical-align: middle;
}
.copy-btn:hover { background: var(--muted); color: var(--foreground); }
.copy-btn.copied { color: oklch(0.6 0.15 150); }

.hidden { display: none !important; }
.empty { text-align: center; color: var(--muted-foreground); padding: 28px 0; }
.spin { display: inline-block; width: 14px; height: 14px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin 0.7s linear infinite; vertical-align: -2px; }
@keyframes spin { to { transform: rotate(360deg); } }
@keyframes fadeIn { from { opacity: 0; } to { opacity: 1; } }
.fade-in { animation: cardIn 0.35s cubic-bezier(0.21, 1.02, 0.73, 1) both; }
@keyframes cardIn { from { opacity: 0; transform: translateY(12px); } to { opacity: 1; transform: none; } }
.tab-panel:not(.hidden) { animation: fadeIn 0.2s ease-out; }
.toolbar-end { align-items: flex-end; }
.fade-swap { animation: fadeIn 0.25s ease-out; }
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation-duration: 0.01ms !important; transition-duration: 0.01ms !important; }
}
.mt-4 { margin-top: 16px; }
.mb-4 { margin-bottom: 16px; }
.flex { display: flex; }
.flex-wrap { flex-wrap: wrap; }
.items-center { align-items: center; }
.justify-between { justify-content: space-between; }
.gap-2 { gap: 8px; }
.gap-3 { gap: 12px; }
.w-full { width: 100%; }
.text-xs { font-size: 12px; }
.text-sm { font-size: 13px; }
.text-right { text-align: right; }
.break-all { word-break: break-all; }
@media (max-width: 900px) {
  .admin-body { flex-direction: column; }
  .sidebar { width: 100%; border-right: 0; border-bottom: 1px solid var(--sidebar-border); padding: 12px 16px; display: flex; gap: 4px; overflow-x: auto; }
  .sidebar .section-label { display: none; }
  .grid-2 { grid-template-columns: 1fr; }
}
`.trim();
}
