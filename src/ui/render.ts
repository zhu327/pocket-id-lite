import { baseCss, logoSvg, CROSS_SVG, CHECK_SVG } from './style';

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function jsonForScript(value: unknown): string {
  return JSON.stringify(value).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
}

export interface PageOptions {
  title: string;
  appName: string;
  body: string;
  /** Inline scripts appended at the end of the body. */
  scripts?: string;
  /** CSP nonce; required for inline scripts under the strict page CSP. */
  nonce?: string;
}

export function renderPage({ title, appName, body, scripts, nonce }: PageOptions): string {
  const nonceAttr = nonce ? ` nonce="${escapeHtml(nonce)}"` : '';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="color-scheme" content="light dark" />
<link rel="icon" type="image/svg+xml" href="/img/logo.svg" />
<title>${escapeHtml(title)} · ${escapeHtml(appName)}</title>
<style>${baseCss()}</style>
</head>
<body>
${body}
${scripts ? `<script${nonceAttr}>${scripts}</script>` : ''}
</body>
</html>`;
}

/**
 * Shared vanilla-JS UI helpers (Pocket ID-style behavior, no dependencies):
 *
 * - `friendlyWebauthnError`: human-readable messages for canceled/timed-out
 *   passkey prompts instead of raw DOMException names (mirrors upstream's
 *   `getWebauthnErrorMessage`).
 * - `setIndicator`: logo tile → animated red cross on error, green checkmark
 *   on success.
 * - `toast`, `confirmDialog`, `copyText`: admin page interaction primitives.
 */
export function sharedUiJs(): string {
  const logo = jsonForScript(logoSvg(40));
  const cross = jsonForScript(CROSS_SVG);
  const check = jsonForScript(CHECK_SVG);
  const copyIcon = jsonForIcon();
  return `
var LOGO_HTML = ${logo};
var CROSS_HTML = ${cross};
var CHECK_HTML = ${check};
var COPY_ICON = ${copyIcon};

function setIndicator(el, state) {
  if (!el) return;
  el.classList.remove('state-error', 'state-success');
  if (state === 'error') {
    el.classList.add('state-error');
    el.innerHTML = CROSS_HTML;
  } else if (state === 'success') {
    el.classList.add('state-success');
    el.innerHTML = CHECK_HTML;
  } else {
    el.innerHTML = LOGO_HTML;
  }
}

function friendlyWebauthnError(e) {
  if (e && e.name === 'NotAllowedError') return 'The passkey prompt was canceled or timed out';
  if (e && e.name === 'AbortError') return 'Passkey verification was canceled';
  if (e && e.name === 'NotSupportedError') return 'WebAuthn is not supported by this browser';
  if (e && e.name === 'SecurityError') return 'WebAuthn is not available on this domain. Contact your administrator to fix it.';
  if (e && e.message) return e.message;
  return 'An unknown error occurred';
}

function swapText(el, message) {
  if (!el) return;
  el.textContent = message;
  el.classList.remove('fade-swap');
  void el.offsetWidth;
  el.classList.add('fade-swap');
}

function toast(message, kind) {
  var stack = document.querySelector('.toast-stack');
  if (!stack) {
    stack = document.createElement('div');
    stack.className = 'toast-stack';
    stack.setAttribute('aria-live', 'polite');
    document.body.appendChild(stack);
  }
  var el = document.createElement('div');
  el.className = 'toast toast-' + (kind || 'info');
  var icon = kind === 'error' ? CROSS_HTML : CHECK_HTML;
  el.innerHTML = '<span class="toast-icon">' + icon + '</span><span class="toast-msg"></span>';
  el.querySelector('.toast-msg').textContent = message;
  stack.appendChild(el);
  setTimeout(function () {
    el.classList.add('toast-out');
    setTimeout(function () { el.remove(); }, 220);
  }, 4200);
}

function confirmDialog(opts) {
  opts = opts || {};
  return new Promise(function (resolve) {
    var overlay = document.createElement('div');
    overlay.className = 'dialog-overlay';
    overlay.innerHTML = '<div class="dialog" role="alertdialog" aria-modal="true">' +
      '<h2 class="dialog-title"></h2><p class="dialog-desc"></p>' +
      '<div class="dialog-actions">' +
      '<button type="button" class="btn btn-outline" data-cancel></button>' +
      '<button type="button" class="btn" data-confirm></button>' +
      '</div></div>';
    overlay.querySelector('.dialog-title').textContent = opts.title || 'Are you sure?';
    overlay.querySelector('.dialog-desc').textContent = opts.description || '';
    var cancelBtn = overlay.querySelector('[data-cancel]');
    var confirmBtn = overlay.querySelector('[data-confirm]');
    cancelBtn.textContent = opts.cancelLabel || 'Cancel';
    confirmBtn.textContent = opts.confirmLabel || 'Confirm';
    if (opts.danger) confirmBtn.className = 'btn btn-destructive';
    function done(value) {
      overlay.remove();
      document.removeEventListener('keydown', onKey);
      resolve(value);
    }
    function onKey(e) { if (e.key === 'Escape') done(false); }
    cancelBtn.addEventListener('click', function () { done(false); });
    confirmBtn.addEventListener('click', function () { done(true); });
    overlay.addEventListener('click', function (e) { if (e.target === overlay) done(false); });
    document.addEventListener('keydown', onKey);
    document.body.appendChild(overlay);
    confirmBtn.focus();
  });
}

function copyText(text, btn) {
  function done(ok) {
    if (btn) {
      var prev = btn.innerHTML;
      btn.classList.add('copied');
      btn.innerHTML = CHECK_HTML.replace('width="24" height="24"', 'width="14" height="14"');
      setTimeout(function () {
        btn.classList.remove('copied');
        btn.innerHTML = prev;
      }, 1500);
    }
    if (ok) toast('Copied to clipboard', 'success');
    else toast('Copy failed — select and copy manually', 'error');
  }
  function fallback() {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    ta.remove();
    done(ok);
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(function () { done(true); }, fallback);
  } else {
    fallback();
  }
}

function bindCopyButtons() {
  document.addEventListener('click', function (e) {
    var btn = e.target && e.target.closest ? e.target.closest('.copy-btn') : null;
    if (btn && btn.dataset.copy !== undefined) copyText(btn.dataset.copy, btn);
  });
}
`.trim();
}

function jsonForIcon(): string {
  return jsonForScript(
    '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>',
  );
}

/** Vanilla JS conversion between WebAuthn JSON and `navigator.credentials` shapes. */
export function webauthnClientJs(): string {
  return `
function b64urlToBuf(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4;
  if (pad) s += '='.repeat(4 - pad);
  const bin = atob(s);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u.buffer;
}
function bufToB64url(buf) {
  const u = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < u.length; i++) bin += String.fromCharCode(u[i]);
  return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
}
function optionsFromJson(o) {
  const n = Object.assign({}, o);
  n.challenge = b64urlToBuf(o.challenge);
  if (o.allowCredentials) {
    n.allowCredentials = o.allowCredentials.map(function (c) {
      return Object.assign({}, c, { id: b64urlToBuf(c.id) });
    });
  }
  if (o.excludeCredentials) {
    n.excludeCredentials = o.excludeCredentials.map(function (c) {
      return Object.assign({}, c, { id: b64urlToBuf(c.id) });
    });
  }
  if (o.user && o.user.id) {
    n.user = Object.assign({}, o.user, { id: b64urlToBuf(o.user.id) });
  }
  return n;
}
function registrationResponseToJson(cred) {
  return {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    response: {
      attestationObject: bufToB64url(cred.response.attestationObject),
      clientDataJSON: bufToB64url(cred.response.clientDataJSON),
      transports: (cred.response.getTransports && cred.response.getTransports()) || []
    },
    clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
  };
}
function authenticationResponseToJson(cred) {
  return {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    response: {
      authenticatorData: bufToB64url(cred.response.authenticatorData),
      clientDataJSON: bufToB64url(cred.response.clientDataJSON),
      signature: bufToB64url(cred.response.signature),
      userHandle: cred.response.userHandle ? bufToB64url(cred.response.userHandle) : null
    },
    clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
  };
}
async function postJson(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify(body || {})
  });
  const data = await res.json().catch(function () { return {}; });
  if (!res.ok) {
    const err = new Error(data.message || data.error_description || data.error || ('HTTP ' + res.status));
    err.status = res.status;
    throw err;
  }
  return data;
}
`.trim();
}
