import { escapeHtml, renderPage, sharedUiJs, webauthnClientJs } from './render';
import { logoSvg } from './style';

export interface SettingsPageOptions {
  appName: string;
  user: {
    id: string;
    username: string;
    email: string | null;
    first_name: string | null;
    last_name: string | null;
    display_name: string | null;
    is_admin: boolean;
  };
  nonce?: string;
}

/**
 * Self-service page for any signed-in user (non-admins land here after login):
 * edit own profile and manage own passkeys. Admins keep using `/admin`.
 */
export function renderSettingsPage(options: SettingsPageOptions): string {
  const initials = (options.user.username || '?').slice(0, 2).toUpperCase();

  const body = `
<div class="admin-shell">
  <header class="admin-header">
    <div class="brand">
      <a href="/" aria-label="${escapeHtml(options.appName)}">${logoSvg(32)}</a>
      <div class="divider"></div>
      <h1>Account</h1>
    </div>
    <div class="user">
      <span class="avatar">${escapeHtml(initials)}</span>
      <span>${escapeHtml(options.user.display_name || options.user.username)}</span>
      <button type="button" class="btn btn-outline btn-sm" id="logout-btn">Log out</button>
    </div>
  </header>

  <div class="admin-body">
    <aside class="sidebar">
      <nav>
        <a href="#profile" data-tab="profile" class="active">Profile</a>
        <a href="#passkeys" data-tab="passkeys">Passkeys</a>
      </nav>
    </aside>

    <main class="admin-main">
      <section class="tab-panel" id="tab-profile">
        <div class="card">
          <h2>Profile</h2>
          <form id="profile-form" class="form-grid">
            <label class="field">
              <span>Username</span>
              <input type="text" id="pf-username" value="${escapeHtml(options.user.username)}" disabled />
              <small class="muted">Your username cannot be changed.</small>
            </label>
            <label class="field">
              <span>Display name</span>
              <input type="text" id="pf-display-name" value="${escapeHtml(options.user.display_name || '')}" maxlength="100" />
            </label>
            <label class="field">
              <span>First name</span>
              <input type="text" id="pf-first-name" value="${escapeHtml(options.user.first_name || '')}" maxlength="100" />
            </label>
            <label class="field">
              <span>Last name</span>
              <input type="text" id="pf-last-name" value="${escapeHtml(options.user.last_name || '')}" maxlength="100" />
            </label>
            <label class="field">
              <span>Email</span>
              <input type="email" id="pf-email" value="${escapeHtml(options.user.email || '')}" maxlength="254" />
              <small class="muted">Not verified — relying parties must not auto-trust this address.</small>
            </label>
            <div class="form-actions">
              <button type="submit" class="btn" id="profile-save">Save changes</button>
            </div>
          </form>
        </div>
      </section>

      <section class="tab-panel hidden" id="tab-passkeys">
        <div class="card">
          <div class="card-head">
            <h2>Passkeys</h2>
            <button type="button" class="btn btn-sm" id="add-passkey-btn">Add passkey</button>
          </div>
          <table class="list">
            <thead><tr><th>Name</th><th>Credential ID</th><th>Created</th><th>Last used</th><th class="text-right">Actions</th></tr></thead>
            <tbody id="own-passkeys-table"><tr><td colspan="5" class="empty"><span class="spin"></span> Loading…</td></tr></tbody>
          </table>
          <p class="muted text-xs mt-2">Passkeys are bound to the authenticator that created them. Revoke any you no longer recognize.</p>
        </div>
      </section>
    </main>
  </div>

  <footer class="admin-footer">Powered by <strong>${escapeHtml(options.appName)}</strong></footer>
</div>`;

  const scripts = `
${webauthnClientJs()}
${sharedUiJs()}
(function () {
  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function fmtDate(ts) {
    if (!ts) return '—';
    return new Date(ts).toLocaleString();
  }

  async function api(path, options) {
    var opts = options || {};
    var res = await fetch(path, {
      method: opts.method || 'GET',
      headers: Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {}),
      credentials: 'same-origin',
      body: opts.body ? JSON.stringify(opts.body) : undefined
    });
    var data = await res.json().catch(function () { return {}; });
    if (!res.ok) {
      var err = new Error(data.message || data.error_description || data.error || ('HTTP ' + res.status));
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function activateTab(name) {
    document.querySelectorAll('.tab-panel').forEach(function (el) { el.classList.add('hidden'); });
    var panel = document.getElementById('tab-' + name);
    if (panel) panel.classList.remove('hidden');
    document.querySelectorAll('.sidebar a').forEach(function (a) {
      a.classList.toggle('active', a.dataset.tab === name);
    });
    if (name === 'passkeys') loadPasskeys();
    window.location.hash = name;
  }
  document.querySelectorAll('.sidebar a').forEach(function (a) {
    a.addEventListener('click', function (e) { e.preventDefault(); activateTab(a.dataset.tab); });
  });
  window.addEventListener('hashchange', function () {
    var tab = (window.location.hash || '#profile').slice(1);
    if (document.getElementById('tab-' + tab)) activateTab(tab);
  });

  // ── Profile ───────────────────────────────────────────────────────────
  document.getElementById('profile-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    var btn = document.getElementById('profile-save');
    btn.disabled = true;
    btn.textContent = 'Saving…';
    try {
      await api('/api/me', { method: 'PATCH', body: {
        display_name: document.getElementById('pf-display-name').value,
        first_name: document.getElementById('pf-first-name').value,
        last_name: document.getElementById('pf-last-name').value,
        email: document.getElementById('pf-email').value
      }});
      toast('Profile saved', 'success');
    } catch (err) {
      toast(friendlyWebauthnError(err) || 'Save failed', 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Save changes';
    }
  });

  // ── Passkeys ─────────────────────────────────────────────────────────
  async function loadPasskeys() {
    var tbody = document.getElementById('own-passkeys-table');
    try {
      var passkeys = await api('/api/me/passkeys');
      tbody.innerHTML = passkeys.length === 0
        ? '<tr><td colspan="5" class="empty">No passkeys yet.</td></tr>'
        : passkeys.map(function (p) {
            return '<tr>' +
              '<td><strong>' + esc(p.name || 'Unnamed passkey') + '</strong></td>' +
              '<td class="mono break-all">' + esc(p.credential_id) + '</td>' +
              '<td>' + esc(fmtDate(p.created_at)) + '</td>' +
              '<td>' + esc(fmtDate(p.last_used_at)) + '</td>' +
              '<td><div class="actions"><button class="btn btn-sm btn-destructive" data-action="delete-passkey" data-id="' + esc(p.id) + '">Revoke</button></div></td>' +
            '</tr>';
          }).join('');
      tbody.querySelectorAll('button[data-action="delete-passkey"]').forEach(function (btn) {
        btn.addEventListener('click', async function () {
          var id = btn.dataset.id;
          // Revoking the last remaining passkey permanently locks the account
          // out (passkeys are the only credential); make that consequence
          // explicit before the user confirms.
          var isLast = passkeys.length === 1;
          var ok = await confirmDialog({
            title: 'Revoke passkey?',
            description: isLast
              ? 'This is your last passkey. Revoking it will permanently lock you out of your account until an administrator registers a new one for you.'
              : 'You will not be able to sign in with this passkey afterwards.',
            confirmLabel: 'Revoke',
            danger: true
          });
          if (!ok) return;
          try {
            await api('/api/me/passkeys/' + encodeURIComponent(id), { method: 'DELETE' });
            toast('Passkey revoked', 'success');
            loadPasskeys();
          } catch (err) {
            toast(friendlyWebauthnError(err) || 'Revoke failed', 'error');
          }
        });
      });
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty">' + esc(friendlyWebauthnError(err) || 'Failed to load') + '</td></tr>';
    }
  }

  document.getElementById('add-passkey-btn').addEventListener('click', async function () {
    var btn = document.getElementById('add-passkey-btn');
    btn.disabled = true;
    btn.textContent = 'Waiting for passkey…';
    try {
      var name = window.prompt('Name this passkey (optional):') || '';
      var start = await postJson('/passkey/register/start', { name: name });
      var credential = await navigator.credentials.create({ publicKey: optionsFromJson(start.options) });
      if (!credential) throw new Error('No credential created');
      await postJson('/passkey/register/finish', {
        challenge_id: start.challenge_id,
        response: registrationResponseToJson(credential)
      });
      toast('Passkey added', 'success');
      loadPasskeys();
    } catch (e) {
      toast(friendlyWebauthnError(e) || 'Registration failed', 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Add passkey';
    }
  });

  document.getElementById('logout-btn').addEventListener('click', async function () {
    try {
      await fetch('/admin/api/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, credentials: 'same-origin' });
    } catch (e) { /* ignore */ }
    window.location.assign('/login');
  });

  // Initial tab from hash.
  var initialTab = (window.location.hash || '#profile').slice(1);
  activateTab(document.getElementById('tab-' + initialTab) ? initialTab : 'profile');
})();`;

  return renderPage({ title: 'Account', appName: options.appName, body, scripts, nonce: options.nonce });
}
