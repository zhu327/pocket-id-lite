import { escapeHtml, jsonForScript, renderPage, sharedUiJs, webauthnClientJs } from './render';
import { logoSvg } from './style';

export interface AdminUserSummary {
  id: string;
  username: string;
  email: string | null;
  display_name: string | null;
  is_admin: boolean;
  disabled: boolean;
  created_at: number;
}

export function renderAdminPage(options: { appName: string; user: AdminUserSummary; nonce?: string }): string {
  const initials = (options.user.username || '?').slice(0, 2).toUpperCase();

  const body = `
<div class="admin-shell">
  <header class="admin-header">
    <div class="brand">
      <a href="/admin" aria-label="${escapeHtml(options.appName)}">${logoSvg(32)}</a>
      <div class="divider"></div>
      <h1>Settings</h1>
    </div>
    <div class="user">
      <span class="avatar">${escapeHtml(initials)}</span>
      <span>${escapeHtml(options.user.display_name || options.user.username)}</span>
      <button type="button" class="btn btn-outline btn-sm" id="logout-btn">Log out</button>
    </div>
  </header>

  <div class="admin-body">
    <nav class="sidebar" aria-label="Settings">
      <div class="section-label">Account</div>
      <a href="#settings" data-tab="settings" class="active">My settings</a>
      <div class="section-label">Administration</div>
      <a href="#users" data-tab="users">Users</a>
      <a href="#clients" data-tab="clients">OIDC Clients</a>
      <a href="#passkeys" data-tab="passkeys">Passkeys</a>
    </nav>

    <main class="admin-main">
      <section id="tab-users" class="tab-panel hidden">
        <h2 class="page-title">Users</h2>
        <p class="page-desc">Accounts that can sign in with passkeys and use your OIDC clients.</p>

        <div class="card">
          <h2>Create user</h2>
          <p class="card-desc">Users receive no password — they authenticate exclusively with passkeys.</p>
          <form id="create-user-form">
            <div class="grid-2">
              <div class="field"><label for="u-username">Username</label><input id="u-username" required maxlength="50" placeholder="timmy" /></div>
              <div class="field"><label for="u-email">Email</label><input id="u-email" type="email" placeholder="timmy@example.com" /></div>
              <div class="field"><label for="u-first">First name</label><input id="u-first" maxlength="50" /></div>
              <div class="field"><label for="u-last">Last name</label><input id="u-last" maxlength="50" /></div>
            </div>
            <div class="field"><label class="checkbox"><input type="checkbox" id="u-admin" /> Administrator privileges</label></div>
            <div class="actions"><button type="submit" class="btn">Create user</button></div>
          </form>
        </div>

        <div class="card">
          <h2>All users</h2>
          <p class="card-desc">Disable an account to immediately block new sessions and token grants.</p>
          <table class="list">
            <thead><tr><th></th><th>Username</th><th>Display name</th><th>Email</th><th>Role</th><th>Status</th><th>Passkeys</th><th class="text-right">Actions</th></tr></thead>
            <tbody id="users-table"><tr><td colspan="8" class="empty"><span class="spin"></span> Loading…</td></tr></tbody>
          </table>
        </div>
      </section>

      <section id="tab-clients" class="tab-panel hidden">
        <h2 class="page-title">OIDC Clients</h2>
        <p class="page-desc">Static clients for the Authorization Code flow. Public clients require PKCE; confidential clients use a client secret (shown once).</p>

        <div class="card">
          <h2>Create client</h2>
          <p class="card-desc">Public clients use PKCE only (recommended). Confidential clients additionally use a client secret.</p>
          <form id="create-client-form">
            <div class="grid-2">
              <div class="field"><label for="c-name">Name</label><input id="c-name" required placeholder="Grafana" /></div>
              <div class="field"><label for="c-type">Client type</label>
                <select id="c-type"><option value="public">Public (PKCE)</option><option value="confidential">Confidential (secret)</option></select>
              </div>
            </div>
            <div class="field"><label for="c-redirects">Redirect URIs (one per line)</label><textarea id="c-redirects" required placeholder="https://grafana.example.com/login/generic_oauth"></textarea></div>
            <div class="field"><label for="c-logout">Post-logout redirect URIs (one per line, optional)</label><textarea id="c-logout" placeholder="https://grafana.example.com/logout"></textarea></div>
            <div class="field"><label for="c-scopes">Allowed scopes (comma separated)</label><input id="c-scopes" value="openid, profile, email" /></div>
            <div class="actions"><button type="submit" class="btn">Create client</button></div>
          </form>
        </div>

        <div id="client-secret-alert" class="alert alert-info hidden"></div>

        <div class="card">
          <h2>All clients</h2>
          <table class="list">
            <thead><tr><th>Name</th><th>Client ID</th><th>Type</th><th>Redirect URIs</th><th>Logout URIs</th><th>Scopes</th><th class="text-right">Actions</th></tr></thead>
            <tbody id="clients-table"><tr><td colspan="7" class="empty"><span class="spin"></span> Loading…</td></tr></tbody>
          </table>
        </div>
      </section>

      <section id="tab-passkeys" class="tab-panel hidden">
        <h2 class="page-title">Passkeys</h2>
        <p class="page-desc">Inspect and revoke passkeys across all users.</p>

        <div class="card">
          <div class="toolbar toolbar-end">
            <div class="field" style="margin:0"><label for="pk-user">User</label><select id="pk-user"></select></div>
            <button type="button" class="btn" id="register-passkey-btn">Register passkey</button>
            <div class="spacer"></div>
          </div>
          <table class="list">
            <thead><tr><th>Name</th><th>Credential ID</th><th>Created</th><th>Last used</th><th class="text-right">Actions</th></tr></thead>
            <tbody id="passkeys-table"><tr><td colspan="5" class="empty">Select a user to list passkeys.</td></tr></tbody>
          </table>
        </div>
      </section>

      <section id="tab-settings" class="tab-panel">
        <h2 class="page-title">My settings</h2>
        <p class="page-desc">Your account and this deployment.</p>

        <div class="card">
          <h2>My passkeys</h2>
          <p class="card-desc">Passkeys registered to your account.</p>
          <div class="toolbar"><button type="button" class="btn" id="add-own-passkey-btn">Add passkey</button></div>
          <table class="list">
            <thead><tr><th>Name</th><th>Credential ID</th><th>Created</th><th>Last used</th><th class="text-right">Actions</th></tr></thead>
            <tbody id="own-passkeys-table"><tr><td colspan="5" class="empty"><span class="spin"></span> Loading…</td></tr></tbody>
          </table>
        </div>

        <div class="card">
          <h2>Deployment</h2>
          <table class="list" id="settings-table">
            <tbody><tr><td colspan="2" class="empty"><span class="spin"></span> Loading…</td></tr></tbody>
          </table>
          <div class="toolbar mt-4">
            <button type="button" class="btn btn-outline" id="rotate-key-btn">Rotate signing key</button>
            <span class="muted text-xs">The old key keeps verifying tokens for their remaining lifetime before it disappears from the JWKS.</span>
          </div>
        </div>
      </section>
    </main>
  </div>

  <footer class="admin-footer">Powered by <strong>Pocket ID Lite</strong> — single Worker + single SQLite-backed Durable Object</footer>
</div>`;

  const scripts = `
${webauthnClientJs()}
${sharedUiJs()}
(function () {
  var currentUser = ${jsonForScript(options.user)};
  var users = [];
  var clients = [];
  var passkeyUserId = currentUser.id;
  var selectedTab = 'settings';

  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function fmtDate(ts) {
    if (!ts) return '—';
    return new Date(ts).toLocaleString();
  }
  function initials(name) {
    return (name || '?').slice(0, 2).toUpperCase();
  }
  function badge(text, kind) {
    return '<span class="badge badge-' + esc(kind) + '">' + esc(text) + '</span>';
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
    selectedTab = name;
    document.querySelectorAll('.tab-panel').forEach(function (el) { el.classList.add('hidden'); });
    var panel = document.getElementById('tab-' + name);
    if (panel) panel.classList.remove('hidden');
    document.querySelectorAll('.sidebar a').forEach(function (a) {
      a.classList.toggle('active', a.dataset.tab === name);
    });
    if (name === 'users') loadUsers();
    if (name === 'clients') loadClients();
    if (name === 'passkeys') loadPasskeyTab();
    if (name === 'settings') loadSettings();
    window.location.hash = name;
  }
  window.addEventListener('hashchange', function () {
    var tab = (window.location.hash || '#settings').slice(1);
    if (document.getElementById('tab-' + tab)) activateTab(tab);
  });

  // ── Users ────────────────────────────────────────────────────────────
  async function loadUsers() {
    var tbody = document.getElementById('users-table');
    try {
      users = await api('/admin/api/users');
      tbody.innerHTML = users.length === 0
        ? '<tr><td colspan="8" class="empty">No users yet.</td></tr>'
        : users.map(function (u) {
            return '<tr>' +
              '<td><span class="avatar">' + esc(initials(u.display_name || u.username)) + '</span></td>' +
              '<td><strong>' + esc(u.username) + '</strong></td>' +
              '<td>' + esc(u.display_name || '') + '</td>' +
              '<td>' + esc(u.email || '') + '</td>' +
              '<td>' + (u.is_admin ? badge('Admin', 'default') : badge('User', 'outline')) + '</td>' +
              '<td>' + (u.disabled ? badge('Disabled', 'destructive') : badge('Enabled', 'success')) + '</td>' +
              '<td>' + (u.passkey_count || 0) + '</td>' +
              '<td><div class="actions">' +
                (u.id === currentUser.id ? '' : '<button class="btn btn-sm btn-outline" data-action="toggle" data-id="' + esc(u.id) + '">' + (u.disabled ? 'Enable' : 'Disable') + '</button>') +
                (u.id === currentUser.id ? '' : '<button class="btn btn-sm btn-destructive" data-action="delete" data-id="' + esc(u.id) + '">Delete</button>') +
              '</div></td>' +
            '</tr>';
          }).join('');
      tbody.querySelectorAll('button[data-action]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var id = btn.dataset.id;
          var user = users.find(function (u) { return u.id === id; });
          if (!user) return;
          if (btn.dataset.action === 'toggle') toggleUser(user);
          if (btn.dataset.action === 'delete') deleteUser(user);
        });
      });
    } catch (e) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty">' + esc(e.message) + '</td></tr>';
    }
  }

  async function toggleUser(user) {
    try {
      await api('/admin/api/users/' + encodeURIComponent(user.id), { method: 'PATCH', body: { disabled: !user.disabled } });
      toast(user.disabled ? 'Account enabled' : 'Account disabled', 'success');
      await loadUsers();
    } catch (e) { toast(friendlyWebauthnError(e), 'error'); }
  }
  async function deleteUser(user) {
    var ok = await confirmDialog({
      title: 'Delete ' + user.username + '?',
      description: 'This permanently removes the account and all of its passkeys.',
      confirmLabel: 'Delete user',
      danger: true
    });
    if (!ok) return;
    try {
      await api('/admin/api/users/' + encodeURIComponent(user.id), { method: 'DELETE' });
      toast('User deleted', 'success');
      await loadUsers();
    } catch (e) { toast(friendlyWebauthnError(e), 'error'); }
  }

  document.getElementById('create-user-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    try {
      await api('/admin/api/users', {
        method: 'POST',
        body: {
          username: document.getElementById('u-username').value,
          email: document.getElementById('u-email').value || null,
          first_name: document.getElementById('u-first').value || null,
          last_name: document.getElementById('u-last').value || null,
          is_admin: document.getElementById('u-admin').checked
        }
      });
      this.reset();
      toast('User created', 'success');
      await loadUsers();
    } catch (e) { toast(friendlyWebauthnError(e), 'error'); }
  });

  // ── Clients ──────────────────────────────────────────────────────────
  async function loadClients() {
    var tbody = document.getElementById('clients-table');
    try {
      clients = await api('/admin/api/clients');
      tbody.innerHTML = clients.length === 0
        ? '<tr><td colspan="7" class="empty">No clients yet.</td></tr>'
        : clients.map(function (c) {
            return '<tr>' +
              '<td><strong>' + esc(c.name) + '</strong></td>' +
              '<td class="mono">' + esc(c.client_id) + ' <button type="button" class="copy-btn" data-copy="' + esc(c.client_id) + '" title="Copy client ID" aria-label="Copy client ID">' + COPY_ICON + '</button></td>' +
              '<td>' + (c.public_client ? badge('Public', 'outline') : badge('Confidential', 'default')) + '</td>' +
              '<td class="mono">' + esc(c.redirect_uris.join('<br>')) + '</td>' +
              '<td class="mono">' + esc((c.logout_uris || []).join('<br>')) + '</td>' +
              '<td>' + esc(c.allowed_scopes.join(', ')) + '</td>' +
              '<td><div class="actions">' +
                (c.public_client ? '' : '<button class="btn btn-sm btn-outline" data-action="rotate" data-id="' + esc(c.client_id) + '">Rotate secret</button>') +
                '<button class="btn btn-sm btn-destructive" data-action="delete" data-id="' + esc(c.client_id) + '">Delete</button>' +
              '</div></td>' +
            '</tr>';
          }).join('');
      tbody.querySelectorAll('button[data-action]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var id = btn.dataset.id;
          if (btn.dataset.action === 'rotate') rotateSecret(id);
          if (btn.dataset.action === 'delete') deleteClient(id);
        });
      });
    } catch (e) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty">' + esc(e.message) + '</td></tr>';
    }
  }

  function showClientSecret(name, clientId, secret) {
    var alert = document.getElementById('client-secret-alert');
    alert.innerHTML = 'Client <strong>' + esc(name) + '</strong> created. Copy these values now — the secret will not be shown again.<br><br>' +
      '<div class="secret-box"><span>Client ID</span><span class="mono">' + esc(clientId) + '</span><button type="button" class="copy-btn" data-copy="' + esc(clientId) + '" title="Copy client ID" aria-label="Copy client ID">' + COPY_ICON + '</button></div>' +
      (secret ? '<div class="secret-box mt-4"><span>Client Secret</span><span class="mono">' + esc(secret) + '</span><button type="button" class="copy-btn" data-copy="' + esc(secret) + '" title="Copy client secret" aria-label="Copy client secret">' + COPY_ICON + '</button></div>' : '') +
      '<div class="mt-4"><button class="btn btn-sm" id="dismiss-secret-btn">OK</button></div>';
    alert.classList.remove('hidden');
    document.getElementById('dismiss-secret-btn').addEventListener('click', function () { alert.classList.add('hidden'); });
    alert.scrollIntoView({ behavior: 'smooth' });
  }

  document.getElementById('create-client-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    try {
      var created = await api('/admin/api/clients', {
        method: 'POST',
        body: {
          name: document.getElementById('c-name').value,
          redirect_uris: document.getElementById('c-redirects').value.split(/[\\n,]/).map(function (s) { return s.trim(); }).filter(Boolean),
          logout_uris: document.getElementById('c-logout').value.split(/[\\n,]/).map(function (s) { return s.trim(); }).filter(Boolean),
          allowed_scopes: document.getElementById('c-scopes').value.split(',').map(function (s) { return s.trim(); }).filter(Boolean),
          public_client: document.getElementById('c-type').value === 'public'
        }
      });
      this.reset();
      await loadClients();
      showClientSecret(created.name, created.client_id, created.client_secret);
    } catch (e) { toast(friendlyWebauthnError(e), 'error'); }
  });

  async function rotateSecret(clientId) {
    var ok = await confirmDialog({
      title: 'Rotate client secret?',
      description: 'The old secret stops working immediately.',
      confirmLabel: 'Rotate secret',
      danger: true
    });
    if (!ok) return;
    try {
      var updated = await api('/admin/api/clients/' + encodeURIComponent(clientId) + '/rotate-secret', { method: 'POST' });
      showClientSecret(updated.name, updated.client_id, updated.client_secret);
      await loadClients();
    } catch (e) { toast(friendlyWebauthnError(e), 'error'); }
  }
  async function deleteClient(clientId) {
    var ok = await confirmDialog({
      title: 'Delete client?',
      description: 'Client ' + clientId + ' and all of its tokens will be removed permanently.',
      confirmLabel: 'Delete client',
      danger: true
    });
    if (!ok) return;
    try {
      await api('/admin/api/clients/' + encodeURIComponent(clientId), { method: 'DELETE' });
      toast('Client deleted', 'success');
      await loadClients();
    } catch (e) { toast(friendlyWebauthnError(e), 'error'); }
  }

  // ── Passkeys ─────────────────────────────────────────────────────────
  async function loadPasskeyTab() {
    var select = document.getElementById('pk-user');
    var previous = select.value || passkeyUserId;
    users = await api('/admin/api/users');
    select.innerHTML = users.map(function (u) {
      return '<option value="' + esc(u.id) + '">' + esc(u.display_name || u.username) + ' (' + esc(u.username) + ')</option>';
    }).join('');
    passkeyUserId = users.some(function (u) { return u.id === previous; }) ? previous : (users[0] && users[0].id) || '';
    select.value = passkeyUserId;
    if (!select.dataset.bound) {
      select.dataset.bound = '1';
      select.addEventListener('change', function () { passkeyUserId = select.value; loadPasskeys(); });
    }
    loadPasskeys();
  }

  async function loadPasskeys() {
    var tbody = document.getElementById('passkeys-table');
    if (!passkeyUserId) { tbody.innerHTML = '<tr><td colspan="5" class="empty">No users available.</td></tr>'; return; }
    try {
      var passkeys = await api('/admin/api/passkeys?user_id=' + encodeURIComponent(passkeyUserId));
      tbody.innerHTML = passkeys.length === 0
        ? '<tr><td colspan="5" class="empty">This user has no passkeys yet.</td></tr>'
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
        btn.addEventListener('click', function () { revokePasskey(btn.dataset.id); });
      });
    } catch (e) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty">' + esc(e.message) + '</td></tr>';
    }
  }

  async function revokePasskey(id) {
    var ok = await confirmDialog({
      title: 'Revoke this passkey?',
      description: 'The user must register a new passkey to sign in with it again.',
      confirmLabel: 'Revoke passkey',
      danger: true
    });
    if (!ok) return;
    try {
      await api('/admin/api/passkeys/' + encodeURIComponent(id), { method: 'DELETE' });
      toast('Passkey revoked', 'success');
      await loadPasskeys();
      if (selectedTab === 'settings') loadSettings();
    } catch (e) { toast(friendlyWebauthnError(e), 'error'); }
  }

  async function registerPasskey(userId, name) {
    var start = await api('/admin/api/passkeys/register/start', { method: 'POST', body: { user_id: userId, name: name || null } });
    var credential = await navigator.credentials.create({ publicKey: optionsFromJson(start.options) });
    if (!credential) throw new Error('No credential created');
    await api('/passkey/register/finish', {
      method: 'POST',
      body: { challenge_id: start.challenge_id, response: registrationResponseToJson(credential) }
    });
  }

  document.getElementById('register-passkey-btn').addEventListener('click', async function () {
    var btn = this;
    btn.disabled = true;
    try {
      await registerPasskey(passkeyUserId, null);
      toast('Passkey registered', 'success');
      await loadPasskeys();
    } catch (e) { toast(friendlyWebauthnError(e), 'error'); }
    btn.disabled = false;
  });

  // ── My settings ──────────────────────────────────────────────────────
  async function loadSettings() {
    try {
      var own = await api('/admin/api/passkeys?user_id=' + encodeURIComponent(currentUser.id));
      var tbody = document.getElementById('own-passkeys-table');
      tbody.innerHTML = own.length === 0
        ? '<tr><td colspan="5" class="empty">You have no passkeys yet.</td></tr>'
        : own.map(function (p) {
            return '<tr>' +
              '<td><strong>' + esc(p.name || 'Unnamed passkey') + '</strong></td>' +
              '<td class="mono break-all">' + esc(p.credential_id) + '</td>' +
              '<td>' + esc(fmtDate(p.created_at)) + '</td>' +
              '<td>' + esc(fmtDate(p.last_used_at)) + '</td>' +
              '<td><div class="actions"><button class="btn btn-sm btn-destructive" data-action="delete-passkey" data-id="' + esc(p.id) + '">Revoke</button></div></td>' +
            '</tr>';
          }).join('');
      tbody.querySelectorAll('button[data-action="delete-passkey"]').forEach(function (btn) {
        btn.addEventListener('click', function () { revokePasskey(btn.dataset.id); });
      });

      var settings = await api('/admin/api/settings');
      document.getElementById('settings-table').innerHTML =
        '<tr><th>Issuer</th><td class="mono">' + esc(settings.issuer) + '</td></tr>' +
        '<tr><th>App name</th><td>' + esc(settings.app_name) + '</td></tr>' +
        '<tr><th>Discovery</th><td class="mono">' + esc(settings.issuer) + '/.well-known/openid-configuration</td></tr>' +
        '<tr><th>JWKS</th><td class="mono">' + esc(settings.issuer) + '/.well-known/jwks.json</td></tr>' +
        '<tr><th>Authorization endpoint</th><td class="mono">' + esc(settings.issuer) + '/oauth/authorize</td></tr>' +
        '<tr><th>Token endpoint</th><td class="mono">' + esc(settings.issuer) + '/oauth/token</td></tr>' +
        '<tr><th>UserInfo endpoint</th><td class="mono">' + esc(settings.issuer) + '/oauth/userinfo</td></tr>' +
        '<tr><th>Access token TTL</th><td>' + esc(settings.access_token_ttl) + ' s</td></tr>' +
        '<tr><th>ID token TTL</th><td>' + esc(settings.id_token_ttl) + ' s</td></tr>' +
        '<tr><th>Refresh token TTL</th><td>' + esc(settings.refresh_token_ttl) + ' s</td></tr>' +
        '<tr><th>Bootstrap secret</th><td>' + (settings.bootstrap_configured ? badge('Configured', 'success') : badge('Not set', 'destructive')) + '</td></tr>';
    } catch (e) {
      document.getElementById('settings-table').innerHTML = '<tr><td colspan="2" class="empty">' + esc(e.message) + '</td></tr>';
    }
  }

  document.getElementById('rotate-key-btn').addEventListener('click', async function () {
    var ok = await confirmDialog({
      title: 'Rotate the signing key?',
      description: 'New tokens will be signed with a new key. The old public key stays published until existing tokens expire.',
      confirmLabel: 'Rotate key',
      danger: true
    });
    if (!ok) return;
    var btn = this;
    btn.disabled = true;
    try {
      var rotated = await api('/admin/api/signing-keys/rotate', { method: 'POST' });
      toast('Signing key rotated (' + rotated.kid + ')', 'success');
    } catch (e) { toast(friendlyWebauthnError(e), 'error'); }
    btn.disabled = false;
  });

  document.getElementById('add-own-passkey-btn').addEventListener('click', async function () {
    var btn = this;
    btn.disabled = true;
    try {
      await registerPasskey(currentUser.id, 'My passkey');
      toast('Passkey added', 'success');
      await loadSettings();
    } catch (e) { toast(friendlyWebauthnError(e), 'error'); }
    btn.disabled = false;
  });

  document.getElementById('logout-btn').addEventListener('click', async function () {
    await api('/admin/api/logout', { method: 'POST' });
    window.location.assign('/login');
  });

  var initialTab = (window.location.hash || '#settings').slice(1);
  if (!document.getElementById('tab-' + initialTab)) initialTab = 'settings';
  bindCopyButtons();
  activateTab(initialTab);
})();`;

  return renderPage({ title: 'Settings', appName: options.appName, body, scripts, nonce: options.nonce });
}
