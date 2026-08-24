import { escapeHtml, renderPage, sharedUiJs, webauthnClientJs } from './render';
import { CROSS_SVG, logoSvg } from './style';

export interface SetupPageOptions {
  appName: string;
  nonce?: string;
  error: string | null;
}

const ACCOUNT_DESC = 'Create the first administrator account.';
const PASSKEY_DESC =
  'Set up your passkey to securely access your account. This account becomes the first administrator.';

/**
 * Single-form bootstrap flow: the bootstrap secret is typed into a password
 * field and submitted in the POST body of /setup/account — it never appears
 * in a URL, browser history, Referer or server access logs.
 *
 * Display logic mirrors the upstream login page: the logo tile is a status
 * indicator and errors replace the subtitle instead of appearing in a box.
 */
export function renderSetupPage(options: SetupPageOptions): string {
  const hasError = Boolean(options.error);
  const statusText = hasError ? `${options.error}` : ACCOUNT_DESC;

  const accountForm = `
<div id="step-account">
  <form id="account-form" class="w-full">
    <div class="field">
      <label for="bootstrap-token">Bootstrap secret</label>
      <input id="bootstrap-token" type="password" autocomplete="off" placeholder="BOOTSTRAP_SECRET" required />
      <div class="hint">The secret configured as BOOTSTRAP_SECRET on the Worker. It only works before the first account exists.</div>
    </div>
    <div class="field">
      <label for="username">Username</label>
      <input id="username" name="username" type="text" autocomplete="username" placeholder="timmy" required maxlength="50" />
    </div>
    <div class="field">
      <label for="email">Email</label>
      <input id="email" name="email" type="email" autocomplete="email" placeholder="timmy@example.com" maxlength="254" />
    </div>
    <div class="grid-2">
      <div class="field">
        <label for="first-name">First name</label>
        <input id="first-name" name="first_name" type="text" placeholder="Timmy" maxlength="50" />
      </div>
      <div class="field">
        <label for="last-name">Last name</label>
        <input id="last-name" name="last_name" type="text" placeholder="Example" maxlength="50" />
      </div>
    </div>
    <div class="btn-row">
      <button type="submit" class="btn btn-block" id="create-account-btn">Create account</button>
    </div>
  </form>
</div>
<div id="step-passkey" class="hidden">
  <p class="muted" id="passkey-status">${escapeHtml(PASSKEY_DESC)}</p>
  <div class="btn-row">
    <button type="button" class="btn btn-block" id="add-passkey-btn">Add passkey</button>
  </div>
</div>`;

  const body = `
<div class="auth-page">
  <main class="auth-card fade-in">
    <div class="logo-wrap">
      <div class="indicator${hasError ? ' state-error' : ''}" id="indicator">${hasError ? CROSS_SVG : logoSvg(40)}</div>
    </div>
    <h1>Set up ${escapeHtml(options.appName)}</h1>
    <p class="muted${hasError ? ' status-error' : ''}" id="status-text">${escapeHtml(statusText)}</p>
    ${accountForm}
  </main>
</div>`;

  const scripts = `
${webauthnClientJs()}
${sharedUiJs()}
(function () {
  var statusText = document.getElementById('status-text');
  var indicator = document.getElementById('indicator');
  var passkeyStatus = document.getElementById('passkey-status');
  var addPasskeyBtn = document.getElementById('add-passkey-btn');

  function showAccountError(message) {
    setIndicator(indicator, 'error');
    statusText.classList.add('status-error');
    swapText(statusText, message);
    var btn = document.getElementById('create-account-btn');
    btn.disabled = false;
    btn.textContent = 'Try again';
  }

  document.getElementById('account-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    setIndicator(indicator, 'idle');
    statusText.classList.remove('status-error', 'status-success');
    var createBtn = document.getElementById('create-account-btn');
    var tokenInput = document.getElementById('bootstrap-token');
    createBtn.disabled = true;
    createBtn.innerHTML = '<span class="spin"></span> Creating…';
    try {
      await postJson('/setup/account', {
        token: tokenInput.value,
        username: document.getElementById('username').value,
        email: document.getElementById('email').value || null,
        first_name: document.getElementById('first-name').value || null,
        last_name: document.getElementById('last-name').value || null
      });
      // The secret has served its purpose; clear it from the DOM.
      tokenInput.value = '';
      document.getElementById('step-account').classList.add('hidden');
      document.getElementById('step-passkey').classList.remove('hidden');
      addPasskeyBtn.focus();
    } catch (e) {
      showAccountError(friendlyWebauthnError(e));
    }
  });

  addPasskeyBtn.addEventListener('click', async function () {
    setIndicator(indicator, 'idle');
    passkeyStatus.classList.remove('status-error', 'status-success');
    addPasskeyBtn.disabled = true;
    addPasskeyBtn.innerHTML = '<span class="spin"></span> Waiting for passkey…';
    try {
      var start = await postJson('/passkey/register/start', { name: 'Primary passkey' });
      var credential = await navigator.credentials.create({ publicKey: optionsFromJson(start.options) });
      if (!credential) throw new Error('No credential created');
      await postJson('/passkey/register/finish', {
        challenge_id: start.challenge_id,
        response: registrationResponseToJson(credential)
      });
      setIndicator(indicator, 'success');
      passkeyStatus.classList.add('status-success');
      swapText(passkeyStatus, 'Passkey added. Taking you to the admin area…');
      setTimeout(function () { window.location.assign('/admin'); }, 800);
    } catch (e) {
      setIndicator(indicator, 'error');
      passkeyStatus.classList.add('status-error');
      swapText(passkeyStatus, friendlyWebauthnError(e));
      addPasskeyBtn.disabled = false;
      addPasskeyBtn.textContent = 'Try again';
    }
  });
})();`;

  return renderPage({ title: 'Setup', appName: options.appName, body, scripts, nonce: options.nonce });
}
