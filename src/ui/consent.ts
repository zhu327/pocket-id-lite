import { escapeHtml, jsonForScript, renderPage, sharedUiJs, webauthnClientJs } from './render';
import { ARROW_SVG, logoSvg, scopeIcon } from './style';

export interface ConsentPageOptions {
  appName: string;
  clientName: string;
  /** Scopes that survived validation and will actually be granted. */
  scopes: string[];
  user: {
    display_name: string | null;
    username: string;
    email: string | null;
  };
  /** Original query string of the /oauth/authorize request, posted back as-is. */
  authorizeQuery: string;
  /** Login URL that forces re-authentication with a different account. */
  switchAccountUrl: string;
  nonce?: string;
}

const SCOPE_INFO: Record<string, { name: string; description: string }> = {
  openid: { name: 'Identity', description: 'Verify your identity' },
  profile: { name: 'Profile', description: 'View your profile information' },
  email: { name: 'Email', description: 'View your email address' },
};

/**
 * Consent page, modeled on the upstream interaction page:
 * - logo tile and client tile slide together and the client tile shows an
 *   animated checkmark when the authorization succeeds;
 * - the requested scopes are listed with icons and descriptions;
 * - "Sign in" approves, "Cancel" redirects back with `access_denied`,
 *   "Use a different account" restarts login with a fresh passkey ceremony.
 */
export function renderConsentPage(options: ConsentPageOptions): string {
  const initials = (options.user.display_name || options.user.username || '?').trim().slice(0, 2).toUpperCase();
  const primaryName = options.user.display_name || options.user.username;
  const sub = options.user.email && options.user.email !== primaryName ? options.user.email : `@${options.user.username}`;

  const scopeItems = options.scopes
    .map((scope) => {
      const info = SCOPE_INFO[scope] ?? { name: scope, description: 'Access an API on your behalf' };
      return `
      <div class="scope-item">
        <span class="scope-icon">${scopeIcon(scope)}</span>
        <span>
          <div class="scope-name">${escapeHtml(info.name)}</div>
          <div class="scope-desc">${escapeHtml(info.description)}</div>
        </span>
      </div>`;
    })
    .join('');

  const body = `
<div class="auth-page">
  <main class="auth-card wide fade-in">
    <div class="consent-figures" id="figures">
      <div class="fig-box fig-a">${logoSvg(40)}</div>
      ${ARROW_SVG}
      <div class="fig-box fig-b" id="client-box"><span class="avatar">${escapeHtml(initials)}</span></div>
    </div>
    <h1>Sign in to ${escapeHtml(options.clientName)}</h1>
    <p class="muted" id="status-text">Do you want to sign in to ${escapeHtml(options.clientName)} with your ${escapeHtml(options.appName)} account?</p>

    <div class="account-card">
      <span class="avatar">${escapeHtml(initials)}</span>
      <span>
        <div class="account-name">${escapeHtml(primaryName)}</div>
        <div class="account-sub">${escapeHtml(sub)}</div>
      </span>
    </div>

    <div class="consent-box">
      <p class="consent-head">${escapeHtml(options.clientName)} wants to access the following information</p>
      ${scopeItems}
    </div>

    <div class="btn-row">
      <button type="button" class="btn btn-secondary" id="cancel-btn">Cancel</button>
      <button type="button" class="btn" id="approve-btn" autofocus>Sign in</button>
    </div>

    <a class="switch-link" href="${escapeHtml(options.switchAccountUrl)}">Use a different account</a>
  </main>
</div>`;

  const scripts = `
${webauthnClientJs()}
${sharedUiJs()}
(function () {
  var authorizeQuery = ${jsonForScript(options.authorizeQuery)};
  var figures = document.getElementById('figures');
  var clientBox = document.getElementById('client-box');
  var statusText = document.getElementById('status-text');
  var approveBtn = document.getElementById('approve-btn');
  var cancelBtn = document.getElementById('cancel-btn');
  var busy = false;

  function setBusy(loading) {
    busy = loading;
    approveBtn.disabled = loading;
    cancelBtn.disabled = loading;
    approveBtn.innerHTML = loading ? '<span class="spin"></span> Signing in…' : 'Sign in';
  }

  async function decide(decision) {
    if (busy) return;
    statusText.classList.remove('status-error', 'status-success');
    setBusy(true);
    try {
      var res = await postJson('/oauth/authorize' + (authorizeQuery ? '?' + authorizeQuery : ''), { decision: decision });
      if (decision === 'approve') {
        // Slide the two tiles together and show the checkmark, then redirect
        // (same choreography as the upstream interaction page).
        figures.classList.add('state-done');
        clientBox.classList.add('state-success');
        clientBox.innerHTML = CHECK_HTML;
        statusText.classList.add('status-success');
        swapText(statusText, 'Redirecting…');
        setTimeout(function () { window.location.assign(res.redirect); }, 800);
      } else {
        window.location.assign(res.redirect);
      }
    } catch (e) {
      console.error(e);
      figures.classList.add('state-done');
      clientBox.classList.add('state-error');
      clientBox.innerHTML = CROSS_HTML;
      statusText.classList.add('status-error');
      swapText(statusText, friendlyWebauthnError(e) + '. Please try to sign in again.');
      setBusy(false);
      approveBtn.textContent = 'Try again';
    }
  }

  approveBtn.addEventListener('click', function () { decide('approve'); });
  cancelBtn.addEventListener('click', function () { decide('deny'); });
})();`;

  return renderPage({ title: `Sign in to ${options.clientName}`, appName: options.appName, body, scripts, nonce: options.nonce });
}
