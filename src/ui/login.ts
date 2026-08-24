import { escapeHtml, jsonForScript, renderPage, sharedUiJs, webauthnClientJs } from './render';
import { CROSS_SVG, logoSvg } from './style';

export interface LoginPageOptions {
  appName: string;
  /** Same-origin URL to return to after a successful login. */
  redirect: string;
  error?: string;
  nonce?: string;
}

const DEFAULT_STATUS = 'Authenticate with your passkey to access your account.';

/**
 * Pocket ID-style login page:
 * - the logo tile doubles as a status indicator (red animated cross on error,
 *   green animated checkmark on success);
 * - error messages replace the subtitle line (fade) and end with "Please try
 *   to sign in again."; the button becomes "Try again";
 * - WebAuthn browser errors are mapped to friendly messages;
 * - on success the checkmark is shown for a moment before redirecting.
 */
export function renderLoginPage(options: LoginPageOptions): string {
  const hasError = Boolean(options.error);
  const statusText = hasError ? `${options.error}. Please try to sign in again.` : DEFAULT_STATUS;
  const buttonLabel = hasError ? 'Try again' : 'Authenticate';

  const body = `
<div class="auth-page">
  <main class="auth-card fade-in">
    <div class="logo-wrap">
      <div class="indicator${hasError ? ' state-error' : ''}" id="indicator">${hasError ? CROSS_SVG : logoSvg(40)}</div>
    </div>
    <h1>Sign in to ${escapeHtml(options.appName)}</h1>
    <p class="muted${hasError ? ' status-error' : ''}" id="status-text">${escapeHtml(statusText)}</p>
    <div class="btn-row">
      <button type="button" class="btn btn-block" id="authenticate-btn" autofocus>${escapeHtml(buttonLabel)}</button>
    </div>
  </main>
</div>`;

  const scripts = `
${webauthnClientJs()}
${sharedUiJs()}
(function () {
  var redirect = ${jsonForScript(options.redirect)};
  var initialError = ${jsonForScript(options.error ?? null)};
  var button = document.getElementById('authenticate-btn');
  var statusText = document.getElementById('status-text');
  var indicator = document.getElementById('indicator');
  var hadError = !!initialError;

  function showError(message) {
    hadError = true;
    setIndicator(indicator, 'error');
    statusText.classList.add('status-error');
    swapText(statusText, message + '. Please try to sign in again.');
    button.textContent = 'Try again';
  }
  function setLoading(loading) {
    button.disabled = loading;
    button.innerHTML = loading ? '<span class="spin"></span> Waiting for passkey…' : (hadError ? 'Try again' : 'Authenticate');
  }

  button.addEventListener('click', async function () {
    setIndicator(indicator, 'idle');
    statusText.classList.remove('status-error', 'status-success');
    setLoading(true);
    try {
      var start = await postJson('/passkey/login/start');
      var credential = await navigator.credentials.get({ publicKey: optionsFromJson(start.options) });
      if (!credential) throw new Error('No credential selected');
      var finished = await postJson('/passkey/login/finish', {
        challenge_id: start.challenge_id,
        response: authenticationResponseToJson(credential)
      });
      setIndicator(indicator, 'success');
      statusText.classList.add('status-success');
      swapText(statusText, 'Welcome back, ' + (finished.user.display_name || finished.user.username) + '!');
      button.disabled = true;
      // Same as upstream: show the success checkmark briefly, then redirect.
      setTimeout(function () { window.location.assign(redirect); }, 800);
    } catch (e) {
      console.error(e);
      showError(friendlyWebauthnError(e));
      setLoading(false);
    }
  });
})();`;

  return renderPage({ title: 'Sign in', appName: options.appName, body, scripts, nonce: options.nonce });
}
