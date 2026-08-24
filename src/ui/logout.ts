import { escapeHtml, jsonForScript, renderPage, sharedUiJs } from './render';
import { logoSvg } from './style';

export interface LogoutPageOptions {
  appName: string;
  /** Original query string (id_token_hint / post_logout_redirect_uri) posted back. */
  logoutQuery: string;
  nonce?: string;
}

/**
 * Logout confirmation page. OIDC RP-initiated logout is a GET, which makes
 * a bare link able to silently end a session (logout CSRF). When no valid
 * `id_token_hint` vouches for the request, we render this page instead of
 * destroying the session immediately; the actual destruction only happens on
 * a same-origin POST, which cross-site requests cannot perform.
 */
export function renderLogoutPage(options: LogoutPageOptions): string {
  const body = `
<div class="auth-page">
  <main class="auth-card fade-in">
    <div class="logo-wrap">
      <div class="indicator">${logoSvg(40)}</div>
    </div>
    <h1>Log out of ${escapeHtml(options.appName)}?</h1>
    <p class="muted">You will need to authenticate with your passkey again to sign back in.</p>
    <div class="btn-row">
      <a class="btn btn-secondary" href="/">Cancel</a>
      <button type="button" class="btn" id="logout-btn" autofocus>Log out</button>
    </div>
  </main>
</div>`;

  const scripts = `
${sharedUiJs()}
(function () {
  var logoutQuery = ${jsonForScript(options.logoutQuery)};
  var btn = document.getElementById('logout-btn');
  btn.addEventListener('click', async function () {
    btn.disabled = true;
    btn.innerHTML = '<span class="spin"></span> Logging out…';
    try {
      var res = await fetch('/oauth/logout' + (logoutQuery ? '?' + logoutQuery : ''), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ confirm: true })
      });
      var data = await res.json().catch(function () { return {}; });
      window.location.assign(data.redirect || '/');
    } catch (e) {
      window.location.assign('/');
    }
  });
})();`;

  return renderPage({ title: 'Log out', appName: options.appName, body, scripts, nonce: options.nonce });
}
