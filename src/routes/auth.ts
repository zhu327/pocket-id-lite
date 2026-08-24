import { renderLoginPage } from '../ui/login';
import { renderSetupPage } from '../ui/setup';
import { renderSettingsPage } from '../ui/settings';
import { ApiError } from '../types';
import {
  assertSameOrigin,
  currentUser,
  newCspNonce,
  pageHeaders,
  parseJsonBody,
  setSessionCookie,
} from './helpers';
import type { AuthApp } from './index';
import { publicUser } from './passkey';

/**
 * Only same-origin redirect targets are accepted. The check runs against the
 * canonical origin (WEBAUTHN_ORIGIN / ISSUER / request origin), and the
 * returned value is normalized to a path — `https://evil.example/phish`,
 * `//evil.example`, userinfo URLs and protocol-relative tricks are all
 * rejected. This closes the login open redirect.
 */
function safeRedirect(redirect: unknown, requestUrl: string, canonicalOrigin: string, fallback: string): string {
  if (typeof redirect !== 'string' || !redirect) return fallback;
  try {
    const origin = new URL(canonicalOrigin || requestUrl).origin;
    const target = new URL(redirect, origin);
    if (target.origin !== origin) return fallback;
    // Return path + query + fragment only: even same-origin absolute URLs
    // are normalized so the redirect can never carry a foreign origin.
    return `${target.pathname}${target.search}${target.hash}`;
  } catch {
    return fallback;
  }
}

export function mountAuthRoutes(app: AuthApp): void {
  app.get('/', async (c) => {
    const user = await currentUser(c);
    if (!user) return c.redirect('/login');
    // Admins land in the admin console; everyone else in self-service settings.
    return c.redirect(user.isAdmin ? '/admin' : '/settings');
  });

  app.get('/health', (c) => c.json({ status: 'ok' }));
  app.get('/healthz', (c) => c.json({ status: 'ok' }));
  app.get('/api/health', (c) => c.json({ status: 'ok' }));

  // Readiness: SQLite reachable, migrations applied, signing key present,
  // issuer configuration valid. Liveness (/livez) is served by the Worker
  // itself without touching the Durable Object.
  app.get('/readyz', (c) => {
    const readiness = c.get('do').readiness();
    return c.json(readiness, readiness.ok ? 200 : 503, { 'Cache-Control': 'no-store' });
  });

  app.get('/login', async (c) => {
    const authDO = c.get('do');
    const user = await currentUser(c);
    const canonicalOrigin = authDO.expectedOrigin(c.req.raw);
    const redirect = safeRedirect(c.req.query('redirect'), c.req.url, canonicalOrigin, '/admin');
    // `force=1` renders the login page even for an authenticated session —
    // this is the "use a different account" path from the consent page.
    const force = c.req.query('force') === '1';
    if (user && !user.disabled && !force) {
      // Route the user to the right home: admins to the console, others to
      // self-service settings, unless an explicit redirect was requested.
      const home = user.isAdmin ? '/admin' : '/settings';
      const target = c.req.query('redirect') ? redirect : home;
      return c.redirect(target);
    }
    const nonce = newCspNonce();
    return c.html(
      renderLoginPage({
        appName: authDO.appName(),
        redirect,
        nonce,
        error: typeof c.req.query('error') === 'string' ? c.req.query('error') : undefined,
      }),
      200,
      pageHeaders(nonce),
    );
  });

  // ── Self-service settings ─────────────────────────────────────────────
  // Landing page for non-admin users: edit own profile, manage own passkeys.
  app.get('/settings', async (c) => {
    const authDO = c.get('do');
    const user = await currentUser(c);
    if (!user || user.disabled) return c.redirect('/login');
    const nonce = newCspNonce();
    return c.html(
      renderSettingsPage({
        appName: authDO.appName(),
        user: {
          id: user.id,
          username: user.username,
          email: user.email,
          first_name: user.firstName,
          last_name: user.lastName,
          display_name: user.displayName,
          is_admin: user.isAdmin,
        },
        nonce,
      }),
      200,
      pageHeaders(nonce),
    );
  });

  // ── Bootstrap setup (first administrator) ─────────────────────────────
  // The bootstrap secret is submitted via the POST body only — never in a
  // URL query string (browser history, proxy logs, Referer).
  app.get('/setup', async (c) => {
    const authDO = c.get('do');
    if ((await authDO.userCount()) > 0 || authDO.setupCompleted()) return c.redirect('/login');

    const configured = authDO.bootstrapSecretConfigured();
    const nonce = newCspNonce();
    return c.html(
      renderSetupPage({
        appName: authDO.appName(),
        nonce,
        error: configured
          ? null
          : 'BOOTSTRAP_SECRET is not configured on this deployment. Add it as a Worker secret first.',
      }),
      200,
      pageHeaders(nonce),
    );
  });

  app.post('/setup/account', async (c) => {
    assertSameOrigin(c);
    const authDO = c.get('do');
    if ((await authDO.userCount()) > 0 || authDO.setupCompleted()) {
      throw new ApiError(409, 'setup_already_completed', 'The first account already exists');
    }
    if (!authDO.bootstrapSecretConfigured()) {
      throw new ApiError(500, 'bootstrap_secret_missing', 'BOOTSTRAP_SECRET is not configured');
    }
    if (!authDO.allowRate(`setup_attempt:${c.get('ip') ?? 'global'}`, 10)) {
      throw new ApiError(429, 'rate_limited', 'Too many setup attempts, please try again later');
    }

    const body = await parseJsonBody<{
      token?: unknown;
      username?: unknown;
      first_name?: unknown;
      last_name?: unknown;
      email?: unknown;
    }>(c);

    if (typeof body.token !== 'string') {
      throw new ApiError(400, 'bootstrap_token_required');
    }
    if (!(await authDO.verifyBootstrapToken(body.token))) {
      throw new ApiError(403, 'invalid_bootstrap_token');
    }

    // createSetupAdmin atomically claims the single-row setup_guard and
    // inserts the user in one transaction — two concurrent requests can never
    // both win the bootstrap race (TOCTOU-free).
    const user = await authDO.createSetupAdmin({
      username: typeof body.username === 'string' ? body.username : '',
      firstName: typeof body.first_name === 'string' ? body.first_name : null,
      lastName: typeof body.last_name === 'string' ? body.last_name : null,
      email: typeof body.email === 'string' ? body.email : null,
    });

    const session = await authDO.createSession(user.id);
    setSessionCookie(c, session.sessionId, authDO.ttlSeconds('SESSION_TTL_SECONDS', 2592000));
    return c.json(publicUser(user), 201, { 'Cache-Control': 'no-store' });
  });
}
