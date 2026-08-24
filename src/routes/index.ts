import { Hono } from 'hono';
import type { AuthDO } from '../do/auth-do';
import { ApiError } from '../types';
import { randomToken } from '../lib/base64url';
import { BASELINE_SECURITY_HEADERS } from './helpers';
import { mountAuthRoutes } from './auth';
import { mountDiscoveryRoutes } from './discovery';
import { mountOidcRoutes } from './oidc';
import { mountPasskeyRoutes } from './passkey';
import { mountAdminRoutes } from './admin';

export type AuthVariables = {
  Variables: {
    do: AuthDO;
    requestId: string;
  };
};

export type AuthApp = Hono<AuthVariables>;

function logJson(level: 'warn' | 'error', event: string, fields: Record<string, unknown>): void {
  // Structured single-line JSON: easy to query in `wrangler tail` / Logpush.
  console[level](JSON.stringify({ level, event, time: new Date().toISOString(), ...fields }));
}

export function buildAuthApp(authDO: AuthDO): AuthApp {
  const app = new Hono<AuthVariables>();

  app.use('*', async (c, next) => {
    c.set('do', authDO);
    c.set('requestId', randomToken(8));
    await next();
    // Baseline hardening headers on every response (HTML pages additionally
    // get CSP/no-store via `pageHeaders` at the route level).
    for (const [key, value] of Object.entries(BASELINE_SECURITY_HEADERS)) {
      c.header(key, value, { append: false });
    }
    c.header('X-Request-Id', c.get('requestId'));
  });

  app.onError((error, c) => {
    const requestId = c.get('requestId');
    if (error instanceof ApiError) {
      // Expected, client-caused errors: warn-level, no stack traces.
      logJson('warn', 'request_rejected', {
        request_id: requestId,
        method: c.req.method,
        path: c.req.path,
        status: error.status,
        code: error.code,
      });
      const body = JSON.stringify({
        error: error.code,
        error_description: error.description,
        message: error.description,
      });
      return new Response(body, {
        status: error.status,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    logJson('error', 'request_failed', {
      request_id: requestId,
      method: c.req.method,
      path: c.req.path,
      error: error instanceof Error ? error.message : String(error),
      stack: error instanceof Error ? error.stack : undefined,
    });
    const body = JSON.stringify({
      error: 'server_error',
      error_description: 'An internal error occurred',
      message: 'An internal error occurred',
    });
    return new Response(body, {
      status: 500,
      headers: { 'Content-Type': 'application/json' },
    });
  });

  app.notFound((c) => {
    const isApi =
      c.req.path.startsWith('/admin/api') ||
      c.req.path.startsWith('/passkey/') ||
      c.req.path.startsWith('/oauth/') ||
      c.req.path === '/token' ||
      c.req.path === '/userinfo' ||
      c.req.path === '/revoke';
    if (isApi) {
      return new Response(JSON.stringify({ error: 'not_found' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return c.text('Not found', 404);
  });

  mountDiscoveryRoutes(app);
  mountOidcRoutes(app);
  mountPasskeyRoutes(app);
  mountAdminRoutes(app);
  mountAuthRoutes(app);

  return app;
}
