import { AuthDO } from './do/auth-do';
import type { Env } from './types';

export { AuthDO };

/**
 * The Worker itself is stateless: every request is forwarded to the single
 * `AuthDO("main")` instance which owns the SQLite database. This keeps
 * challenges, authorization codes, refresh tokens and sessions in one
 * strongly-consistent, single-threaded transaction domain.
 */
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // Liveness: served without touching the Durable Object, so a wedged DO
    // does not make the whole Worker look dead (or vice versa).
    if (url.pathname === '/livez') {
      return Response.json({ status: 'ok' });
    }

    // When a canonical ISSUER is configured, requests that arrive through a
    // different host (workers.dev previews, extra custom domains, aliases)
    // are redirected to it. This keeps OIDC issuer, discovery URLs and the
    // WebAuthn RP identity stable no matter which entrypoint was used.
    const issuer = env.ISSUER?.trim();
    if (issuer) {
      try {
        const canonical = new URL(issuer);
        if (url.origin !== canonical.origin) {
          const target = new URL(url.pathname + url.search, canonical);
          return Response.redirect(target.toString(), 308);
        }
      } catch {
        // Malformed ISSUER: fall through; /readyz reports the config error.
      }
    }

    const id = env.AUTH.idFromName('main');
    const stub = env.AUTH.get(id);
    return stub.fetch(request);
  },
} satisfies ExportedHandler<Env>;
