import { clearSessionCookie, parseSessionCookie } from '../auth/session';
import { ApiError, type UserRecord } from '../types';
import { renderAdminPage, type AdminUserSummary } from '../ui/admin';
import { assertSameOrigin, currentUser, newCspNonce, pageHeaders, parseJsonBody, requireAdmin, requireUser } from './helpers';
import type { AuthApp } from './index';
import { publicUser, startRegistration } from './passkey';

function adminSummary(user: UserRecord): AdminUserSummary {
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    display_name: user.displayName,
    is_admin: user.isAdmin,
    disabled: user.disabled,
    created_at: user.createdAt,
  };
}

export function mountAdminRoutes(app: AuthApp): void {
  // Admin API responses are private, session-scoped data — some of them carry
  // a one-time plaintext client secret — so they must never be cached by the
  // browser or an intermediary. Applied centrally so every current and future
  // `/admin/api/*` endpoint inherits it.
  app.use('/admin/api/*', async (c, next) => {
    await next();
    c.header('Cache-Control', 'no-store', { append: false });
    c.header('Pragma', 'no-cache', { append: false });
  });

  // ── Admin UI ──────────────────────────────────────────────────────────
  app.get('/admin', async (c) => {
    const user = await currentUser(c);
    if (!user) {
      const login = new URL('/login', c.req.url);
      login.searchParams.set('redirect', c.req.url);
      return c.redirect(login.toString());
    }
    if (!user.isAdmin) return c.redirect('/settings');
    const nonce = newCspNonce();
    return c.html(
      renderAdminPage({ appName: c.get('do').appName(), user: adminSummary(user), nonce }),
      200,
      pageHeaders(nonce),
    );
  });

  // ── Session ───────────────────────────────────────────────────────────
  app.get('/admin/api/me', async (c) => {
    const user = await requireUser(c);
    return c.json(publicUser(user));
  });

  app.post('/admin/api/logout', async (c) => {
    assertSameOrigin(c);
    const authDO = c.get('do');
    await authDO.deleteSession(parseSessionCookie(c.req.raw));
    c.header('Set-Cookie', clearSessionCookie(c.req.url));
    return c.json({ ok: true });
  });

  // ── Users ─────────────────────────────────────────────────────────────
  app.get('/admin/api/users', async (c) => {
    await requireAdmin(c);
    const authDO = c.get('do');
    const limitParam = Number(c.req.query('limit') ?? '200');
    const offsetParam = Number(c.req.query('offset') ?? '0');
    const limit = Number.isFinite(limitParam) ? Math.min(Math.max(Math.trunc(limitParam), 1), 500) : 200;
    const offset = Number.isFinite(offsetParam) ? Math.max(Math.trunc(offsetParam), 0) : 0;
    const users = authDO.listUsersWithPasskeyCount(limit, offset).map((user) => ({
      ...publicUser(user),
      passkey_count: user.passkeyCount,
    }));
    return c.json(users);
  });

  app.post('/admin/api/users', async (c) => {
    assertSameOrigin(c);
    await requireAdmin(c);
    const authDO = c.get('do');
    const body = await parseJsonBody<{
      username?: unknown;
      first_name?: unknown;
      last_name?: unknown;
      email?: unknown;
      is_admin?: unknown;
    }>(c);

    const user = await authDO.createUser({
      username: typeof body.username === 'string' ? body.username : '',
      firstName: typeof body.first_name === 'string' ? body.first_name : null,
      lastName: typeof body.last_name === 'string' ? body.last_name : null,
      email: typeof body.email === 'string' ? body.email : null,
      isAdmin: body.is_admin === true,
    });
    return c.json(publicUser(user), 201);
  });

  app.patch('/admin/api/users/:id', async (c) => {
    assertSameOrigin(c);
    const actor = await requireAdmin(c);
    const authDO = c.get('do');
    const id = c.req.param('id');
    const body = await parseJsonBody<{
      username?: unknown;
      first_name?: unknown;
      last_name?: unknown;
      email?: unknown;
      display_name?: unknown;
      is_admin?: unknown;
      disabled?: unknown;
    }>(c);

    if (id === actor.id && body.disabled === true) {
      throw new ApiError(400, 'cannot_disable_self');
    }
    if (id === actor.id && body.is_admin === false) {
      throw new ApiError(400, 'cannot_demote_self');
    }

    const user = await authDO.updateUser(id, {
      username: typeof body.username === 'string' ? body.username : undefined,
      firstName: typeof body.first_name === 'string' ? body.first_name : undefined,
      lastName: typeof body.last_name === 'string' ? body.last_name : undefined,
      email: typeof body.email === 'string' ? body.email : undefined,
      displayName: typeof body.display_name === 'string' ? body.display_name : undefined,
      isAdmin: typeof body.is_admin === 'boolean' ? body.is_admin : undefined,
      disabled: typeof body.disabled === 'boolean' ? body.disabled : undefined,
    });
    return c.json(publicUser(user));
  });

  app.delete('/admin/api/users/:id', async (c) => {
    assertSameOrigin(c);
    const actor = await requireAdmin(c);
    const authDO = c.get('do');
    const id = c.req.param('id');
    if (id === actor.id) throw new ApiError(400, 'cannot_delete_self');
    if (!authDO.getUserById(id)) throw new ApiError(404, 'user_not_found');
    authDO.deleteUser(id);
    return c.json({ ok: true });
  });

  // ── Passkeys ──────────────────────────────────────────────────────────
  app.get('/admin/api/passkeys', async (c) => {
    await requireAdmin(c);
    const authDO = c.get('do');
    const userId = c.req.query('user_id');
    if (!userId) throw new ApiError(400, 'user_id_required');
    if (!authDO.getUserById(userId)) throw new ApiError(404, 'user_not_found');
    return c.json(
      authDO.listPasskeysForUser(userId).map((passkey) => ({
        id: passkey.id,
        user_id: passkey.userId,
        credential_id: passkey.credentialId,
        counter: passkey.counter,
        transports: passkey.transports,
        name: passkey.name,
        created_at: passkey.createdAt,
        last_used_at: passkey.lastUsedAt,
      })),
    );
  });

  app.delete('/admin/api/passkeys/:id', async (c) => {
    assertSameOrigin(c);
    await requireAdmin(c);
    const authDO = c.get('do');
    const id = c.req.param('id');
    if (!authDO.getPasskeyById(id)) throw new ApiError(404, 'passkey_not_found');
    authDO.deletePasskey(id);
    return c.json({ ok: true });
  });

  app.post('/admin/api/passkeys/register/start', async (c) => {
    assertSameOrigin(c);
    await requireAdmin(c);
    const authDO = c.get('do');
    const body = await parseJsonBody<{ user_id?: unknown; name?: unknown }>(c);
    if (typeof body.user_id !== 'string') throw new ApiError(400, 'user_id_required');
    const user = authDO.getUserById(body.user_id);
    if (!user) throw new ApiError(404, 'user_not_found');
    const name = typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 100) : null;
    return startRegistration(c, user, name, true);
  });

  // ── Clients ───────────────────────────────────────────────────────────
  app.get('/admin/api/clients', async (c) => {
    await requireAdmin(c);
    return c.json(
      c.get('do').listClients().map((client) => ({
        client_id: client.clientId,
        name: client.name,
        redirect_uris: client.redirectUris,
        logout_uris: client.logoutUris,
        allowed_scopes: client.allowedScopes,
        public_client: client.publicClient,
        created_at: client.createdAt,
      })),
    );
  });

  app.post('/admin/api/clients', async (c) => {
    assertSameOrigin(c);
    await requireAdmin(c);
    const authDO = c.get('do');
    const body = await parseJsonBody<{
      name?: unknown;
      redirect_uris?: unknown;
      logout_uris?: unknown;
      allowed_scopes?: unknown;
      public_client?: unknown;
    }>(c);

    const redirectUris = Array.isArray(body.redirect_uris)
      ? body.redirect_uris.filter((item): item is string => typeof item === 'string').map((item) => item.trim()).filter(Boolean)
      : [];
    const logoutUris = Array.isArray(body.logout_uris)
      ? body.logout_uris.filter((item): item is string => typeof item === 'string').map((item) => item.trim()).filter(Boolean)
      : [];
    const allowedScopes = Array.isArray(body.allowed_scopes)
      ? body.allowed_scopes.filter((item): item is string => typeof item === 'string').map((item) => item.trim()).filter(Boolean)
      : ['openid', 'profile', 'email'];

    const { client, plainSecret } = await authDO.createClient({
      name: typeof body.name === 'string' ? body.name : '',
      redirectUris,
      logoutUris,
      allowedScopes,
      publicClient: body.public_client !== false,
    });
    return c.json(
      {
        client_id: client.clientId,
        name: client.name,
        redirect_uris: client.redirectUris,
        logout_uris: client.logoutUris,
        allowed_scopes: client.allowedScopes,
        public_client: client.publicClient,
        created_at: client.createdAt,
        client_secret: plainSecret,
      },
      201,
    );
  });

  app.delete('/admin/api/clients/:id', async (c) => {
    assertSameOrigin(c);
    await requireAdmin(c);
    const authDO = c.get('do');
    const clientId = c.req.param('id');
    if (!authDO.getClientById(clientId)) throw new ApiError(404, 'client_not_found');
    authDO.deleteClient(clientId);
    return c.json({ ok: true });
  });

  app.post('/admin/api/clients/:id/rotate-secret', async (c) => {
    assertSameOrigin(c);
    await requireAdmin(c);
    const authDO = c.get('do');
    const { client, plainSecret } = await authDO.rotateClientSecret(c.req.param('id'));
    return c.json({
      client_id: client.clientId,
      name: client.name,
      redirect_uris: client.redirectUris,
      logout_uris: client.logoutUris,
      allowed_scopes: client.allowedScopes,
      public_client: client.publicClient,
      created_at: client.createdAt,
      client_secret: plainSecret,
    });
  });

  // ── Settings ──────────────────────────────────────────────────────────
  app.get('/admin/api/settings', async (c) => {
    await requireAdmin(c);
    const authDO = c.get('do');
    return c.json(
      {
        issuer: authDO.issuer(c.req.raw),
        app_name: authDO.appName(),
        access_token_ttl: authDO.ttlSeconds('ACCESS_TOKEN_TTL_SECONDS', 900),
        id_token_ttl: authDO.ttlSeconds('ID_TOKEN_TTL_SECONDS', 3600),
        refresh_token_ttl: authDO.ttlSeconds('REFRESH_TOKEN_TTL_SECONDS', 2592000),
        auth_code_ttl: authDO.ttlSeconds('AUTH_CODE_TTL_SECONDS', 300),
        session_ttl: authDO.ttlSeconds('SESSION_TTL_SECONDS', 2592000),
        bootstrap_configured: authDO.bootstrapSecretConfigured(),
      },
    );
  });

  // ── Signing keys ──────────────────────────────────────────────────────
  app.post('/admin/api/signing-keys/rotate', async (c) => {
    assertSameOrigin(c);
    await requireAdmin(c);
    const authDO = c.get('do');
    // Retain the previous public key in the JWKS for the longest token
    // lifetime plus a cache margin, so live tokens keep verifying.
    const retention =
      Math.max(
        authDO.ttlSeconds('ACCESS_TOKEN_TTL_SECONDS', 900),
        authDO.ttlSeconds('ID_TOKEN_TTL_SECONDS', 3600),
      ) + 86_400;
    const rotated = await authDO.rotateSigningKey(retention);
    return c.json(rotated, 201);
  });
}
