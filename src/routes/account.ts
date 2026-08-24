import { ApiError } from '../types';
import { assertSameOrigin, requireUser, parseJsonBody } from './helpers';
import { publicUser } from './passkey';
import type { AuthApp } from './index';

/**
 * Self-service endpoints for the signed-in user. Admins use `/admin/*`;
 * every user (including non-admins) can manage their own profile and
 * passkeys here. `is_admin` / `disabled` are intentionally not exposed to
 * self-service — only an administrator may change those.
 */
export function mountAccountRoutes(app: AuthApp): void {
  app.get('/api/me', async (c) => {
    const user = await requireUser(c);
    return c.json(publicUser(user), 200, { 'Cache-Control': 'no-store' });
  });

  app.patch('/api/me', async (c) => {
    assertSameOrigin(c);
    const user = await requireUser(c);
    const authDO = c.get('do');
    const body = await parseJsonBody<{
      first_name?: unknown;
      last_name?: unknown;
      email?: unknown;
      display_name?: unknown;
    }>(c);

    const updated = await authDO.updateUser(user.id, {
      firstName: typeof body.first_name === 'string' ? body.first_name : undefined,
      lastName: typeof body.last_name === 'string' ? body.last_name : undefined,
      email: typeof body.email === 'string' ? body.email : undefined,
      displayName: typeof body.display_name === 'string' ? body.display_name : undefined,
    });
    return c.json(publicUser(updated));
  });

  app.get('/api/me/passkeys', async (c) => {
    const user = await requireUser(c);
    const authDO = c.get('do');
    return c.json(
      authDO.listPasskeysForUser(user.id).map((passkey) => ({
        id: passkey.id,
        credential_id: passkey.credentialId,
        name: passkey.name,
        created_at: passkey.createdAt,
        last_used_at: passkey.lastUsedAt,
      })),
      200,
      { 'Cache-Control': 'no-store' },
    );
  });

  app.delete('/api/me/passkeys/:id', async (c) => {
    assertSameOrigin(c);
    const user = await requireUser(c);
    const authDO = c.get('do');
    const id = c.req.param('id');
    const passkey = authDO.getPasskeyById(id);
    if (!passkey) throw new ApiError(404, 'passkey_not_found');
    // A user may only revoke their own credentials.
    if (passkey.userId !== user.id) throw new ApiError(403, 'forbidden');
    // The last-admin-passkey guard inside deletePasskey still applies.
    authDO.deletePasskey(id);
    return c.json({ ok: true });
  });
}
