import type { Context } from 'hono';
import type {
  AuthenticationResponseJSON,
  AuthenticatorTransportFuture,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { ApiError, type UserRecord } from '../types';
import { fromArrayBuffer } from '../lib/base64url';
import { buildAuthenticationOptions, verifyAuthentication } from '../webauthn/login';
import { buildRegistrationOptions, verifyRegistration, WebAuthnVerificationError } from '../webauthn/register';
import { assertSameOrigin, currentUser, parseJsonBody, requireUser, setSessionCookie } from './helpers';
import type { AuthApp, AuthVariables } from './index';

export function publicUser(user: UserRecord) {
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    first_name: user.firstName,
    last_name: user.lastName,
    display_name: user.displayName,
    is_admin: user.isAdmin,
    disabled: user.disabled,
  };
}

export function mountPasskeyRoutes(app: AuthApp): void {
  app.post('/passkey/login/start', async (c) => {
    assertSameOrigin(c);
    // The UI always POSTs a JSON body; consume it so the request stream is drained.
    await c.req.text().catch(() => null);
    const authDO = c.get('do');
    if (!authDO.allowLoginChallengeStart(c.get('ip'))) {
      throw new ApiError(429, 'rate_limited', 'Too many login challenges, please try again later');
    }
    const rp = { rpName: authDO.appName(), rpID: authDO.rpID(c.req.raw), origin: authDO.expectedOrigin(c.req.raw) };
    const options = await buildAuthenticationOptions({ rp });
    const challenge = authDO.createChallenge({
      type: 'login',
      challenge: options.challenge,
      ttlSeconds: authDO.ttlSeconds('AUTH_CODE_TTL_SECONDS', 300),
    });
    return c.json({ challenge_id: challenge.id, options });
  });

  app.post('/passkey/login/finish', async (c) => {
    assertSameOrigin(c);
    const authDO = c.get('do');
    const body = await parseJsonBody<{ challenge_id?: unknown; response?: AuthenticationResponseJSON }>(c);
    if (typeof body.challenge_id !== 'string' || !body.response) {
      throw new ApiError(400, 'invalid_request', 'challenge_id and response are required');
    }

    const challenge = authDO.consumeChallenge(body.challenge_id, 'login');
    if (!challenge) {
      throw new ApiError(400, 'invalid_challenge', 'The challenge is unknown, expired or was already used');
    }

    const credentialId = body.response.id;
    const passkey = authDO.getPasskeyByCredentialId(credentialId);
    if (!passkey) {
      throw new ApiError(400, 'unknown_credential', 'This passkey is not registered');
    }

    const rp = { rpName: authDO.appName(), rpID: authDO.rpID(c.req.raw), origin: authDO.expectedOrigin(c.req.raw) };
    try {
      const verified = await verifyAuthentication({
        rp,
        response: body.response,
        expectedChallenge: challenge.challenge,
        credential: {
          id: passkey.credentialId,
          publicKey: passkey.publicKey,
          counter: passkey.counter,
          transports: (passkey.transports ?? undefined) as AuthenticatorTransportFuture[] | undefined,
        },
      });
      authDO.updatePasskeyUsage(passkey.id, verified.newCounter);
    } catch (error) {
      if (error instanceof WebAuthnVerificationError) {
        throw new ApiError(400, 'webauthn_verification_failed', error.message);
      }
      throw new ApiError(400, 'webauthn_verification_failed');
    }

    const user = authDO.getUserById(passkey.userId);
    if (!user) throw new ApiError(401, 'unknown_user');
    if (user.disabled) throw new ApiError(403, 'user_disabled');

    const session = await authDO.createSession(user.id);
    setSessionCookie(c, session.sessionId, authDO.ttlSeconds('SESSION_TTL_SECONDS', 2592000));
    return c.json({ ok: true, user: publicUser(user) });
  });

  app.post('/passkey/register/start', async (c) => {
    assertSameOrigin(c);
    const body = await parseJsonBody<{ name?: unknown }>(c);
    const user = await requireUser(c);
    const authDO = c.get('do');
    const name = typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 100) : null;

    return startRegistration(c, user, name, false);
  });

  app.post('/passkey/register/finish', async (c) => {
    assertSameOrigin(c);
    const authDO = c.get('do');
    const body = await parseJsonBody<{ challenge_id?: unknown; response?: RegistrationResponseJSON }>(c);
    if (typeof body.challenge_id !== 'string' || !body.response) {
      throw new ApiError(400, 'invalid_request', 'challenge_id and response are required');
    }

    const challenge = authDO.consumeChallenge(body.challenge_id, 'register');
    if (!challenge || !challenge.userId) {
      throw new ApiError(400, 'invalid_challenge', 'The challenge is unknown, expired or was already used');
    }

    const actingUser = await currentUser(c);
    const isSelf = actingUser !== null && actingUser.id === challenge.userId;
    const isAdmin = actingUser !== null && actingUser.isAdmin;
    if (!isSelf && !isAdmin) {
      throw new ApiError(403, 'forbidden');
    }

    const targetUser = authDO.getUserById(challenge.userId);
    if (!targetUser) throw new ApiError(404, 'user_not_found');

    const rp = { rpName: authDO.appName(), rpID: authDO.rpID(c.req.raw), origin: authDO.expectedOrigin(c.req.raw) };
    try {
      const verified = await verifyRegistration({
        rp,
        response: body.response,
        expectedChallenge: challenge.challenge,
      });
      authDO.createPasskey({
        userId: targetUser.id,
        credentialId: verified.credentialId,
        publicKey: fromArrayBuffer(verified.publicKey),
        counter: verified.counter,
        transports: verified.transports,
        name: challenge.name,
      });
    } catch (error) {
      if (error instanceof WebAuthnVerificationError) {
        throw new ApiError(400, 'webauthn_verification_failed', error.message);
      }
      if (error instanceof ApiError) throw error;
      throw new ApiError(400, 'webauthn_verification_failed');
    }

    return c.json({ ok: true, user: publicUser(targetUser) });
  });
}

/** Shared by the personal endpoint and the admin endpoint. */
export async function startRegistration(
  c: Context<AuthVariables>,
  user: UserRecord,
  name: string | null,
  isAdminOverride: boolean,
): Promise<Response> {
  const authDO = c.get('do');
  const rp = { rpName: authDO.appName(), rpID: authDO.rpID(c.req.raw), origin: authDO.expectedOrigin(c.req.raw) };
  const existing = authDO.listPasskeysForUser(user.id).map((passkey) => ({
    id: passkey.credentialId,
    transports: passkey.transports ?? [],
  }));
  const options = await buildRegistrationOptions({
    rp,
    user: {
      id: user.id,
      username: user.username,
      displayName: user.displayName ?? user.username,
    },
    excludeCredentials: existing,
  });
  const challenge = authDO.createChallenge({
    type: 'register',
    challenge: options.challenge,
    userId: user.id,
    name,
    ttlSeconds: authDO.ttlSeconds('AUTH_CODE_TTL_SECONDS', 300),
  });
  return c.json({ challenge_id: challenge.id, options, admin_override: isAdminOverride });
}
