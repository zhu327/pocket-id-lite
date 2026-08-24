import { env, SELF } from 'cloudflare:test';
import { beforeAll, describe, expect, it } from 'vitest';
import type { AuthDO } from '../src/do/auth-do';

const BASE = 'https://auth.example.com';
const SESSION_COOKIE = '__Host-auth';

type DoStub = DurableObjectStub<AuthDO>;

async function postJson(path: string, body: unknown, sessionId?: string) {
  return SELF.fetch(`${BASE}${path}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(sessionId ? { Cookie: `${SESSION_COOKIE}=${sessionId}` } : {}),
    },
    body: JSON.stringify(body),
  });
}

describe('WebAuthn two-step challenge flow', () => {
  let stub: DoStub;
  let user: Awaited<ReturnType<AuthDO['createUser']>>;
  let sessionId: string;

  beforeAll(async () => {
    stub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;
    user = await stub.createUser({ username: 'bob', firstName: 'Bob', isAdmin: false });
    sessionId = (await stub.createSession(user.id)).sessionId;
  });

  it('issues discoverable-credential login options', async () => {
    const res = await postJson('/passkey/login/start', {});
    expect(res.status).toBe(200);
    const data = (await res.json()) as { challenge_id: string; options: { rpId: string; challenge: string; userVerification: string; allowCredentials?: unknown[] } };
    expect(data.challenge_id).toBeTruthy();
    expect(data.options.rpId).toBe('auth.example.com');
    expect(data.options.challenge).toBeTruthy();
    expect(data.options.userVerification).toBe('required');
    expect(data.options.allowCredentials).toBeUndefined();
  });

  it('requires a session for personal registration options', async () => {
    const res = await postJson('/passkey/register/start', {});
    expect(res.status).toBe(401);
  });

  it('issues registration options with an excluded credential list', async () => {
    const res = await postJson('/passkey/register/start', { name: 'MacBook' }, sessionId);
    expect(res.status).toBe(200);
    const data = (await res.json()) as { challenge_id: string; options: { challenge: string; user: { name: string }; attestation: string; authenticatorSelection: { residentKey: string; userVerification: string } } };
    expect(data.challenge_id).toBeTruthy();
    expect(data.options.user.name).toBe('bob');
    expect(data.options.attestation).toBe('none');
    expect(data.options.authenticatorSelection.residentKey).toBe('required');
    expect(data.options.authenticatorSelection.userVerification).toBe('required');
  });

  it('rejects a fabricated login assertion and burns the challenge', async () => {
    const start = await postJson('/passkey/login/start', {});
    const { challenge_id } = (await start.json()) as { challenge_id: string };

    const garbage = {
      id: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      rawId: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      type: 'public-key',
      response: {
        authenticatorData: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        clientDataJSON: 'eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0',
        signature: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        userHandle: null,
      },
      clientExtensionResults: {},
    };

    const first = await postJson('/passkey/login/finish', { challenge_id, response: garbage });
    expect(first.status).toBe(400);

    // Single-use: the same challenge can never be replayed.
    const second = await postJson('/passkey/login/finish', { challenge_id, response: garbage });
    expect(second.status).toBe(400);
    expect(((await second.json()) as { error: string }).error).toBe('invalid_challenge');
  });

  it('rejects a fabricated registration assertion and burns the challenge', async () => {
    const start = await postJson('/passkey/register/start', { name: 'YubiKey' }, sessionId);
    const { challenge_id } = (await start.json()) as { challenge_id: string };

    const garbage = {
      id: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      rawId: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      type: 'public-key',
      response: {
        attestationObject: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        clientDataJSON: 'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0',
        transports: [],
      },
      clientExtensionResults: {},
    };

    const first = await postJson('/passkey/register/finish', { challenge_id, response: garbage }, sessionId);
    expect(first.status).toBe(400);

    const second = await postJson('/passkey/register/finish', { challenge_id, response: garbage }, sessionId);
    expect(second.status).toBe(400);
    expect(((await second.json()) as { error: string }).error).toBe('invalid_challenge');
  });
});
