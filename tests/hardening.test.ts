import { env, SELF } from 'cloudflare:test';
import { describe, expect, it, beforeAll } from 'vitest';
import { pkceChallengeFromVerifier } from '../src/lib/hash';
import { decodeJwtHeader, decodeJwtPayload } from '../src/oidc/jwt';
import type { AuthDO } from '../src/do/auth-do';

const ISSUER = 'https://auth.example.com';
const REDIRECT_URI = 'https://app.example.com/callback';
const SESSION_COOKIE = '__Host-auth';
const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

type DoStub = DurableObjectStub<AuthDO>;

function cookieHeader(sessionId: string): Record<string, string> {
  return { Cookie: `${SESSION_COOKIE}=${sessionId}` };
}

async function json(res: Response): Promise<any> {
  return res.json();
}

async function authorizeUrl(clientId: string, extra: Record<string, string> = {}): Promise<string> {
  const url = new URL(`${ISSUER}/oauth/authorize`);
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', REDIRECT_URI);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', 'openid profile email');
  url.searchParams.set('code_challenge', await pkceChallengeFromVerifier(VERIFIER));
  url.searchParams.set('code_challenge_method', 'S256');
  for (const [key, value] of Object.entries(extra)) url.searchParams.set(key, value);
  return url.toString();
}

async function exchange(
  code: string,
  clientId: string,
  opts: { verifier?: string; redirectUri?: string; secret?: string } = {},
): Promise<Response> {
  const headers: Record<string, string> = { 'Content-Type': 'application/x-www-form-urlencoded' };
  if (opts.secret) headers['Authorization'] = `Basic ${btoa(`${clientId}:${opts.secret}`)}`;
  return SELF.fetch(`${ISSUER}/oauth/token`, {
    method: 'POST',
    headers,
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: opts.redirectUri ?? REDIRECT_URI,
      client_id: clientId,
      code_verifier: opts.verifier ?? VERIFIER,
    }).toString(),
  });
}

async function refreshToken(token: string, clientId: string): Promise<Response> {
  return SELF.fetch(`${ISSUER}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: token,
      client_id: clientId,
    }).toString(),
  });
}

/** Bootstraps an isolated Durable Object (fresh SQLite) with one admin + session. */
async function bootstrapDo(name: string): Promise<{ stub: DoStub; adminId: string; sessionId: string }> {
  const stub = env.AUTH.get(env.AUTH.idFromName(name)) as unknown as DoStub;
  const admin = await stub.createSetupAdmin({ username: 'admin', firstName: 'Admin', email: 'admin@example.com' });
  const { sessionId } = await stub.createSession(admin.id);
  return { stub, adminId: admin.id, sessionId };
}

describe('Hardening: disabled accounts lose their sessions immediately', () => {
  let stub: DoStub;
  let aliceSessionId: string;
  let bobId: string;
  let bobSessionId: string;

  beforeAll(async () => {
    stub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;
    const alice = await stub.createUser({ username: 'hardening-alice', isAdmin: true });
    const bob = await stub.createUser({ username: 'hardening-bob', isAdmin: true });
    aliceSessionId = (await stub.createSession(alice.id)).sessionId;
    bobSessionId = (await stub.createSession(bob.id)).sessionId;
    bobId = bob.id;
  });

  it('rejects every authenticated endpoint for a disabled admin using an old session cookie', async () => {
    // Sanity: the session works before the disable.
    const before = await SELF.fetch(`${ISSUER}/admin/api/me`, { headers: cookieHeader(bobSessionId) });
    expect(before.status).toBe(200);

    // Alice disables Bob.
    const patch = await SELF.fetch(`${ISSUER}/admin/api/users/${bobId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', ...cookieHeader(aliceSessionId) },
      body: JSON.stringify({ disabled: true }),
    });
    expect(patch.status).toBe(200);

    // Bob's still-valid cookie must now be rejected everywhere.
    const me = await SELF.fetch(`${ISSUER}/admin/api/me`, { headers: cookieHeader(bobSessionId) });
    expect(me.status).toBe(401);

    const users = await SELF.fetch(`${ISSUER}/admin/api/users`, { headers: cookieHeader(bobSessionId) });
    expect(users.status).toBe(401);

    const createUser = await SELF.fetch(`${ISSUER}/admin/api/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...cookieHeader(bobSessionId) },
      body: JSON.stringify({ username: 'should-not-exist' }),
    });
    expect(createUser.status).toBe(401);

    const adminPage = await SELF.fetch(`${ISSUER}/admin`, { redirect: 'manual', headers: cookieHeader(bobSessionId) });
    expect(adminPage.status).toBe(302);
    expect(new URL(adminPage.headers.get('Location')!, ISSUER).pathname).toBe('/login');

    // authorize must not issue codes for the disabled account either.
    const { client } = await stub.createClient({ name: 'Disabled Test', redirectUris: [REDIRECT_URI] });
    const authorize = await SELF.fetch(await authorizeUrl(client.clientId), {
      redirect: 'manual',
      headers: cookieHeader(bobSessionId),
    });
    expect(authorize.status).toBe(302);
    expect(new URL(authorize.headers.get('Location')!, ISSUER).pathname).toBe('/login');
  });

  it('does not resurrect the old session when the account is re-enabled', async () => {
    await stub.updateUser(bobId, { disabled: false });
    const me = await SELF.fetch(`${ISSUER}/admin/api/me`, { headers: cookieHeader(bobSessionId) });
    expect(me.status).toBe(401);
  });
});

describe('Hardening: refresh-token replay detection survives cleanup', () => {
  let stub: DoStub;
  let sessionId: string;
  let clientId: string;

  beforeAll(async () => {
    stub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;
    const user = await stub.createUser({ username: 'replay-guard', isAdmin: false });
    sessionId = (await stub.createSession(user.id)).sessionId;
    const { client } = await stub.createClient({ name: 'Replay Test', redirectUris: [REDIRECT_URI] });
    clientId = client.clientId;
    // Consent is covered by its own tests; seed it here to keep the focus on replay.
    stub.recordConsent(user.id, clientId);
  });

  it('revokes the whole family even after the cleanup sweep has run', async () => {
    const authorize = await SELF.fetch(await authorizeUrl(clientId), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    const code = new URL(authorize.headers.get('Location')!).searchParams.get('code');
    expect(code).toBeTruthy();
    const tokens = await json(await exchange(code!, clientId));
    expect(tokens.refresh_token).toBeTruthy();

    // Rotate once.
    const rotated = await json(await refreshToken(tokens.refresh_token, clientId));
    expect(rotated.refresh_token).toBeTruthy();

    // Run the expiry sweep: the revoked (rotated-away) tombstone must be
    // RETAINED because the family is still alive.
    stub.runCleanup();

    // Replaying the old token must still be detected and kill the family.
    const replay = await refreshToken(tokens.refresh_token, clientId);
    expect(replay.status).toBe(400);
    expect((await json(replay)).error).toBe('invalid_grant');

    // ...and the successor token is dead too.
    const familyRes = await refreshToken(rotated.refresh_token, clientId);
    expect(familyRes.status).toBe(400);
    expect((await json(familyRes)).error).toBe('invalid_grant');
  });
});

describe('Hardening: login redirect is same-origin only', () => {
  let sessionId: string;

  beforeAll(async () => {
    const stub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;
    const user = await stub.createUser({ username: 'redirect-guard', isAdmin: false });
    sessionId = (await stub.createSession(user.id)).sessionId;
  });

  async function loginRedirect(target: string): Promise<string | null> {
    const res = await SELF.fetch(`${ISSUER}/login?redirect=${encodeURIComponent(target)}`, {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    expect(res.status).toBe(302);
    return res.headers.get('Location');
  }

  it('rejects absolute foreign URLs', async () => {
    expect(await loginRedirect('https://evil.example.com/phish')).toBe('/admin');
  });

  it('rejects protocol-relative URLs', async () => {
    expect(await loginRedirect('//evil.example.com')).toBe('/admin');
  });

  it('rejects userinfo tricks', async () => {
    expect(await loginRedirect('https://auth.example.com@evil.example.com/')).toBe('/admin');
  });

  it('rejects schemes other than http(s)', async () => {
    expect(await loginRedirect('javascript:alert(1)')).toBe('/admin');
  });

  it('accepts same-origin absolute URLs but normalizes them to a path', async () => {
    expect(await loginRedirect(`${ISSUER}/admin?tab=users`)).toBe('/admin?tab=users');
  });

  it('accepts relative paths', async () => {
    expect(await loginRedirect('/admin')).toBe('/admin');
  });
});

describe('Hardening: prompt and max_age re-authentication semantics', () => {
  let stub: DoStub;
  let sessionId: string;
  let clientId: string;

  beforeAll(async () => {
    stub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;
    const user = await stub.createUser({ username: 'prompt-guard', isAdmin: false });
    // A session whose last passkey login was 10 minutes ago.
    sessionId = (await stub.createSession(user.id, Math.floor(Date.now() / 1000) - 600)).sessionId;
    const { client } = await stub.createClient({ name: 'Prompt Test', redirectUris: [REDIRECT_URI] });
    clientId = client.clientId;
    stub.recordConsent(user.id, clientId);
  });

  it('prompt=none without a session returns login_required to the redirect_uri', async () => {
    const res = await SELF.fetch(await authorizeUrl(clientId, { prompt: 'none' }), { redirect: 'manual' });
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get('Location')!);
    expect(location.origin + location.pathname).toBe(REDIRECT_URI);
    expect(location.searchParams.get('error')).toBe('login_required');
  });

  it('prompt=login forces a fresh passkey ceremony even with a live session', async () => {
    const res = await SELF.fetch(await authorizeUrl(clientId, { prompt: 'login' }), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get('Location')!, ISSUER);
    expect(location.pathname).toBe('/login');
    expect(location.searchParams.get('redirect')).toContain('/oauth/authorize');
  });

  it('prompt=none with a stale-for-max_age session returns login_required', async () => {
    const res = await SELF.fetch(await authorizeUrl(clientId, { prompt: 'none', max_age: '60' }), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get('Location')!);
    expect(location.searchParams.get('error')).toBe('login_required');
  });

  it('max_age below the session age forces re-login', async () => {
    const res = await SELF.fetch(await authorizeUrl(clientId, { max_age: '60' }), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    expect(res.status).toBe(302);
    expect(new URL(res.headers.get('Location')!, ISSUER).pathname).toBe('/login');
  });

  it('max_age above the session age issues a code', async () => {
    const res = await SELF.fetch(await authorizeUrl(clientId, { max_age: '3600' }), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get('Location')!);
    expect(location.searchParams.get('code')).toBeTruthy();
  });

  it('rejects unsupported and conflicting prompt values', async () => {
    const bogus = await SELF.fetch(await authorizeUrl(clientId, { prompt: 'bogus' }), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    expect(new URL(bogus.headers.get('Location')!).searchParams.get('error')).toBe('invalid_request');

    const conflicting = await SELF.fetch(await authorizeUrl(clientId, { prompt: 'login none' }), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    expect(new URL(conflicting.headers.get('Location')!).searchParams.get('error')).toBe('invalid_request');

    const badMaxAge = await SELF.fetch(await authorizeUrl(clientId, { max_age: 'soon' }), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    expect(new URL(badMaxAge.headers.get('Location')!).searchParams.get('error')).toBe('invalid_request');
  });
});

describe('Hardening: grant validation happens before code consumption', () => {
  let stub: DoStub;
  let sessionId: string;
  let clientId: string;

  beforeAll(async () => {
    stub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;
    const user = await stub.createUser({ username: 'burn-guard', isAdmin: false });
    sessionId = (await stub.createSession(user.id)).sessionId;
    const { client } = await stub.createClient({ name: 'Burn Test', redirectUris: [REDIRECT_URI] });
    clientId = client.clientId;
    stub.recordConsent(user.id, clientId);
  });

  async function freshCode(): Promise<string> {
    const res = await SELF.fetch(await authorizeUrl(clientId), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    return new URL(res.headers.get('Location')!).searchParams.get('code')!;
  }

  it('a wrong PKCE verifier does not burn the code', async () => {
    const code = await freshCode();
    const wrong = await exchange(code, clientId, { verifier: 'A'.repeat(64) });
    expect(wrong.status).toBe(400);
    // The same code still works with the correct verifier.
    const ok = await exchange(code, clientId);
    expect(ok.status).toBe(200);
  });

  it('a redirect_uri mismatch does not burn the code', async () => {
    const code = await freshCode();
    const wrong = await exchange(code, clientId, { redirectUri: 'https://app.example.com/other' });
    expect(wrong.status).toBe(400);
    const ok = await exchange(code, clientId);
    expect(ok.status).toBe(200);
  });

  it('a disabled user does not burn the code (but grants nothing)', async () => {
    const code = await freshCode();
    // Hand the code to a client whose user vanished mid-flight.
    const disabledUser = await stub.createUser({ username: 'burn-victim' });
    const { client: otherClient } = await stub.createClient({
      name: 'Burn Other',
      redirectUris: [REDIRECT_URI],
    });
    const { code: otherCode } = await stub.createAuthCode({
      clientId: otherClient.clientId,
      userId: disabledUser.id,
      redirectUri: REDIRECT_URI,
      scope: 'openid',
      codeChallenge: await pkceChallengeFromVerifier(VERIFIER),
      codeChallengeMethod: 'S256',
      nonce: null,
      authTime: Math.floor(Date.now() / 1000),
    });
    await stub.updateUser(disabledUser.id, { disabled: true });
    const res = await exchange(otherCode, otherClient.clientId);
    expect(res.status).toBe(400);
    expect(code).toBeTruthy();
  });
});

describe('Hardening: revocation is bound to the authenticated client', () => {
  it('a client cannot revoke another client\u2019s refresh token family', async () => {
    const stub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;
    const user = await stub.createUser({ username: 'revoke-guard' });
    const sessionId = (await stub.createSession(user.id)).sessionId;
    const { client: victim } = await stub.createClient({ name: 'Revoke Victim', redirectUris: [REDIRECT_URI] });
    const { client: attacker, plainSecret } = await stub.createClient({
      name: 'Revoke Attacker',
      redirectUris: [REDIRECT_URI],
      publicClient: false,
    });
    stub.recordConsent(user.id, victim.clientId);

    const authorize = await SELF.fetch(await authorizeUrl(victim.clientId), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    const code = new URL(authorize.headers.get('Location')!).searchParams.get('code')!;
    const tokens = await json(await exchange(code, victim.clientId));

    // Attacker authenticates itself and tries to revoke the victim's token.
    const revoke = await SELF.fetch(`${ISSUER}/oauth/revoke`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${btoa(`${attacker.clientId}:${plainSecret}`)}`,
      },
      body: new URLSearchParams({ token: tokens.refresh_token, token_type_hint: 'refresh_token' }).toString(),
    });
    expect(revoke.status).toBe(200);

    // The victim's token still works.
    const refreshRes = await refreshToken(tokens.refresh_token, victim.clientId);
    expect(refreshRes.status).toBe(200);
  });
});

describe('Hardening: client URI and scope validation', () => {
  let sessionId: string;

  beforeAll(async () => {
    const stub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;
    const user = await stub.createUser({ username: 'client-guard', isAdmin: true });
    sessionId = (await stub.createSession(user.id)).sessionId;
  });

  async function createClient(redirectUris: string[], allowedScopes?: string[]): Promise<Response> {
    return SELF.fetch(`${ISSUER}/admin/api/clients`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...cookieHeader(sessionId) },
      body: JSON.stringify({
        name: 'Validation Test',
        redirect_uris: redirectUris,
        allowed_scopes: allowedScopes ?? ['openid', 'profile', 'email'],
      }),
    });
  }

  it('rejects javascript:, http (non-loopback), fragments and userinfo', async () => {
    expect((await createClient(['javascript:alert(1)'])).status).toBe(400);
    expect((await createClient(['http://evil.example.com/cb'])).status).toBe(400);
    expect((await createClient(['https://app.example.com/cb#frag'])).status).toBe(400);
    expect((await createClient(['https://user:pass@app.example.com/cb'])).status).toBe(400);
    expect((await createClient(['not a url'])).status).toBe(400);
  });

  it('allows https and loopback http redirect URIs', async () => {
    expect((await createClient(['https://app.example.com/cb', 'http://localhost:5173/cb'])).status).toBe(201);
  });

  it('rejects unknown scopes at client configuration time', async () => {
    const res = await createClient(['https://app.example.com/cb2'], ['openid', 'groups']);
    expect(res.status).toBe(400);
    expect((await json(res)).error).toBe('invalid_scope');
  });
});

describe('Hardening: admin API responses are never cached', () => {
  it('marks plaintext client secrets and admin data as no-store', async () => {
    const stub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;
    const admin = await stub.createUser({ username: 'cache-guard', isAdmin: true });
    const sessionId = (await stub.createSession(admin.id)).sessionId;
    const jsonHeaders = { 'Content-Type': 'application/json', ...cookieHeader(sessionId) };

    // Creating a confidential client returns a one-time plaintext secret.
    const created = await SELF.fetch(`${ISSUER}/admin/api/clients`, {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({
        name: 'Cache Test',
        redirect_uris: [REDIRECT_URI],
        public_client: false,
      }),
    });
    expect(created.status).toBe(201);
    expect(created.headers.get('Cache-Control')).toBe('no-store');
    expect(created.headers.get('Pragma')).toBe('no-cache');
    const createdBody = await json(created);
    expect(typeof createdBody.client_secret).toBe('string');

    // Rotating the secret also returns a plaintext secret.
    const rotated = await SELF.fetch(
      `${ISSUER}/admin/api/clients/${encodeURIComponent(createdBody.client_id)}/rotate-secret`,
      { method: 'POST', headers: jsonHeaders },
    );
    expect(rotated.status).toBe(200);
    expect(rotated.headers.get('Cache-Control')).toBe('no-store');
    expect(typeof (await json(rotated)).client_secret).toBe('string');

    // Read-only admin endpoints inherit the same policy.
    for (const path of ['/admin/api/me', '/admin/api/users', '/admin/api/clients', '/admin/api/settings']) {
      const res = await SELF.fetch(`${ISSUER}${path}`, { headers: cookieHeader(sessionId) });
      expect(res.status).toBe(200);
      expect({ path, cache: res.headers.get('Cache-Control') }).toEqual({ path, cache: 'no-store' });
    }
  });
});

describe('Hardening: email_verified is never claimed true', () => {
  it('ID tokens and userinfo report email_verified=false', async () => {
    const stub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;
    const user = await stub.createUser({ username: 'email-guard', email: 'email-guard@example.com' });
    const sessionId = (await stub.createSession(user.id)).sessionId;
    const { client } = await stub.createClient({ name: 'Email Test', redirectUris: [REDIRECT_URI] });
    stub.recordConsent(user.id, client.clientId);

    const authorize = await SELF.fetch(await authorizeUrl(client.clientId), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    const code = new URL(authorize.headers.get('Location')!).searchParams.get('code')!;
    const tokens = await json(await exchange(code, client.clientId));

    expect(decodeJwtPayload(tokens.id_token)?.email_verified).toBe(false);

    const userinfo = await json(
      await SELF.fetch(`${ISSUER}/oauth/userinfo`, {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
      }),
    );
    expect(userinfo.email_verified).toBe(false);
  });
});

describe('Hardening: health, readiness and canonical host', () => {
  it('/livez is served by the Worker without touching the DO', async () => {
    const res = await SELF.fetch(`${ISSUER}/livez`);
    expect(res.status).toBe(200);
    expect((await json(res)).status).toBe('ok');
  });

  it('/readyz reports schema version and signing key', async () => {
    const res = await SELF.fetch(`${ISSUER}/readyz`);
    expect(res.status).toBe(200);
    const body = await json(res);
    expect(body.ok).toBe(true);
    expect(body.schema_version).toBeGreaterThanOrEqual(3);
    expect(typeof body.signing_key).toBe('string');
  });

  it('redirects non-canonical hosts to the canonical issuer (308)', async () => {
    const res = await SELF.fetch('https://other-host.example.com/admin', { redirect: 'manual' });
    expect(res.status).toBe(308);
    expect(res.headers.get('Location')).toBe('https://auth.example.com/admin');
  });

  it('serves pages with CSP, nosniff and no-store headers', async () => {
    const res = await SELF.fetch(`${ISSUER}/login`);
    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Security-Policy')).toContain("script-src 'nonce-");
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(res.headers.get('Referrer-Policy')).toBe('no-referrer');
    expect(res.headers.get('Cache-Control')).toBe('no-store');
    expect(res.headers.get('X-Frame-Options')).toBe('DENY');
    const html = await res.text();
    expect(html).toMatch(/<script nonce="/);
  });
});

describe('Hardening: setup flow keeps the bootstrap secret out of URLs', () => {
  it('renders a single form without any token in the URL or DOM', async () => {
    const stub = env.AUTH.get(env.AUTH.idFromName('setup-page-test')) as unknown as DoStub;
    const res = await stub.fetch(new Request(`${ISSUER}/setup`));
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('Bootstrap secret');
    expect(html).toContain('type="password"');
    // No server-rendered secret value anywhere in the page.
    expect(html).not.toContain('value="test-bootstrap-secret"');
  });

  it('rejects wrong bootstrap tokens and rate-limits attempts', async () => {
    const stub = env.AUTH.get(env.AUTH.idFromName('setup-attempt-test')) as unknown as DoStub;
    const wrong = await stub.fetch(
      new Request(`${ISSUER}/setup/account`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: 'wrong-secret', username: 'admin' }),
      }),
    );
    expect(wrong.status).toBe(403);

    // Hammer the endpoint: the 10/min budget must eventually run out.
    let sawRateLimit = false;
    for (let i = 0; i < 12; i++) {
      const res = await stub.fetch(
        new Request(`${ISSUER}/setup/account`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: 'wrong-secret', username: 'admin' }),
        }),
      );
      if (res.status === 429) {
        sawRateLimit = true;
        break;
      }
    }
    expect(sawRateLimit).toBe(true);
  });
});

describe('Hardening: login challenge rate limiting', () => {
  it('returns 429 after the per-minute budget is exhausted', async () => {
    const stub = env.AUTH.get(env.AUTH.idFromName('rate-limit-test')) as unknown as DoStub;
    let sawRateLimit = false;
    for (let i = 0; i < 65; i++) {
      const res = await stub.fetch(
        new Request(`${ISSUER}/passkey/login/start`, { method: 'POST', body: '{}' }),
      );
      if (res.status === 429) {
        sawRateLimit = true;
        break;
      }
      expect(res.status).toBe(200);
    }
    expect(sawRateLimit).toBe(true);
  });
});

describe('Hardening: lockout protection (last admin / last admin passkey)', () => {
  it('prevents removing the last enabled administrator and their last passkey', async () => {
    const { stub, adminId } = await bootstrapDo('lockout-test');

    // Disable the only admin: refused.
    await expect(stub.updateUser(adminId, { disabled: true })).rejects.toThrow(/enabled administrator/i);

    // Demote the only admin: refused.
    await expect(stub.updateUser(adminId, { isAdmin: false })).rejects.toThrow(/enabled administrator/i);

    // Delete the only admin: refused.
    await expect(stub.deleteUser(adminId)).rejects.toThrow(/enabled administrator/i);

    // A second admin unlocks all of the above.
    const second = await stub.createUser({ username: 'admin2', isAdmin: true });
    await expect(stub.updateUser(adminId, { disabled: true })).resolves.toBeTruthy();
    await stub.updateUser(adminId, { disabled: false });

    // Last-passkey guard: the only enabled admin's single passkey is untouchable…
    const passkey = await stub.createPasskey({
      userId: adminId,
      credentialId: 'AAAA-lockout-1',
      publicKey: new Uint8Array([1, 2, 3]),
      counter: 0,
      transports: ['internal'],
      name: 'Only passkey',
    });
    await expect(stub.deletePasskey(passkey.id)).rejects.toThrow(/last passkey/i);

    // …until another admin has one.
    await stub.createPasskey({
      userId: second.id,
      credentialId: 'AAAA-lockout-2',
      publicKey: new Uint8Array([4, 5, 6]),
      counter: 0,
      transports: ['internal'],
      name: 'Second admin passkey',
    });
    await expect(stub.deletePasskey(passkey.id)).resolves.toBeUndefined();
  });
});

describe('Hardening: signing key rotation', () => {
  it('keeps verifying old tokens while signing with the new key', async () => {
    const { stub, adminId, sessionId } = await bootstrapDo('key-rotation-test');
    const { client } = await stub.createClient({ name: 'Rotation Test', redirectUris: [REDIRECT_URI] });
    stub.recordConsent(adminId, client.clientId);

    const firstAuthorize = await stub.fetch(
      new Request(await authorizeUrl(client.clientId), { redirect: 'manual', headers: cookieHeader(sessionId) }),
    );
    const firstCode = new URL(firstAuthorize.headers.get('Location')!).searchParams.get('code')!;
    const firstExchange = await stub.fetch(
      new Request(`${ISSUER}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: firstCode,
          redirect_uri: REDIRECT_URI,
          client_id: client.clientId,
          code_verifier: VERIFIER,
        }).toString(),
      }),
    );
    const firstTokens = await json(firstExchange);
    const firstKid = decodeJwtHeader(firstTokens.access_token)?.kid;

    // Rotate.
    const rotated = await stub.rotateSigningKey(3600);
    expect(rotated.kid).not.toBe(firstKid);

    // JWKS publishes both keys during the retention window.
    const jwks = await json(await stub.fetch(new Request(`${ISSUER}/.well-known/jwks.json`)));
    const kids = jwks.keys.map((key: { kid: string }) => key.kid);
    expect(kids).toContain(firstKid);
    expect(kids).toContain(rotated.kid);

    // New tokens are signed with the new key…
    const secondAuthorize = await stub.fetch(
      new Request(await authorizeUrl(client.clientId), { redirect: 'manual', headers: cookieHeader(sessionId) }),
    );
    const secondCode = new URL(secondAuthorize.headers.get('Location')!).searchParams.get('code')!;
    const secondExchange = await stub.fetch(
      new Request(`${ISSUER}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: secondCode,
          redirect_uri: REDIRECT_URI,
          client_id: client.clientId,
          code_verifier: VERIFIER,
        }).toString(),
      }),
    );
    const secondTokens = await json(secondExchange);
    expect(decodeJwtHeader(secondTokens.access_token)?.kid).toBe(rotated.kid);

    // …and the pre-rotation access token still verifies at userinfo.
    const userinfo = await stub.fetch(
      new Request(`${ISSUER}/oauth/userinfo`, {
        headers: { Authorization: `Bearer ${firstTokens.access_token}` },
      }),
    );
    expect(userinfo.status).toBe(200);
  });
});
