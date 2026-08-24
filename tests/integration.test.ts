import { env, SELF } from 'cloudflare:test';
import { describe, expect, it, beforeAll } from 'vitest';
import { bytesToBase64Url } from '../src/lib/base64url';
import { pkceChallengeFromVerifier, sha256Bytes } from '../src/lib/hash';
import { decodeJwtHeader, decodeJwtPayload, importPublicJwk, verifyJwt } from '../src/oidc/jwt';
import type { AuthDO } from '../src/do/auth-do';

const ISSUER = 'https://auth.example.com';
const REDIRECT_URI = 'https://app.example.com/callback';
const LOGOUT_URI = 'https://app.example.com/logout';
const SESSION_COOKIE = '__Host-auth';

type DoStub = DurableObjectStub<AuthDO>;

function cookieHeader(sessionId: string): HeadersInit {
  return { Cookie: `${SESSION_COOKIE}=${sessionId}` };
}

async function json(res: Response): Promise<any> {
  return res.json();
}

async function exchangeCode(code: string, clientId: string, verifier: string, secret?: string): Promise<Response> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: REDIRECT_URI,
    client_id: clientId,
    code_verifier: verifier,
  });
  const headers: Record<string, string> = { 'Content-Type': 'application/x-www-form-urlencoded' };
  if (secret) headers['Authorization'] = `Basic ${btoa(`${clientId}:${secret}`)}`;
  return SELF.fetch(`${ISSUER}/oauth/token`, {
    method: 'POST',
    headers,
    body: body.toString(),
  });
}

async function authorize(clientId: string, sessionId: string, scope = 'openid profile email'): Promise<string | null> {
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  const challenge = await pkceChallengeFromVerifier(verifier);
  const url = new URL(`${ISSUER}/oauth/authorize`);
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', REDIRECT_URI);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', scope);
  url.searchParams.set('state', 'state-xyz');
  url.searchParams.set('nonce', 'nonce-xyz');
  url.searchParams.set('code_challenge', challenge);
  url.searchParams.set('code_challenge_method', 'S256');

  const res = await SELF.fetch(url.toString(), { redirect: 'manual', headers: cookieHeader(sessionId) });
  if (res.status !== 302) return null;
  return new URL(res.headers.get('Location')!).searchParams.get('code');
}

async function authorizeWithoutPkce(clientId: string, sessionId: string, scope = 'openid profile email'): Promise<string | null> {
  const url = new URL(`${ISSUER}/oauth/authorize`);
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', REDIRECT_URI);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', scope);
  url.searchParams.set('state', 'state-xyz');
  url.searchParams.set('nonce', 'nonce-xyz');

  const res = await SELF.fetch(url.toString(), { redirect: 'manual', headers: cookieHeader(sessionId) });
  if (res.status !== 302) return null;
  return new URL(res.headers.get('Location')!).searchParams.get('code');
}

async function refresh(refreshToken: string, clientId: string, secret?: string): Promise<Response> {
  const body = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
    client_id: clientId,
  });
  const headers: Record<string, string> = { 'Content-Type': 'application/x-www-form-urlencoded' };
  if (secret) headers['Authorization'] = `Basic ${btoa(`${clientId}:${secret}`)}`;
  return SELF.fetch(`${ISSUER}/oauth/token`, {
    method: 'POST',
    headers,
    body: body.toString(),
  });
}

describe('Pocket ID Lite OIDC flow', () => {
  let stub: DoStub;
  let user: Awaited<ReturnType<AuthDO['createUser']>>;
  let sessionId: string;
  let publicClient: Awaited<ReturnType<AuthDO['createClient']>>;
  let confidentialClient: Awaited<ReturnType<AuthDO['createClient']>>;

  beforeAll(async () => {
    stub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;

    user = await stub.createUser({
      username: 'alice',
      firstName: 'Alice',
      lastName: 'Example',
      email: 'alice@example.com',
      isAdmin: true,
    });
    sessionId = (await stub.createSession(user.id)).sessionId;

    publicClient = await stub.createClient({
      name: 'Public Test App',
      redirectUris: [REDIRECT_URI],
      logoutUris: [LOGOUT_URI],
      allowedScopes: ['openid', 'profile', 'email'],
      publicClient: true,
    });

    confidentialClient = await stub.createClient({
      name: 'Confidential Test App',
      redirectUris: [REDIRECT_URI],
      logoutUris: [LOGOUT_URI],
      allowedScopes: ['openid', 'profile', 'email'],
      publicClient: false,
    });

    // The consent screen has its own test suite; seed consent here so the
    // flow tests keep exercising the grant chain itself.
    await stub.recordConsent(user.id, publicClient.client.clientId);
    await stub.recordConsent(user.id, confidentialClient.client.clientId);
  });

  it('serves OIDC discovery metadata', async () => {
    const res = await SELF.fetch(`${ISSUER}/.well-known/openid-configuration`);
    expect(res.status).toBe(200);
    const metadata = await json(res);
    expect(metadata.issuer).toBe(ISSUER);
    expect(metadata.authorization_endpoint).toBe(`${ISSUER}/oauth/authorize`);
    expect(metadata.token_endpoint).toBe(`${ISSUER}/oauth/token`);
    expect(metadata.jwks_uri).toBe(`${ISSUER}/.well-known/jwks.json`);
    expect(metadata.code_challenge_methods_supported).toContain('S256');
    expect(metadata.id_token_signing_alg_values_supported).toContain('RS256');
    expect(metadata.grant_types_supported).toEqual(expect.arrayContaining(['authorization_code', 'refresh_token']));
    expect(metadata.response_modes_supported).toEqual(['query']);
    expect(metadata.introspection_endpoint_auth_methods_supported).toBeUndefined();
  });

  it('serves a valid RS256 JWKS', async () => {
    const res = await SELF.fetch(`${ISSUER}/.well-known/jwks.json`);
    expect(res.status).toBe(200);
    const jwks = await json(res);
    expect(jwks.keys.length).toBeGreaterThan(0);
    const key = jwks.keys[0];
    expect(key.kty).toBe('RSA');
    expect(key.alg).toBe('RS256');
    expect(key.use).toBe('sig');
    expect(key.e).toBe('AQAB');
    expect(typeof key.n).toBe('string');
  });

  it('redirects unauthenticated users to the login page', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const challenge = await pkceChallengeFromVerifier(verifier);
    const url = new URL(`${ISSUER}/oauth/authorize`);
    url.searchParams.set('client_id', publicClient.client.clientId);
    url.searchParams.set('redirect_uri', REDIRECT_URI);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', 'openid profile email');
    url.searchParams.set('state', 'state-1');
    url.searchParams.set('code_challenge', challenge);
    url.searchParams.set('code_challenge_method', 'S256');

    const res = await SELF.fetch(url.toString(), { redirect: 'manual' });
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get('Location')!);
    expect(location.pathname).toBe('/login');
    expect(location.searchParams.get('redirect')).toContain('/oauth/authorize');
  });

  it('rejects an unregistered redirect_uri', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const challenge = await pkceChallengeFromVerifier(verifier);
    const url = new URL(`${ISSUER}/oauth/authorize`);
    url.searchParams.set('client_id', publicClient.client.clientId);
    url.searchParams.set('redirect_uri', 'https://evil.example.com/callback');
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', 'openid');
    url.searchParams.set('code_challenge', challenge);
    url.searchParams.set('code_challenge_method', 'S256');

    const res = await SELF.fetch(url.toString(), { redirect: 'manual', headers: cookieHeader(sessionId) });
    expect(res.status).toBe(400);
  });

  it('completes authorization code + PKCE + token + userinfo + refresh', async () => {
    const code = await authorize(publicClient.client.clientId, sessionId);
    expect(code).toBeTruthy();

    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const tokenBody = new URLSearchParams({
      grant_type: 'authorization_code',
      code: code!,
      redirect_uri: REDIRECT_URI,
      client_id: publicClient.client.clientId,
      code_verifier: verifier,
    });
    const tokenRes = await SELF.fetch(`${ISSUER}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: tokenBody.toString(),
    });
    expect(tokenRes.status).toBe(200);
    const tokens = await json(tokenRes);
    expect(tokens.token_type).toBe('Bearer');
    expect(typeof tokens.access_token).toBe('string');
    expect(typeof tokens.refresh_token).toBe('string');
    expect(typeof tokens.id_token).toBe('string');
    expect(tokens.scope).toBe('openid profile email');

    // The access token is RFC 9068-shaped: at+jwt typ, array aud (client + issuer), scp.
    const accessHeader = decodeJwtHeader(tokens.access_token);
    expect(accessHeader?.typ).toBe('at+jwt');
    const accessPayload = decodeJwtPayload(tokens.access_token);
    expect(accessPayload?.aud).toEqual([publicClient.client.clientId, ISSUER]);
    expect(accessPayload?.scp).toEqual(['openid', 'profile', 'email']);
    expect(accessPayload?.scope).toBe('openid profile email');

    // 3. Verify the ID token cryptographically
    const jwksRes = await SELF.fetch(`${ISSUER}/.well-known/jwks.json`);
    const jwks = await json(jwksRes);
    const header = decodeJwtHeader(tokens.id_token);
    expect(header).not.toBeNull();
    const jwk = jwks.keys.find((key: { kid: string }) => key.kid === header!.kid);
    expect(jwk).toBeTruthy();
    const publicKey = await importPublicJwk({ kty: jwk.kty, n: jwk.n, e: jwk.e } as JsonWebKey);
    const verified = await verifyJwt(tokens.id_token, publicKey, {
      issuer: ISSUER,
      audience: publicClient.client.clientId,
    });
    expect(verified.payload.sub).toBe(user.id);
    expect(verified.payload.nonce).toBe('nonce-xyz');
    expect(verified.payload.email).toBe('alice@example.com');
    expect(verified.payload.preferred_username).toBe('alice');
    expect(verified.payload.name).toBe('Alice Example');
    expect(typeof verified.payload.jti).toBe('string');
    expect(verified.payload.amr).toEqual(['phr']);
    const expectedAtHash = bytesToBase64Url((await sha256Bytes(tokens.access_token)).slice(0, 16));
    expect(verified.payload.at_hash).toBe(expectedAtHash);
    expect(typeof verified.payload.auth_time).toBe('number');
    const originalAuthTime = verified.payload.auth_time as number;
    expect(accessPayload?.auth_time).toBe(originalAuthTime);

    // 4. UserInfo with the access token
    const userinfoRes = await SELF.fetch(`${ISSUER}/oauth/userinfo`, {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    expect(userinfoRes.status).toBe(200);
    const userinfo = await json(userinfoRes);
    expect(userinfo.sub).toBe(user.id);
    expect(userinfo.email).toBe('alice@example.com');
    expect(userinfo.preferred_username).toBe('alice');

    // 5. Refresh token rotation preserves auth_time (no "washing" on refresh)
    const refreshBody = new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: tokens.refresh_token,
      client_id: publicClient.client.clientId,
    });
    const refreshRes = await SELF.fetch(`${ISSUER}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: refreshBody.toString(),
    });
    expect(refreshRes.status).toBe(200);
    const refreshed = await json(refreshRes);
    expect(typeof refreshed.access_token).toBe('string');
    expect(typeof refreshed.refresh_token).toBe('string');
    expect(refreshed.refresh_token).not.toBe(tokens.refresh_token);
    expect(decodeJwtPayload(refreshed.access_token)?.auth_time).toBe(originalAuthTime);

    // 6. The old refresh token must now be dead (replay protection)…
    const replayRes = await SELF.fetch(`${ISSUER}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: refreshBody.toString(),
    });
    expect(replayRes.status).toBe(400);
    expect((await json(replayRes)).error).toBe('invalid_grant');

    // …and the replay revokes the whole token family, so the rotated token dies too.
    const familyRes = await SELF.fetch(`${ISSUER}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: refreshed.refresh_token,
        client_id: publicClient.client.clientId,
      }).toString(),
    });
    expect(familyRes.status).toBe(400);
    expect((await json(familyRes)).error).toBe('invalid_grant');

    // 7. The authorization code must be single-use
    const replayCodeRes = await SELF.fetch(`${ISSUER}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: tokenBody.toString(),
    });
    expect(replayCodeRes.status).toBe(400);
    expect((await json(replayCodeRes)).error).toBe('invalid_grant');
  });

  it('keeps rotating refresh tokens alive across successive (non-replayed) refreshes', async () => {
    const code = await authorize(publicClient.client.clientId, sessionId);
    expect(code).toBeTruthy();
    const tokens = await json(await exchangeCode(code!, publicClient.client.clientId, 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'));

    const second = await json(await refresh(tokens.refresh_token, publicClient.client.clientId));
    expect(second.access_token).toBeTruthy();
    const third = await json(await refresh(second.refresh_token, publicClient.client.clientId));
    expect(third.access_token).toBeTruthy();
  });

  it('rejects a wrong PKCE verifier', async () => {
    const code = await authorize(publicClient.client.clientId, sessionId, 'openid');
    expect(code).toBeTruthy();

    const tokenRes = await SELF.fetch(`${ISSUER}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code!,
        redirect_uri: REDIRECT_URI,
        client_id: publicClient.client.clientId,
        code_verifier: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      }).toString(),
    });
    expect(tokenRes.status).toBe(400);
    expect((await json(tokenRes)).error).toBe('invalid_grant');
  });

  it('allows confidential clients to skip PKCE (Cloudflare Access compatibility)', async () => {
    const code = await authorizeWithoutPkce(confidentialClient.client.clientId, sessionId);
    expect(code).toBeTruthy();

    const tokenRes = await SELF.fetch(`${ISSUER}/oauth/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${btoa(`${confidentialClient.client.clientId}:${confidentialClient.plainSecret}`)}`,
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code!,
        redirect_uri: REDIRECT_URI,
        client_id: confidentialClient.client.clientId,
      }).toString(),
    });
    expect(tokenRes.status).toBe(200);
    expect((await json(tokenRes)).access_token).toBeTruthy();
  });

  it('still requires PKCE for public clients', async () => {
    const url = new URL(`${ISSUER}/oauth/authorize`);
    url.searchParams.set('client_id', publicClient.client.clientId);
    url.searchParams.set('redirect_uri', REDIRECT_URI);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', 'openid');
    url.searchParams.set('state', 'state-pkce-required');

    const res = await SELF.fetch(url.toString(), { redirect: 'manual', headers: cookieHeader(sessionId) });
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get('Location')!);
    expect(location.searchParams.get('error')).toBe('invalid_request');
    expect(location.searchParams.get('error_description')).toBe('PKCE S256 code_challenge is required');
  });

  it('rejects confidential clients with a wrong secret', async () => {
    const code = await authorize(confidentialClient.client.clientId, sessionId, 'openid');
    expect(code).toBeTruthy();

    const badBasic = btoa(`${confidentialClient.client.clientId}:wrong-secret`);
    const tokenRes = await SELF.fetch(`${ISSUER}/oauth/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${badBasic}`,
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code!,
        redirect_uri: REDIRECT_URI,
        code_verifier: 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
      }).toString(),
    });
    expect(tokenRes.status).toBe(401);
    expect((await json(tokenRes)).error).toBe('invalid_client');

    // With the right secret the same code still works (proves the rejection
    // above did not consume the code).
    const goodRes = await exchangeCode(code!, confidentialClient.client.clientId, 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk', confidentialClient.plainSecret!);
    expect(goodRes.status).toBe(200);
  });

  it('drops unknown scopes instead of hard-failing (IgnoreUnknownScopes behavior)', async () => {
    // Grafana/Outline/Headscale style: unknown `groups` is silently dropped.
    const code = await authorize(publicClient.client.clientId, sessionId, 'openid profile email groups');
    expect(code).toBeTruthy();
    const tokens = await json(await exchangeCode(code!, publicClient.client.clientId, 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'));
    expect(tokens.scope).toBe('openid profile email');

    // But a request with no known scopes at all is still rejected.
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const challenge = await pkceChallengeFromVerifier(verifier);
    const url = new URL(`${ISSUER}/oauth/authorize`);
    url.searchParams.set('client_id', publicClient.client.clientId);
    url.searchParams.set('redirect_uri', REDIRECT_URI);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', 'groups');
    url.searchParams.set('code_challenge', challenge);
    url.searchParams.set('code_challenge_method', 'S256');
    const res = await SELF.fetch(url.toString(), { redirect: 'manual', headers: cookieHeader(sessionId) });
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get('Location')!);
    expect(location.searchParams.get('error')).toBe('invalid_scope');
  });

  it('preserves the real passkey auth_time across the grant chain', async () => {
    const authTime = Math.floor(Date.now() / 1000) - 600; // a login ten minutes ago
    const { sessionId: loginSessionId } = await stub.createSession(user.id, authTime);

    const code = await authorize(publicClient.client.clientId, loginSessionId);
    expect(code).toBeTruthy();
    const tokens = await json(await exchangeCode(code!, publicClient.client.clientId, 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'));

    expect(decodeJwtPayload(tokens.access_token)?.auth_time).toBe(authTime);
    expect(decodeJwtPayload(tokens.id_token)?.auth_time).toBe(authTime);

    const refreshed = await json(await refresh(tokens.refresh_token, publicClient.client.clientId));
    expect(decodeJwtPayload(refreshed.access_token)?.auth_time).toBe(authTime);
    expect(decodeJwtPayload(refreshed.id_token)?.auth_time).toBe(authTime);
  });

  it('rejects expired authorization codes', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const challenge = await pkceChallengeFromVerifier(verifier);
    const { code } = await stub.createAuthCode({
      clientId: publicClient.client.clientId,
      userId: user.id,
      redirectUri: REDIRECT_URI,
      scope: 'openid',
      codeChallenge: challenge,
      codeChallengeMethod: 'S256',
      nonce: null,
      authTime: Math.floor(Date.now() / 1000),
      ttlSeconds: -1, // already expired
    });

    const res = await exchangeCode(code, publicClient.client.clientId, verifier);
    expect(res.status).toBe(400);
    expect((await json(res)).error).toBe('invalid_grant');
  });

  it('rejects expired sessions', async () => {
    const { sessionId: expiredSessionId } = await stub.createSession(user.id, undefined, -1);

    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const challenge = await pkceChallengeFromVerifier(verifier);
    const url = new URL(`${ISSUER}/oauth/authorize`);
    url.searchParams.set('client_id', publicClient.client.clientId);
    url.searchParams.set('redirect_uri', REDIRECT_URI);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', 'openid');
    url.searchParams.set('code_challenge', challenge);
    url.searchParams.set('code_challenge_method', 'S256');

    const res = await SELF.fetch(url.toString(), { redirect: 'manual', headers: cookieHeader(expiredSessionId) });
    expect(res.status).toBe(302);
    expect(new URL(res.headers.get('Location')!).pathname).toBe('/login');
  });

  it('validates post_logout_redirect_uri against the client logout_uris whitelist', async () => {
    // Fresh session + tokens so the shared test session survives.
    const { sessionId: logoutSessionId } = await stub.createSession(user.id);
    const code = await authorize(publicClient.client.clientId, logoutSessionId);
    expect(code).toBeTruthy();
    const tokens = await json(await exchangeCode(code!, publicClient.client.clientId, 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'));

    // No id_token_hint → no silent logout; a confirmation page is rendered.
    const noHint = await SELF.fetch(`${ISSUER}/oauth/logout?post_logout_redirect_uri=${encodeURIComponent(LOGOUT_URI)}`, {
      redirect: 'manual',
      headers: cookieHeader(logoutSessionId),
    });
    expect(noHint.status).toBe(200);
    expect(await noHint.text()).toContain('Log out');

    // Valid hint + registered URI → honored.
    const valid = await SELF.fetch(
      `${ISSUER}/oauth/logout?post_logout_redirect_uri=${encodeURIComponent(LOGOUT_URI)}&id_token_hint=${encodeURIComponent(tokens.id_token)}`,
      { redirect: 'manual', headers: cookieHeader(logoutSessionId) },
    );
    expect(valid.status).toBe(302);
    expect(new URL(valid.headers.get('Location')!).toString()).toBe(LOGOUT_URI);

    // RP-Initiated Logout §3: `state` is echoed back on the RP redirect.
    const withState = await SELF.fetch(
      `${ISSUER}/oauth/logout?post_logout_redirect_uri=${encodeURIComponent(LOGOUT_URI)}&id_token_hint=${encodeURIComponent(tokens.id_token)}&state=xyz-123`,
      { redirect: 'manual', headers: cookieHeader(logoutSessionId) },
    );
    expect(withState.status).toBe(302);
    expect(new URL(withState.headers.get('Location')!).toString()).toBe(`${LOGOUT_URI}?state=xyz-123`);

    // Valid hint + unregistered URI → confirmation page, redirect ignored.
    const unregistered = await SELF.fetch(
      `${ISSUER}/oauth/logout?post_logout_redirect_uri=${encodeURIComponent('https://evil.example.com/')}&id_token_hint=${encodeURIComponent(tokens.id_token)}`,
      { redirect: 'manual', headers: cookieHeader(logoutSessionId) },
    );
    expect(unregistered.status).toBe(200);
    expect(await unregistered.text()).toContain('Log out');

    // Malformed hint → confirmation page, redirect ignored.
    const forged = await SELF.fetch(
      `${ISSUER}/oauth/logout?post_logout_redirect_uri=${encodeURIComponent(LOGOUT_URI)}&id_token_hint=not-a-jwt`,
      { redirect: 'manual', headers: cookieHeader(logoutSessionId) },
    );
    expect(forged.status).toBe(200);
    expect(await forged.text()).toContain('Log out');
  });

  it('requires client authentication on the revocation endpoint', async () => {
    // No client credentials → 401.
    const anon = await SELF.fetch(`${ISSUER}/oauth/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: 'whatever' }).toString(),
    });
    expect(anon.status).toBe(401);
    expect((await json(anon)).error).toBe('invalid_client');

    // Wrong secret for a confidential client → 401.
    const wrongSecret = await SELF.fetch(`${ISSUER}/oauth/revoke`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${btoa(`${confidentialClient.client.clientId}:wrong`)}`,
      },
      body: new URLSearchParams({ token: 'whatever' }).toString(),
    });
    expect(wrongSecret.status).toBe(401);
    expect((await json(wrongSecret)).error).toBe('invalid_client');

    // Correct credentials → 200 even for an unknown token (RFC 7009).
    const good = await SELF.fetch(`${ISSUER}/oauth/revoke`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${btoa(`${confidentialClient.client.clientId}:${confidentialClient.plainSecret}`)}`,
      },
      body: new URLSearchParams({ token: 'whatever', token_type_hint: 'refresh_token' }).toString(),
    });
    expect(good.status).toBe(200);

    // And revoking a real token kills its family.
    const code = await authorize(confidentialClient.client.clientId, sessionId, 'openid');
    expect(code).toBeTruthy();
    const tokens = await json(await exchangeCode(code!, confidentialClient.client.clientId, 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk', confidentialClient.plainSecret!));
    const revokeRes = await SELF.fetch(`${ISSUER}/oauth/revoke`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${btoa(`${confidentialClient.client.clientId}:${confidentialClient.plainSecret}`)}`,
      },
      body: new URLSearchParams({ token: tokens.refresh_token, token_type_hint: 'refresh_token' }).toString(),
    });
    expect(revokeRes.status).toBe(200);
    const refreshRes = await refresh(tokens.refresh_token, confidentialClient.client.clientId, confidentialClient.plainSecret!);
    expect(refreshRes.status).toBe(400);
    expect((await json(refreshRes)).error).toBe('invalid_grant');
  });

  it('userinfo rejects missing, malformed, forged and non-openid tokens', async () => {
    const missing = await SELF.fetch(`${ISSUER}/oauth/userinfo`);
    expect(missing.status).toBe(401);

    const garbage = await SELF.fetch(`${ISSUER}/oauth/userinfo`, {
      headers: { Authorization: 'Bearer not-a-jwt' },
    });
    expect(garbage.status).toBe(401);

    // An ID token must not be usable as an access token.
    const code = await authorize(publicClient.client.clientId, sessionId, 'openid');
    expect(code).toBeTruthy();
    const tokens = await json(await exchangeCode(code!, publicClient.client.clientId, 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'));
    const idTokenAsBearer = await SELF.fetch(`${ISSUER}/oauth/userinfo`, {
      headers: { Authorization: `Bearer ${tokens.id_token}` },
    });
    expect(idTokenAsBearer.status).toBe(401);

    // An access token without the openid scope → 403 insufficient_scope.
    const profileCode = await authorize(publicClient.client.clientId, sessionId, 'profile');
    expect(profileCode).toBeTruthy();
    const profileTokens = await json(await exchangeCode(profileCode!, publicClient.client.clientId, 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'));
    const noOpenid = await SELF.fetch(`${ISSUER}/oauth/userinfo`, {
      headers: { Authorization: `Bearer ${profileTokens.access_token}` },
    });
    expect(noOpenid.status).toBe(403);
    expect(noOpenid.headers.get('WWW-Authenticate')).toContain('insufficient_scope');
  });

  it('enforces the upstream username rules (1-50 chars, alphanumeric at both ends)', async () => {
    const create = async (username: string) =>
      SELF.fetch(`${ISSUER}/admin/api/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: `${SESSION_COOKIE}=${sessionId}` },
        body: JSON.stringify({ username }),
      });

    for (const bad of ['_leading-underscore', 'trailing.', 'a'.repeat(51)]) {
      const res = await create(bad);
      expect(res.status).toBe(400);
      expect((await json(res)).error).toBe('invalid_username');
    }

    const ok = await create('grace.hopper-3@example');
    expect(ok.status).toBe(201);
    expect(((await json(ok)) as { username: string }).username).toBe('grace.hopper-3@example');
  });

  it('protects the admin panel and serves it to admins', async () => {
    const anon = await SELF.fetch(`${ISSUER}/admin`, { redirect: 'manual' });
    expect(anon.status).toBe(302);

    const admin = await SELF.fetch(`${ISSUER}/admin`, { headers: cookieHeader(sessionId) });
    expect(admin.status).toBe(200);
    expect(await admin.text()).toContain('Users');

    // The SPA route must not shadow the JSON API routes.
    const me = await SELF.fetch(`${ISSUER}/admin/api/me`, { headers: cookieHeader(sessionId) });
    expect(me.status).toBe(200);
    expect(((await me.json()) as { username: string }).username).toBe('alice');

    const users = await SELF.fetch(`${ISSUER}/admin/api/users`, { headers: cookieHeader(sessionId) });
    expect(users.status).toBe(200);
    expect(Array.isArray(await users.json())).toBe(true);
  });

  it('supports bootstrap setup flow', async () => {
    // This DO already has a user, so setup must refuse to run again.
    const res = await SELF.fetch(`${ISSUER}/setup?token=test-bootstrap-secret`, { redirect: 'manual' });
    expect(res.status).toBe(302);
    expect(new URL(res.headers.get('Location')!, ISSUER).pathname).toBe('/login');
  });

  it('makes bootstrap admin creation atomic with the setup_guard', async () => {
    const freshStub = env.AUTH.get(env.AUTH.idFromName('setup-guard-test')) as unknown as DoStub;
    const body = JSON.stringify({ token: 'test-bootstrap-secret', username: 'admin', first_name: 'Ada', email: 'ada@example.com' });

    const first = await freshStub.fetch(
      new Request(`${ISSUER}/setup/account`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body }),
    );
    expect(first.status).toBe(201);

    // A second attempt — even with the valid bootstrap secret — must lose the race.
    const second = await freshStub.fetch(
      new Request(`${ISSUER}/setup/account`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body }),
    );
    expect(second.status).toBe(409);
    expect((await json(second)).error).toBe('setup_already_completed');

    const setupPage = await freshStub.fetch(new Request(`${ISSUER}/setup`, { redirect: 'manual' }));
    expect(setupPage.status).toBe(302);
    expect(new URL(setupPage.headers.get('Location')!, ISSUER).pathname).toBe('/login');
  });
});

describe('Consent screen (pocket-id interaction logic)', () => {
  let stub: DoStub;
  let userId: string;
  let sessionId: string;
  let client: Awaited<ReturnType<AuthDO['createClient']>>['client'];
  const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

  beforeAll(async () => {
    // Must be the default DO name: SELF.fetch routes to idFromName('main').
    stub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;
    const user = await stub.createUser({
      username: 'consent-user',
      firstName: 'Con',
      lastName: 'Sent',
      email: 'consent@example.com',
    });
    userId = user.id;
    sessionId = (await stub.createSession(userId)).sessionId;
    client = (
      await stub.createClient({
        name: 'Consent Test App',
        redirectUris: [REDIRECT_URI],
        allowedScopes: ['openid', 'profile', 'email'],
        publicClient: true,
      })
    ).client;
  });

  async function authorizeUrl(extra: Record<string, string> = {}): Promise<string> {
    const url = new URL(`${ISSUER}/oauth/authorize`);
    url.searchParams.set('client_id', client.clientId);
    url.searchParams.set('redirect_uri', REDIRECT_URI);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', 'openid profile email');
    url.searchParams.set('state', 'state-consent');
    url.searchParams.set('code_challenge', await pkceChallengeFromVerifier(VERIFIER));
    url.searchParams.set('code_challenge_method', 'S256');
    for (const [key, value] of Object.entries(extra)) url.searchParams.set(key, value);
    return url.toString();
  }

  function decide(url: string, decision: string, withSession = true): Promise<Response> {
    const query = new URL(url).search;
    return SELF.fetch(`${ISSUER}/oauth/authorize${query}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(withSession ? cookieHeader(sessionId) : {}),
      },
      body: JSON.stringify({ decision }),
    });
  }

  it('renders the consent page on first authorization', async () => {
    const res = await SELF.fetch(await authorizeUrl(), { redirect: 'manual', headers: cookieHeader(sessionId) });
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('Sign in to Consent Test App');
    expect(html).toContain('wants to access the following information');
    expect(html).toContain('View your email address');
    expect(html).toContain('View your profile information');
    // The signed-in account card shows the display name and email.
    expect(html).toContain('Con Sent');
    expect(html).toContain('consent@example.com');
    expect(html).toContain('Use a different account');
    expect(html).toContain('force=1');
    expect(res.headers.get('Content-Security-Policy')).toContain("script-src 'nonce-");
  });

  it('approving issues a working code, remembers consent, and skips the page next time', async () => {
    const url = await authorizeUrl();
    const res = await decide(url, 'approve');
    expect(res.status).toBe(200);
    const { redirect } = await json(res);
    const location = new URL(redirect);
    expect(location.origin + location.pathname).toBe(REDIRECT_URI);
    expect(location.searchParams.get('state')).toBe('state-consent');
    const code = location.searchParams.get('code');
    expect(code).toBeTruthy();

    const tokens = await json(await exchangeCode(code!, client.clientId, VERIFIER));
    expect(tokens.access_token).toBeTruthy();
    expect(tokens.scope).toBe('openid profile email');

    // Consent is remembered for this user×client pair: straight to a code.
    const again = await SELF.fetch(url, { redirect: 'manual', headers: cookieHeader(sessionId) });
    expect(again.status).toBe(302);
    const againLocation = new URL(again.headers.get('Location')!);
    expect(againLocation.searchParams.get('code')).toBeTruthy();
  });

  it('prompt=consent forces the screen even after previous consent', async () => {
    const res = await SELF.fetch(await authorizeUrl({ prompt: 'consent' }), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    expect(res.status).toBe(200);
    expect(await res.text()).toContain('Sign in to Consent Test App');
  });

  it('denying redirects back with access_denied', async () => {
    const res = await decide(await authorizeUrl({ prompt: 'consent' }), 'deny');
    expect(res.status).toBe(200);
    const { redirect } = await json(res);
    const location = new URL(redirect);
    expect(location.searchParams.get('error')).toBe('access_denied');
    expect(location.searchParams.get('state')).toBe('state-consent');
  });

  it('prompt=none without prior consent returns consent_required', async () => {
    const { client: freshClient } = await stub.createClient({
      name: 'No Consent App',
      redirectUris: [REDIRECT_URI],
      publicClient: true,
    });
    const res = await SELF.fetch(await authorizeUrl({ prompt: 'none', client_id: freshClient.clientId }), {
      redirect: 'manual',
      headers: cookieHeader(sessionId),
    });
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get('Location')!);
    expect(location.searchParams.get('error')).toBe('consent_required');
  });

  it('rejects consent decisions without a session', async () => {
    const res = await decide(await authorizeUrl(), 'approve', false);
    expect(res.status).toBe(401);
    expect((await json(res)).error).toBe('not_signed_in');
  });

  it('rejects unknown decisions', async () => {
    const res = await decide(await authorizeUrl(), 'maybe');
    expect(res.status).toBe(400);
  });

  it('login?force=1 renders the login page for a signed-in user', async () => {
    const res = await SELF.fetch(`${ISSUER}/login?force=1&redirect=/admin`, { headers: cookieHeader(sessionId) });
    expect(res.status).toBe(200);
    expect(await res.text()).toContain('Authenticate');
  });
});

describe('Self-service account (non-admin)', () => {
  let doStub: DoStub;
  let bob: Awaited<ReturnType<AuthDO['createUser']>>;
  let bobSession: string;

  beforeAll(async () => {
    doStub = env.AUTH.get(env.AUTH.idFromName('main')) as unknown as DoStub;
    bob = await doStub.createUser({ username: 'bob-self', firstName: 'Bob', isAdmin: false });
    bobSession = (await doStub.createSession(bob.id)).sessionId;
  });
  function authHeaders(sessionId: string, extra: Record<string, string> = {}): HeadersInit {
    return { Cookie: `${SESSION_COOKIE}=${sessionId}`, ...extra };
  }

  it('routes non-admins to /settings after login', async () => {
    const res = await SELF.fetch(`${ISSUER}/`, { redirect: 'manual', headers: authHeaders(bobSession) });
    expect(res.status).toBe(302);
    expect(res.headers.get('Location')).toBe('/settings');
  });

  it('redirects non-admins away from /admin to /settings', async () => {
    const res = await SELF.fetch(`${ISSUER}/admin`, { redirect: 'manual', headers: authHeaders(bobSession) });
    expect(res.status).toBe(302);
    expect(res.headers.get('Location')).toBe('/settings');
  });

  it('serves the settings page to the signed-in user', async () => {
    const res = await SELF.fetch(`${ISSUER}/settings`, { headers: authHeaders(bobSession) });
    expect(res.status).toBe(200);
    expect(await res.text()).toContain('Account');
  });

  it('rejects unauthenticated /api/me', async () => {
    const res = await SELF.fetch(`${ISSUER}/api/me`);
    expect(res.status).toBe(401);
  });

  it('returns the signed-in user via /api/me', async () => {
    const res = await SELF.fetch(`${ISSUER}/api/me`, { headers: authHeaders(bobSession) });
    expect(res.status).toBe(200);
    expect((await json(res)).username).toBe('bob-self');
  });

  it('lets a user update their own profile', async () => {
    const res = await SELF.fetch(`${ISSUER}/api/me`, {
      method: 'PATCH',
      headers: authHeaders(bobSession, { 'Content-Type': 'application/json', Origin: ISSUER }),
      body: JSON.stringify({ display_name: 'Bobby', last_name: 'Self' }),
    });
    expect(res.status).toBe(200);
    const body = await json(res);
    expect(body.display_name).toBe('Bobby');
    expect(body.last_name).toBe('Self');
  });

  it('lists the user own passkeys', async () => {
    const res = await SELF.fetch(`${ISSUER}/api/me/passkeys`, { headers: authHeaders(bobSession) });
    expect(res.status).toBe(200);
    expect(Array.isArray(await json(res))).toBe(true);
  });

  it('forbids a user from revoking another user passkey', async () => {
    // A passkey owned by a different user, not bob.
    const other = await doStub.createUser({ username: 'carol-self', isAdmin: false });
    const pk = await doStub.createPasskey({
      userId: other.id,
      credentialId: `cred-self-${Date.now()}`,
      publicKey: new Uint8Array([1, 2, 3, 4]),
      counter: 0,
      transports: [],
      name: 'carol-test',
    });
    const res = await SELF.fetch(`${ISSUER}/api/me/passkeys/${encodeURIComponent(pk.id)}`, {
      method: 'DELETE',
      headers: authHeaders(bobSession, { Origin: ISSUER }),
    });
    expect(res.status).toBe(403);
  });
});
