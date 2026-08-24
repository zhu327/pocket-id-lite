import type { Context } from 'hono';
import { parseSessionCookie, clearSessionCookie } from '../auth/session';
import { idTokenClaims } from '../auth/claims';
import { ApiError, type ClientRecord, type UserRecord } from '../types';
import { decodeJwtHeader, decodeJwtPayload, newJwtId, signJwt, verifyJwt, type JwtClaims } from '../oidc/jwt';
import { assertValidPkce, isValidCodeChallenge } from '../oidc/pkce';
import { bytesToBase64Url } from '../lib/base64url';
import { sha256Bytes } from '../lib/hash';
import { renderConsentPage } from '../ui/consent';
import { renderLogoutPage } from '../ui/logout';
import { escapeHtml } from '../ui/render';
import { assertSameOrigin, newCspNonce, pageHeaders, parseJsonBody } from './helpers';
import type { AuthApp, AuthVariables } from './index';

type Ctx = Context<AuthVariables>;

const ALLOWED_SCOPES = new Set(['openid', 'profile', 'email']);

const MAX_TOKEN_BODY_BYTES = 64 * 1024;

interface BasicCredentials {
  clientId: string;
  secret: string;
}

function parseBasicAuth(c: Ctx): BasicCredentials | null {
  const header = c.req.header('Authorization') ?? '';
  if (!header.toLowerCase().startsWith('basic ')) return null;
  try {
    const decoded = atob(header.slice(6).trim());
    const separator = decoded.indexOf(':');
    if (separator < 0) return null;
    return { clientId: decoded.slice(0, separator), secret: decoded.slice(separator + 1) };
  } catch {
    return null;
  }
}

async function readTokenParams(c: Ctx): Promise<Record<string, string>> {
  const declaredLength = Number(c.req.header('Content-Length') ?? '0');
  if (Number.isFinite(declaredLength) && declaredLength > MAX_TOKEN_BODY_BYTES) {
    throw new ApiError(413, 'payload_too_large', 'Request body is too large');
  }
  // Decode via arrayBuffer: .text() on non-text Content-Types triggers a
  // runtime warning under workerd.
  const buffer = await c.req.arrayBuffer();
  if (buffer.byteLength > MAX_TOKEN_BODY_BYTES) {
    throw new ApiError(413, 'payload_too_large', 'Request body is too large');
  }
  const text = new TextDecoder().decode(buffer);
  const contentType = c.req.header('Content-Type') ?? '';
  if (contentType.includes('application/json')) {
    let json: Record<string, unknown> = {};
    try {
      const parsed = JSON.parse(text) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        json = parsed as Record<string, unknown>;
      }
    } catch {
      json = {};
    }
    const out: Record<string, string> = {};
    for (const [key, value] of Object.entries(json)) {
      if (typeof value === 'string') out[key] = value;
    }
    return out;
  }
  const form = new URLSearchParams(text);
  const out: Record<string, string> = {};
  for (const [key, value] of form.entries()) {
    out[key] = value;
  }
  return out;
}

function oidcError(c: Ctx, redirectUri: string | undefined, state: unknown, error: string, description: string): Response {
  if (redirectUri) {
    return c.redirect(authorizationErrorRedirect(redirectUri, state, error, description));
  }
  // No trustworthy redirect_uri yet: render a minimal error page. Values are
  // escaped (defence in depth) and served under the strict page CSP.
  const nonce = newCspNonce();
  return c.html(
    `<!doctype html><title>OIDC error</title><h1>${escapeHtml(error)}</h1><p>${escapeHtml(description)}</p>`,
    400,
    pageHeaders(nonce),
  );
}

/**
 * RP-Initiated Logout §3: when the RP included `state` in the logout
 * request, it must be echoed back on the redirect to its registered
 * post_logout_redirect_uri. The URI comes from client config, so parsing
 * failures fall back to the raw (still registered) value.
 */
function logoutRedirectUrl(redirectUri: string, state: unknown): string {
  if (typeof state !== 'string' || !state) return redirectUri;
  try {
    const url = new URL(redirectUri);
    url.searchParams.set('state', state);
    return url.toString();
  } catch {
    return redirectUri;
  }
}

function authorizationErrorRedirect(redirectUri: string, state: unknown, error: string, description: string): string {
  const url = new URL(redirectUri);
  url.searchParams.set('error', error);
  url.searchParams.set('error_description', description);
  if (typeof state === 'string') url.searchParams.set('state', state);
  return url.toString();
}

/**
 * Mirrors upstream fosite's `IgnoreUnknownScopes: true`: unknown scopes are
 * silently dropped and the request succeeds as long as at least one requested
 * scope survives the intersection. Real clients commonly send
 * `openid profile email groups` (Grafana/Outline/Headscale), which must not
 * hard-fail with `invalid_scope`.
 */
function validateScope(scope: unknown, client: ClientRecord): string {
  const raw = typeof scope === 'string' && scope.trim() ? scope.trim() : 'openid';
  const requested = raw.split(/\s+/).filter(Boolean);
  if (requested.length === 0) throw new ApiError(400, 'invalid_scope');
  const granted = requested.filter((item) => ALLOWED_SCOPES.has(item) && client.allowedScopes.includes(item));
  if (granted.length === 0) {
    throw new ApiError(400, 'invalid_scope', 'None of the requested scopes are supported for this client');
  }
  return granted.join(' ');
}

/** `at_hash`: base64url of the left half (first 16 bytes) of SHA-256(access token). */
async function accessTokenHash(accessToken: string): Promise<string> {
  const digest = await sha256Bytes(accessToken);
  return bytesToBase64Url(digest.slice(0, 16));
}

/**
 * Signs the access (RFC 9068 `at+jwt`) and ID tokens. Refresh tokens are NOT
 * created here: their creation is transactionally coupled to consuming the
 * authorization code or rotating the previous refresh token, so a failure in
 * between can never lose or duplicate a grant.
 */
async function signTokens(
  c: Ctx,
  client: ClientRecord,
  user: UserRecord,
  scope: string,
  nonce: string | null,
  authTime: number,
): Promise<{ accessToken: string; idToken: string | null; expiresIn: number }> {
  const authDO = c.get('do');
  const pair = await authDO.getOrCreateSigningKeyPair();
  const now = Math.floor(Date.now() / 1000);
  const issuer = authDO.issuer(c.req.raw);
  const accessTtl = authDO.ttlSeconds('ACCESS_TOKEN_TTL_SECONDS', 900);
  const idTtl = authDO.ttlSeconds('ID_TOKEN_TTL_SECONDS', 3600);

  // RFC 9068-style access token: `at+jwt` typ, array `aud` containing both the
  // client and the issuer, and a `scp` claim.
  const accessPayload: JwtClaims = {
    iss: issuer,
    sub: user.id,
    aud: [client.clientId, issuer],
    exp: now + accessTtl,
    iat: now,
    jti: newJwtId(),
    client_id: client.clientId,
    scope,
    scp: scope.split(' '),
    auth_time: authTime,
  };
  const accessToken = await signJwt(
    { alg: 'RS256', kid: pair.kid, typ: 'at+jwt' },
    accessPayload,
    pair.privateKey,
  );

  let idToken: string | null = null;
  if (scope.split(' ').includes('openid')) {
    const idPayload: JwtClaims = {
      iss: issuer,
      sub: user.id,
      aud: client.clientId,
      exp: now + idTtl,
      iat: now,
      jti: newJwtId(),
      amr: ['phr'],
      at_hash: await accessTokenHash(accessToken),
      auth_time: authTime,
      ...(nonce ? { nonce } : {}),
      ...idTokenClaims(user, scope),
    };
    idToken = await signJwt({ alg: 'RS256', kid: pair.kid, typ: 'JWT' }, idPayload, pair.privateKey);
  }

  return { accessToken, idToken, expiresIn: accessTtl };
}

function tokenEndpointResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      Pragma: 'no-cache',
      'Access-Control-Allow-Origin': '*',
      ...(extraHeaders ?? {}),
    },
  });
}

function unauthorizedResponse(error = 'invalid_token'): Response {
  return new Response('Unauthorized', {
    status: 401,
    headers: { 'WWW-Authenticate': `Bearer error="${error}"`, 'Content-Type': 'text/plain' },
  });
}

/**
 * Verifies the `id_token_hint` of the end-session request and returns the
 * client it was issued to. The audience is taken from the signed payload to
 * find the client, but the signature is then verified against that client as
 * the expected audience — never against an attacker-chosen value.
 */
async function verifyIdTokenHint(c: Ctx, hint: string): Promise<ClientRecord | null> {
  const authDO = c.get('do');
  const header = decodeJwtHeader(hint);
  const payload = decodeJwtPayload(hint);
  if (!header || !payload || typeof payload.aud !== 'string') return null;
  const client = authDO.getClientById(payload.aud);
  if (!client) return null;
  const publicKey = await authDO.getVerificationKey(header.kid);
  if (!publicKey) return null;
  try {
    const verified = await verifyJwt(hint, publicKey, {
      issuer: authDO.issuer(c.req.raw),
      audience: client.clientId,
    });
    return verified.header.typ === 'JWT' ? client : null;
  } catch {
    return null;
  }
}

export function mountOidcRoutes(app: AuthApp): void {
  /**
   * Shared validation for GET (render consent / issue code) and POST
   * (consent decision) on the authorization endpoint. Every failure is an
   * RFC 6749-style redirect (or plain error page when no redirect_uri is
   * trustworthy yet).
   */
  const validateAuthorizeRequest = (
    c: Ctx,
  ):
    | {
        ok: true;
        client: ClientRecord;
        redirectUri: string;
        state: string | undefined;
        scope: string;
        codeChallenge: string | null;
        codeChallengeMethod: string | null;
        nonce: string | null;
        wantsLogin: boolean;
        wantsNone: boolean;
        wantsConsent: boolean;
        maxAge: number | null;
      }
    | { ok: false; response: Response } => {
    const authDO = c.get('do');
    const params = c.req.query();
    const clientId = params['client_id'];
    const redirectUri = params['redirect_uri'];
    const state = params['state'];

    const client = typeof clientId === 'string' ? authDO.getClientById(clientId) : null;
    if (!client) {
      return { ok: false, response: oidcError(c, undefined, state, 'invalid_request', 'Unknown client_id') };
    }
    if (typeof redirectUri !== 'string' || !client.redirectUris.includes(redirectUri)) {
      return {
        ok: false,
        response: oidcError(c, undefined, state, 'invalid_request', 'redirect_uri is not registered for this client'),
      };
    }

    try {
      if (params['response_type'] !== 'code') {
        return {
          ok: false,
          response: oidcError(c, redirectUri, state, 'unsupported_response_type', 'Only the authorization code flow is supported'),
        };
      }
      const scope = validateScope(params['scope'], client);
      // PKCE S256 is mandatory for public clients. Confidential clients may
      // omit PKCE when the relying party does not support it (e.g. Cloudflare
      // Access); they are already authenticated with client_secret at the
      // token endpoint. If a client sends PKCE we still enforce S256.
      const codeChallenge = params['code_challenge'];
      const codeChallengeMethod = params['code_challenge_method'];
      // RFC 7636 §4.3 defaults a missing method to "plain", which we reject;
      // instead we require the method to be sent explicitly (per OAuth 2.1).
      if (codeChallenge !== undefined && codeChallengeMethod === undefined) {
        return {
          ok: false,
          response: oidcError(c, redirectUri, state, 'invalid_request', 'code_challenge_method=S256 is required'),
        };
      }
      if (codeChallenge !== undefined && !isValidCodeChallenge(codeChallenge, codeChallengeMethod)) {
        return {
          ok: false,
          response: oidcError(c, redirectUri, state, 'invalid_request', 'PKCE S256 code_challenge is required'),
        };
      }
      if (codeChallenge === undefined && client.publicClient) {
        return {
          ok: false,
          response: oidcError(c, redirectUri, state, 'invalid_request', 'PKCE S256 code_challenge is required'),
        };
      }

      // ── prompt / max_age (OIDC re-authentication semantics) ──
      const promptRaw = typeof params['prompt'] === 'string' ? params['prompt'] : '';
      const promptValues = promptRaw ? promptRaw.split(/\s+/).filter(Boolean) : [];
      for (const value of promptValues) {
        if (value !== 'none' && value !== 'login' && value !== 'consent') {
          return {
            ok: false,
            response: oidcError(c, redirectUri, state, 'invalid_request', `Unsupported prompt value: ${value}`),
          };
        }
      }
      const wantsLogin = promptValues.includes('login');
      const wantsNone = promptValues.includes('none');
      if (wantsLogin && wantsNone) {
        return {
          ok: false,
          response: oidcError(c, redirectUri, state, 'invalid_request', 'prompt values "login" and "none" are mutually exclusive'),
        };
      }
      let maxAge: number | null = null;
      const maxAgeRaw = params['max_age'];
      if (maxAgeRaw !== undefined) {
        if (typeof maxAgeRaw !== 'string' || !/^\d+$/.test(maxAgeRaw)) {
          return {
            ok: false,
            response: oidcError(c, redirectUri, state, 'invalid_request', 'max_age must be a non-negative integer'),
          };
        }
        maxAge = Number(maxAgeRaw);
      }

      return {
        ok: true,
        client,
        redirectUri,
        state: typeof state === 'string' ? state : undefined,
        scope,
        codeChallenge: codeChallenge ?? null,
        codeChallengeMethod: codeChallenge ? (codeChallengeMethod as string) : null,
        nonce: typeof params['nonce'] === 'string' ? params['nonce'] : null,
        wantsLogin,
        wantsNone,
        wantsConsent: promptValues.includes('consent'),
        maxAge,
      };
    } catch (error) {
      if (error instanceof ApiError) {
        return { ok: false, response: oidcError(c, redirectUri, state, error.code, error.description) };
      }
      throw error;
    }
  };

  const authorizeHandler = async (c: Ctx) => {
    const authDO = c.get('do');
    const validated = validateAuthorizeRequest(c);
    if (!validated.ok) return validated.response;
    const { client, redirectUri, state, wantsLogin, wantsNone, wantsConsent, maxAge } = validated;

    try {
      const sessionId = parseSessionCookie(c.req.raw);
      const sessionWithUser = await authDO.getSessionWithUserBySessionId(sessionId);
      if (!sessionWithUser) {
        if (wantsNone) {
          return oidcError(c, redirectUri, state, 'login_required', 'The user is not authenticated');
        }
        const loginUrl = new URL('/login', c.req.url);
        loginUrl.searchParams.set('redirect', new URL(c.req.url).toString());
        return c.redirect(loginUrl.toString());
      }
      if (sessionWithUser.user.disabled) {
        return oidcError(c, redirectUri, state, 'access_denied', 'This account is disabled');
      }

      // The session must be fresh enough for max_age, and prompt=login always
      // forces a fresh passkey ceremony. auth_time is the real passkey login
      // time, not the session creation time.
      const nowSeconds = Math.floor(Date.now() / 1000);
      const staleForMaxAge = maxAge !== null && nowSeconds - sessionWithUser.session.authTime > maxAge;
      if (wantsLogin || staleForMaxAge) {
        if (wantsNone) {
          return oidcError(c, redirectUri, state, 'login_required', 'Re-authentication is required');
        }
        const loginUrl = new URL('/login', c.req.url);
        loginUrl.searchParams.set('redirect', new URL(c.req.url).toString());
        return c.redirect(loginUrl.toString());
      }

      // ── Consent (upstream logic): asked once per user×client, always
      // forced by prompt=consent, and incompatible with prompt=none. ──
      const consentRequired = wantsConsent || !authDO.hasConsented(sessionWithUser.user.id, client.clientId);
      if (wantsNone && consentRequired) {
        return oidcError(c, redirectUri, state, 'consent_required', 'User consent is required for this client');
      }
      if (consentRequired) {
        const requestUrl = new URL(c.req.url);
        const switchAccountUrl = new URL('/login', c.req.url);
        switchAccountUrl.searchParams.set('force', '1');
        switchAccountUrl.searchParams.set('redirect', c.req.url);
        const nonce = newCspNonce();
        return c.html(
          renderConsentPage({
            appName: authDO.appName(),
            clientName: client.name,
            scopes: validated.scope.split(' '),
            user: {
              display_name: sessionWithUser.user.displayName,
              username: sessionWithUser.user.username,
              email: sessionWithUser.user.email,
            },
            authorizeQuery: requestUrl.search.replace(/^\?/, ''),
            switchAccountUrl: switchAccountUrl.pathname + switchAccountUrl.search,
            nonce,
          }),
          200,
          pageHeaders(nonce),
        );
      }

      const { code } = await authDO.createAuthCode({
        clientId: client.clientId,
        userId: sessionWithUser.user.id,
        redirectUri,
        scope: validated.scope,
        codeChallenge: validated.codeChallenge,
        codeChallengeMethod: validated.codeChallengeMethod,
        nonce: validated.nonce,
        // The real authentication time (passkey login / account bootstrap),
        // not the code issuance time.
        authTime: sessionWithUser.session.authTime,
      });

      const target = new URL(redirectUri);
      target.searchParams.set('code', code);
      if (typeof state === 'string') target.searchParams.set('state', state);
      return c.redirect(target.toString());
    } catch (error) {
      if (error instanceof ApiError) {
        return oidcError(c, redirectUri, state, error.code, error.description);
      }
      throw error;
    }
  };

  /**
   * Consent decision endpoint. The consent page re-posts the original
   * authorization query string verbatim plus a JSON body
   * `{ decision: "approve" | "deny" }` and receives `{ redirect }` JSON
   * (a fetch would otherwise follow a 302 across origins). Approving
   * records the consent so the screen is skipped on future authorizations.
   */
  const consentHandler = async (c: Ctx) => {
    assertSameOrigin(c);
    const authDO = c.get('do');
    const validated = validateAuthorizeRequest(c);
    if (!validated.ok) return validated.response;
    const { client, redirectUri, state, wantsLogin, wantsNone, maxAge } = validated;

    const body = await parseJsonBody<{ decision?: unknown }>(c);
    const decision = body.decision;
    if (decision !== 'approve' && decision !== 'deny') {
      throw new ApiError(400, 'invalid_request', 'decision must be "approve" or "deny"');
    }

    const sessionId = parseSessionCookie(c.req.raw);
    const sessionWithUser = await authDO.getSessionWithUserBySessionId(sessionId);
    if (!sessionWithUser) {
      throw new ApiError(401, 'not_signed_in', 'Please try to sign in again');
    }
    if (sessionWithUser.user.disabled) {
      return c.json({ redirect: authorizationErrorRedirect(redirectUri, state, 'access_denied', 'This account is disabled') });
    }
    const nowSeconds = Math.floor(Date.now() / 1000);
    const staleForMaxAge = maxAge !== null && nowSeconds - sessionWithUser.session.authTime > maxAge;
    if (wantsLogin || staleForMaxAge) {
      throw new ApiError(401, 'reauthentication_required', 'Please try to sign in again');
    }

    if (decision === 'deny') {
      return c.json({
        redirect: authorizationErrorRedirect(redirectUri, state, 'access_denied', 'The user denied the authorization request'),
      });
    }

    authDO.recordConsent(sessionWithUser.user.id, client.clientId);
    const { code } = await authDO.createAuthCode({
      clientId: client.clientId,
      userId: sessionWithUser.user.id,
      redirectUri,
      scope: validated.scope,
      codeChallenge: validated.codeChallenge,
      codeChallengeMethod: validated.codeChallengeMethod,
      nonce: validated.nonce,
      authTime: sessionWithUser.session.authTime,
    });
    const target = new URL(redirectUri);
    target.searchParams.set('code', code);
    if (typeof state === 'string') target.searchParams.set('state', state);
    return c.json({ redirect: target.toString() });
  };

  const tokenHandler = async (c: Ctx) => {
    const authDO = c.get('do');
    // Abuse padding, keyed by client IP so one source cannot exhaust the
    // global bucket for everyone. (Hard security boundaries are code/token
    // single use.) IP comes from Cloudflare's edge and is not client-forgeable.
    const ipKey = c.get('ip') ?? 'global';
    if (!authDO.allowRate(`token_all:${ipKey}`, 120) || !authDO.checkRate(`token_fail:${ipKey}`, 30)) {
      return tokenEndpointResponse({ error: 'slow_down', error_description: 'Too many token requests' }, 429, {
        'Retry-After': '60',
      });
    }
    const fail = (error: string, description: string, status = 400): Response => {
      authDO.recordRate(`token_fail:${ipKey}`);
      return tokenEndpointResponse({ error, error_description: description }, status);
    };

    const params = await readTokenParams(c);
    const basic = parseBasicAuth(c);
    const clientId = params['client_id'] ?? basic?.clientId;
    const secret = params['client_secret'] ?? basic?.secret;

    if (!clientId) {
      return fail('invalid_request', 'client_id is required');
    }
    const client = authDO.getClientById(clientId);
    if (!client) {
      return fail('invalid_client', 'Unknown client', 401);
    }
    if (!(await authDO.verifyClientSecret(client, secret))) {
      return fail('invalid_client', 'Client authentication failed', 401);
    }

    const grantType = params['grant_type'];
    if (grantType === 'authorization_code') {
      const code = params['code'];
      const redirectUri = params['redirect_uri'];
      const codeVerifier = params['code_verifier'];
      if (!code || !redirectUri) {
        return fail('invalid_request', 'code and redirect_uri are required');
      }

      // 1. Peek at the live, client-bound code WITHOUT consuming it.
      const record = await authDO.peekAuthCode(code, client.clientId);
      if (!record) {
        return fail('invalid_grant', 'Authorization code is invalid, expired or already used');
      }
      // 2. Validate redirect_uri and PKCE first: a wrong verifier (client bug
      //    or an attacker with a stolen code) must not burn the grant.
      if (record.redirectUri !== redirectUri) {
        return fail('invalid_grant', 'redirect_uri mismatch');
      }
      if (record.codeChallenge && record.codeChallengeMethod) {
        try {
          await assertValidPkce(codeVerifier, record.codeChallenge, record.codeChallengeMethod);
        } catch {
          return fail('invalid_grant', 'PKCE verification failed');
        }
      }
      const user = authDO.getUserById(record.userId);
      if (!user || user.disabled) {
        return fail('invalid_grant', 'User no longer exists or is disabled');
      }
      // 3. Sign the tokens.
      const signed = await signTokens(c, client, user, record.scope, record.nonce, record.authTime);
      // 4. Atomically consume the code and create the first refresh token.
      const consumed = await authDO.consumeAuthCodeWithRefreshToken({
        code,
        clientId: client.clientId,
        redirectUri,
        refreshTtlSeconds: authDO.ttlSeconds('REFRESH_TOKEN_TTL_SECONDS', 2592000),
      });
      if (!consumed) {
        return fail('invalid_grant', 'Authorization code is invalid, expired or already used');
      }
      return tokenEndpointResponse({
        access_token: signed.accessToken,
        token_type: 'Bearer',
        expires_in: signed.expiresIn,
        refresh_token: consumed.refreshToken,
        scope: record.scope,
        ...(signed.idToken ? { id_token: signed.idToken } : {}),
      });
    }

    if (grantType === 'refresh_token') {
      const refreshToken = params['refresh_token'];
      if (!refreshToken) {
        return fail('invalid_request', 'refresh_token is required');
      }
      // 1. Peek (revoked/expired tokens mark their family compromised — replay
      //    detection — and return null).
      const record = await authDO.peekRefreshToken(refreshToken, client.clientId);
      if (!record) {
        return fail('invalid_grant', 'Refresh token is invalid, expired or already used');
      }
      const user = authDO.getUserById(record.userId);
      if (!user || user.disabled) {
        return fail('invalid_grant', 'User no longer exists or is disabled');
      }
      // 2. Sign tokens while the old refresh token is still valid, so a
      //    signing failure leaves the client able to retry.
      // 3. Commit the rotation atomically: CAS-revoke the old token, verify
      //    the family is not compromised, insert the successor. auth_time
      //    survives refreshes (the original login time, never "washed").
      const signed = await signTokens(c, client, user, record.scope, null, record.authTime);
      const rotated = await authDO.commitRefreshRotation(
        refreshToken,
        client.clientId,
        authDO.ttlSeconds('REFRESH_TOKEN_TTL_SECONDS', 2592000),
      );
      if (!rotated) {
        return fail('invalid_grant', 'Refresh token is invalid, expired or already used');
      }
      return tokenEndpointResponse({
        access_token: signed.accessToken,
        token_type: 'Bearer',
        expires_in: signed.expiresIn,
        refresh_token: rotated.newToken,
        scope: record.scope,
        ...(signed.idToken ? { id_token: signed.idToken } : {}),
      });
    }

    return fail('unsupported_grant_type', 'Only authorization_code and refresh_token are supported');
  };

  const userinfoHandler = async (c: Ctx) => {
    const authDO = c.get('do');
    const authorization = c.req.header('Authorization') ?? '';
    if (!authorization.toLowerCase().startsWith('bearer ')) {
      return unauthorizedResponse();
    }
    const token = authorization.slice(7).trim();
    if (token.length > 16_384) {
      return unauthorizedResponse();
    }
    const header = decodeJwtHeader(token);
    const payload = decodeJwtPayload(token);
    if (!header || !payload || (typeof payload.aud !== 'string' && !Array.isArray(payload.aud))) {
      return unauthorizedResponse();
    }
    const publicKey = await authDO.getVerificationKey(header.kid);
    if (!publicKey) {
      return unauthorizedResponse();
    }
    try {
      // Meaningful audience check: an access token for this server must
      // include the issuer in its `aud` array (RFC 9068).
      const verified = await verifyJwt(token, publicKey, {
        issuer: authDO.issuer(c.req.raw),
        audience: authDO.issuer(c.req.raw),
      });
      if (verified.header.typ !== 'at+jwt') {
        return unauthorizedResponse();
      }
      const user = authDO.getUserById(verified.payload.sub);
      if (!user || user.disabled) {
        return unauthorizedResponse();
      }
      const scope = typeof verified.payload.scope === 'string' ? verified.payload.scope : 'openid';
      if (!scope.split(' ').includes('openid')) {
        // OIDC UserInfo requires the access token to carry the openid scope.
        return new Response('Insufficient scope', {
          status: 403,
          headers: {
            'WWW-Authenticate': 'Bearer error="insufficient_scope", scope="openid"',
            'Content-Type': 'text/plain',
          },
        });
      }
      const claims = { sub: user.id, ...idTokenClaims(user, scope) };
      return c.json(claims, 200, { 'Cache-Control': 'no-store', 'Access-Control-Allow-Origin': '*' });
    } catch {
      return unauthorizedResponse();
    }
  };

  const revokeHandler = async (c: Ctx) => {
    const authDO = c.get('do');
    const params = await readTokenParams(c);
    const basic = parseBasicAuth(c);
    const clientId = params['client_id'] ?? basic?.clientId;
    const secret = params['client_secret'] ?? basic?.secret;

    // RFC 7009 requires client authentication before revocation.
    if (!clientId) {
      return tokenEndpointResponse({ error: 'invalid_client', error_description: 'client_id is required' }, 401);
    }
    const client = authDO.getClientById(clientId);
    if (!client) {
      return tokenEndpointResponse({ error: 'invalid_client', error_description: 'Unknown client' }, 401);
    }
    if (!(await authDO.verifyClientSecret(client, secret))) {
      return tokenEndpointResponse({ error: 'invalid_client', error_description: 'Client authentication failed' }, 401);
    }

    const token = params['token'];
    if (!token) {
      return tokenEndpointResponse({ error: 'invalid_request', error_description: 'token is required' }, 400);
    }
    if (token.length > 16_384) {
      return tokenEndpointResponse({ error: 'invalid_request', error_description: 'token is too large' }, 400);
    }
    const hint = params['token_type_hint'];
    if (!hint || hint === 'refresh_token') {
      // Revocation is bound to the authenticated client: a client can only
      // revoke tokens that were issued to it.
      await authDO.revokeRefreshToken(token, client.clientId);
    }
    return new Response(null, { status: 200, headers: { 'Access-Control-Allow-Origin': '*' } });
  };

  const logoutHandler = async (c: Ctx) => {
    const authDO = c.get('do');
    const redirectUri = c.req.query('post_logout_redirect_uri');
    const idTokenHint = c.req.query('id_token_hint');

    // A signature-verified id_token_hint vouches for the request (the RP
    // holds a valid token for this user), so RP-initiated logout may proceed
    // immediately and honor the registered post_logout_redirect_uri.
    if (typeof redirectUri === 'string' && typeof idTokenHint === 'string') {
      const client = await verifyIdTokenHint(c, idTokenHint);
      if (client && client.logoutUris.includes(redirectUri)) {
        const sessionId = parseSessionCookie(c.req.raw);
        await authDO.deleteSession(sessionId);
        c.header('Set-Cookie', clearSessionCookie(c.req.url));
        return c.redirect(logoutRedirectUrl(redirectUri, c.req.query('state')));
      }
    }

    // No valid hint: render a confirmation page so a cross-site GET link cannot
    // silently end the session (logout CSRF). Destruction only happens via the
    // same-origin POST below.
    const nonce = newCspNonce();
    return c.html(
      renderLogoutPage({
        appName: authDO.appName(),
        logoutQuery: new URL(c.req.url).search.replace(/^\?/, ''),
        nonce,
      }),
      200,
      pageHeaders(nonce),
    );
  };

  const logoutConfirmHandler = async (c: Ctx) => {
    assertSameOrigin(c);
    const authDO = c.get('do');
    const body = await parseJsonBody<{ confirm?: unknown }>(c);
    if (body.confirm !== true) {
      throw new ApiError(400, 'invalid_request', 'confirm must be true');
    }
    const sessionId = parseSessionCookie(c.req.raw);
    await authDO.deleteSession(sessionId);
    c.header('Set-Cookie', clearSessionCookie(c.req.url));

    // Re-verify the hint on the confirm POST too, so a crafted link cannot
    // redirect a logging-out user to an attacker URI.
    const redirectUri = c.req.query('post_logout_redirect_uri');
    const idTokenHint = c.req.query('id_token_hint');
    if (typeof redirectUri === 'string' && typeof idTokenHint === 'string') {
      const client = await verifyIdTokenHint(c, idTokenHint);
      if (client && client.logoutUris.includes(redirectUri)) {
        return c.json({ redirect: logoutRedirectUrl(redirectUri, c.req.query('state')) });
      }
    }
    return c.json({ redirect: '/' });
  };

  app.get('/oauth/authorize', authorizeHandler);
  app.get('/authorize', authorizeHandler);
  app.post('/oauth/authorize', consentHandler);
  app.post('/authorize', consentHandler);
  app.post('/oauth/token', tokenHandler);
  app.post('/token', tokenHandler);
  app.get('/oauth/userinfo', userinfoHandler);
  app.post('/oauth/userinfo', userinfoHandler);
  app.get('/userinfo', userinfoHandler);
  app.post('/userinfo', userinfoHandler);
  app.post('/oauth/revoke', revokeHandler);
  app.post('/revoke', revokeHandler);
  app.get('/oauth/logout', logoutHandler);
  app.get('/logout', logoutHandler);
  app.post('/oauth/logout', logoutConfirmHandler);
  app.post('/logout', logoutConfirmHandler);
}
