import { bytesToBase64Url, base64UrlToBytes, textToBytes, bytesToText, randomToken, toArrayBuffer } from '../lib/base64url';

export interface JwtHeader {
  alg: 'RS256';
  kid: string;
  /** `JWT` for ID tokens, `at+jwt` (RFC 9068) for access tokens. */
  typ: string;
}

export interface JwtRegisteredClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat: number;
  jti?: string;
}

export type JwtClaims = JwtRegisteredClaims & Record<string, unknown>;

export interface JwtSigningKeyPair {
  kid: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  privateJwk: JsonWebKey;
  publicJwk: JsonWebKey;
}

export async function generateJwtKeyPair(kid: string): Promise<JwtSigningKeyPair> {
  const pair = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  );
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return { kid, privateKey: pair.privateKey, publicKey: pair.publicKey, privateJwk, publicJwk };
}

export async function importPrivateJwk(jwk: JsonWebKey): Promise<CryptoKey> {
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
}

export async function importPublicJwk(jwk: JsonWebKey): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify'],
  );
}

export function signingInput(header: JwtHeader, payload: JwtClaims): string {
  return `${bytesToBase64Url(textToBytes(JSON.stringify(header)))}.${bytesToBase64Url(
    textToBytes(JSON.stringify(payload)),
  )}`;
}

export async function signJwt(header: JwtHeader, payload: JwtClaims, privateKey: CryptoKey): Promise<string> {
  const input = signingInput(header, payload);
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', privateKey, textToBytes(input));
  return `${input}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

export function decodeJwtHeader(token: string): JwtHeader | null {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0]) return null;
  try {
    const header = JSON.parse(bytesToText(base64UrlToBytes(parts[0]))) as JwtHeader;
    if (header.alg !== 'RS256' || typeof header.kid !== 'string') return null;
    return header;
  } catch {
    return null;
  }
}

/** Decodes a payload without verifying it. Only use to select verification parameters. */
export function decodeJwtPayload(token: string): JwtClaims | null {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1]) return null;
  try {
    return JSON.parse(bytesToText(base64UrlToBytes(parts[1]))) as JwtClaims;
  } catch {
    return null;
  }
}

export interface JwtVerificationOptions {
  issuer: string;
  /** Expected audience. When omitted, the audience claim is not checked. */
  audience?: string | string[];
  clockSkewSeconds?: number;
}

export interface VerifiedJwt {
  header: JwtHeader;
  payload: JwtClaims;
}

/**
 * Verifies an RS256 JWT against a public key and its registered claims.
 * Throws `JwtError` with a machine-readable reason on any failure.
 */
export async function verifyJwt(
  token: string,
  publicKey: CryptoKey,
  options: JwtVerificationOptions,
): Promise<VerifiedJwt> {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new JwtError('malformed_token');
  }

  let header: JwtHeader;
  let payload: JwtClaims;
  try {
    header = JSON.parse(bytesToText(base64UrlToBytes(parts[0]))) as JwtHeader;
    payload = JSON.parse(bytesToText(base64UrlToBytes(parts[1]))) as JwtClaims;
  } catch {
    throw new JwtError('malformed_token');
  }

  if (header.alg !== 'RS256' || (header.typ !== 'JWT' && header.typ !== 'at+jwt')) {
    throw new JwtError('unsupported_alg');
  }

  const signature = base64UrlToBytes(parts[2]);
  const input = `${parts[0]}.${parts[1]}`;
  const valid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    publicKey,
    toArrayBuffer(signature),
    textToBytes(input),
  );
  if (!valid) {
    throw new JwtError('invalid_signature');
  }

  const now = Math.floor(Date.now() / 1000);
  const skew = options.clockSkewSeconds ?? 0;

  if (typeof payload.exp !== 'number' || payload.exp <= now - skew) {
    throw new JwtError('expired_token');
  }
  if (typeof payload.iat !== 'number' || payload.iat > now + skew + 60) {
    throw new JwtError('invalid_iat');
  }
  if (payload.iss !== options.issuer) {
    throw new JwtError('invalid_issuer');
  }
  if (options.audience !== undefined && !audienceMatches(payload.aud, options.audience)) {
    throw new JwtError('invalid_audience');
  }

  return { header, payload };
}

function audienceMatches(actual: unknown, expected: string | string[]): boolean {
  const actualList: string[] =
    typeof actual === 'string' ? [actual] : Array.isArray(actual) ? actual.filter((a): a is string => typeof a === 'string') : [];
  const expectedList = typeof expected === 'string' ? [expected] : expected;
  return actualList.some((aud) => expectedList.includes(aud));
}

export class JwtError extends Error {
  readonly reason: string;
  constructor(reason: string) {
    super(`JWT verification failed: ${reason}`);
    this.reason = reason;
  }
}

export function publicJwksEntry(kid: string, publicJwk: JsonWebKey) {
  return {
    kty: publicJwk.kty ?? 'RSA',
    kid,
    use: 'sig',
    alg: 'RS256',
    n: publicJwk.n ?? '',
    e: publicJwk.e ?? 'AQAB',
  };
}

export function newJwtId(): string {
  return randomToken(16);
}
