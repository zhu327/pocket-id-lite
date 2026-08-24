import { base64UrlToBytes, bytesToBase64Url, textToBytes, type Bytes } from './base64url';

export async function sha256Bytes(data: Bytes | string): Promise<Bytes> {
  const bytes = typeof data === 'string' ? textToBytes(data) : data;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(digest);
}

export async function sha256Hex(data: Bytes | string): Promise<string> {
  const digest = await sha256Bytes(data);
  let hex = '';
  for (const byte of digest) {
    hex += byte.toString(16).padStart(2, '0');
  }
  return hex;
}

export async function sha256Base64Url(data: Bytes | string): Promise<string> {
  return bytesToBase64Url(await sha256Bytes(data));
}

/**
 * Constant-time comparison for two equal-length hex or base64url strings.
 * Never use plain `===` for secrets.
 */
export function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Constant-time comparison for two byte arrays. Compares against the full
 * length of the expected value and rejects different lengths without leaking
 * which side differed.
 */
export function timingSafeEqualBytes(expected: Bytes, actual: Bytes): boolean {
  const maxLength = Math.max(expected.length, actual.length);
  let diff = expected.length ^ actual.length;
  for (let i = 0; i < maxLength; i++) {
    const a = i < expected.length ? expected[i] : 0;
    const b = i < actual.length ? actual[i] : 0;
    diff |= (a as number) ^ (b as number);
  }
  return diff === 0;
}

/** RFC 7636 S256: base64url(SHA-256(code_verifier)). */
export async function pkceChallengeFromVerifier(codeVerifier: string): Promise<string> {
  return sha256Base64Url(codeVerifier);
}

/** Decode a base64url input and compare its bytes in constant time. */
export function timingSafeEqualBase64Url(expected: string, actualBase64Url: string): boolean {
  return timingSafeEqualBytes(base64UrlToBytes(expected), base64UrlToBytes(actualBase64Url));
}
