import { pkceChallengeFromVerifier, timingSafeEqualBase64Url } from '../lib/hash';

export class PkceError extends Error {}

const VERIFIER_PATTERN = /^[A-Za-z0-9\-._~]{43,128}$/;
const CHALLENGE_PATTERN = VERIFIER_PATTERN;

/**
 * RFC 7636 S256 verification. Only the S256 method is accepted; `plain` is
 * deliberately rejected.
 */
export async function verifyPkceS256(codeVerifier: unknown, codeChallenge: string): Promise<boolean> {
  if (typeof codeVerifier !== 'string') return false;
  if (!VERIFIER_PATTERN.test(codeVerifier)) return false;
  const expected = await pkceChallengeFromVerifier(codeVerifier);
  return timingSafeEqualBase64Url(expected, codeChallenge);
}

export function isValidCodeChallenge(challenge: unknown, method: unknown): challenge is string {
  return (
    typeof challenge === 'string' &&
    typeof method === 'string' &&
    method === 'S256' &&
    CHALLENGE_PATTERN.test(challenge)
  );
}

export async function assertValidPkce(
  codeVerifier: unknown,
  codeChallenge: string,
  method: string,
): Promise<void> {
  if (!isValidCodeChallenge(codeChallenge, method)) {
    throw new PkceError('invalid_code_challenge');
  }
  if (!(await verifyPkceS256(codeVerifier, codeChallenge))) {
    throw new PkceError('invalid_code_verifier');
  }
}
