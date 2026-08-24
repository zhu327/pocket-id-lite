import { describe, expect, it } from 'vitest';
import {
  base64UrlDecodeText,
  base64UrlEncodeText,
  base64UrlToBytes,
  bytesToBase64Url,
  randomToken,
} from '../src/lib/base64url';
import { pkceChallengeFromVerifier, sha256Hex, timingSafeEqualHex } from '../src/lib/hash';
import { verifyPkceS256 } from '../src/oidc/pkce';

describe('base64url', () => {
  it('round-trips bytes', () => {
    const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
    const encoded = bytesToBase64Url(bytes);
    expect(encoded).not.toContain('+');
    expect(encoded).not.toContain('/');
    expect(encoded).not.toContain('=');
    expect(base64UrlToBytes(encoded)).toEqual(bytes);
  });

  it('round-trips text', () => {
    const text = 'passkey-first 🔑';
    expect(base64UrlDecodeText(base64UrlEncodeText(text))).toBe(text);
  });

  it('produces unique random tokens', () => {
    expect(randomToken(32)).not.toBe(randomToken(32));
    expect(randomToken(32).length).toBeGreaterThanOrEqual(43);
  });
});

describe('sha256', () => {
  it('hashes deterministically', async () => {
    expect(await sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(await sha256Hex('abc')).toBe(await sha256Hex('abc'));
  });

  it('compares in constant time', () => {
    expect(timingSafeEqualHex('ab12', 'ab12')).toBe(true);
    expect(timingSafeEqualHex('ab12', 'ab13')).toBe(false);
    expect(timingSafeEqualHex('ab12', 'ab12ff')).toBe(false);
  });
});

describe('PKCE S256', () => {
  it('matches the RFC 7636 test vector', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    expect(await pkceChallengeFromVerifier(verifier)).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  });

  it('accepts a valid verifier', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const challenge = await pkceChallengeFromVerifier(verifier);
    expect(await verifyPkceS256(verifier, challenge)).toBe(true);
  });

  it('rejects wrong and malformed verifiers', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const challenge = await pkceChallengeFromVerifier(verifier);
    expect(await verifyPkceS256('not-the-verifier-not-the-verifier-not-the-verifier', challenge)).toBe(false);
    expect(await verifyPkceS256('too-short', challenge)).toBe(false);
    expect(await verifyPkceS256(null, challenge)).toBe(false);
  });
});
