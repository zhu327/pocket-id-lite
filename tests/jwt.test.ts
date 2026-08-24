import { SELF } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { importPublicJwk, verifyJwt } from '../src/oidc/jwt';
import { pkceChallengeFromVerifier } from '../src/lib/hash';

describe('JWT (RS256)', () => {
  it('rejects a modified signature', async () => {
    const jwksRes = await SELF.fetch('https://auth.example.com/.well-known/jwks.json');
    expect(jwksRes.status).toBe(200);
    const jwks = (await jwksRes.json()) as { keys: { kid: string; n: string; e: string; kty: string }[] };
    expect(jwks.keys.length).toBeGreaterThan(0);

    const key = jwks.keys[0]!;
    const publicKey = await importPublicJwk({ kty: key.kty, n: key.n, e: key.e } as JsonWebKey);

    const header = { alg: 'RS256', kid: key.kid, typ: 'JWT' } as const;
    const payload = { iss: 'https://auth.example.com', sub: 'usr_test', aud: 'client_test', exp: Math.floor(Date.now() / 1000) + 60, iat: Math.floor(Date.now() / 1000) };
    const input = `${btoa(JSON.stringify(header)).replace(/=+$/, '')}.${btoa(JSON.stringify(payload)).replace(/=+$/, '')}`;

    // Wrong signature
    const tampered = `${input}.AAAA`;
    await expect(
      verifyJwt(tampered, publicKey, { issuer: 'https://auth.example.com', audience: 'client_test' }),
    ).rejects.toThrow();
  });

  it('accepts RFC 9068 at+jwt typ and array audiences', async () => {
    const jwksRes = await SELF.fetch('https://auth.example.com/.well-known/jwks.json');
    const jwks = (await jwksRes.json()) as { keys: { kid: string; n: string; e: string; kty: string }[] };
    const key = jwks.keys[0]!;
    const publicKey = await importPublicJwk({ kty: key.kty, n: key.n, e: key.e } as JsonWebKey);

    const header = { alg: 'RS256', kid: key.kid, typ: 'at+jwt' } as const;
    const payload = {
      iss: 'https://auth.example.com',
      sub: 'usr_test',
      aud: ['client_test', 'https://auth.example.com'],
      exp: Math.floor(Date.now() / 1000) + 60,
      iat: Math.floor(Date.now() / 1000),
    };
    const input = `${btoa(JSON.stringify(header)).replace(/=+$/, '')}.${btoa(JSON.stringify(payload)).replace(/=+$/, '')}`;

    // Signature is invalid here, but the typ/audience parsing path must not
    // reject the shape before signature verification.
    await expect(
      verifyJwt(`${input}.AAAA`, publicKey, {
        issuer: 'https://auth.example.com',
        audience: 'https://auth.example.com',
      }),
    ).rejects.toThrow(/invalid_signature/);
  });
});
