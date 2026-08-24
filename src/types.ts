import type { AuthDO } from './do/auth-do';

export interface Env {
  AUTH: DurableObjectNamespace<AuthDO>;
  /** Secret that unlocks the one-time bootstrap setup. */
  BOOTSTRAP_SECRET?: string;
  /** Canonical issuer URL. Required in production; defaults to the incoming request origin. */
  ISSUER?: string;
  /** Canonical WebAuthn origin (e.g. https://auth.example.com). Defaults to ISSUER origin. */
  WEBAUTHN_ORIGIN?: string;
  /** Canonical WebAuthn RP ID (e.g. auth.example.com). Defaults to the WEBAUTHN_ORIGIN hostname. */
  WEBAUTHN_RP_ID?: string;
  APP_NAME?: string;
  ACCESS_TOKEN_TTL_SECONDS?: string;
  ID_TOKEN_TTL_SECONDS?: string;
  REFRESH_TOKEN_TTL_SECONDS?: string;
  AUTH_CODE_TTL_SECONDS?: string;
  SESSION_TTL_SECONDS?: string;
}

export interface UserRecord {
  id: string;
  username: string;
  firstName: string | null;
  lastName: string | null;
  email: string | null;
  displayName: string | null;
  isAdmin: boolean;
  disabled: boolean;
  createdAt: number;
}

export interface PasskeyRecord {
  id: string;
  userId: string;
  credentialId: string;
  publicKey: import('./lib/base64url').Bytes;
  counter: number;
  transports: string[] | null;
  name: string | null;
  createdAt: number;
  lastUsedAt: number | null;
}

export interface ClientRecord {
  clientId: string;
  clientSecretHash: string | null;
  name: string;
  redirectUris: string[];
  logoutUris: string[];
  allowedScopes: string[];
  publicClient: boolean;
  createdAt: number;
}

export interface ChallengeRecord {
  id: string;
  type: 'register' | 'login';
  challenge: string;
  userId: string | null;
  name: string | null;
  createdAt: number;
  expiresAt: number;
  consumedAt: number | null;
}

export interface AuthCodeRecord {
  codeHash: string;
  clientId: string;
  userId: string;
  redirectUri: string;
  scope: string;
  codeChallenge: string | null;
  codeChallengeMethod: string | null;
  nonce: string | null;
  /** Unix seconds of the actual passkey authentication, carried into issued tokens. */
  authTime: number;
  createdAt: number;
  expiresAt: number;
  consumedAt: number | null;
}

export interface RefreshTokenRecord {
  tokenHash: string;
  clientId: string;
  userId: string;
  scope: string;
  authTime: number;
  familyId: string;
  createdAt: number;
  expiresAt: number;
  revokedAt: number | null;
}

/** A refresh-token rotation family. Outlives revoked member tokens so replay detection survives cleanup. */
export interface RefreshTokenFamilyRecord {
  familyId: string;
  clientId: string;
  userId: string;
  createdAt: number;
  expiresAt: number;
  compromisedAt: number | null;
}

export interface SessionRecord {
  idHash: string;
  userId: string;
  /** Unix seconds of the passkey login (or account bootstrap) that created this session. */
  authTime: number;
  createdAt: number;
  expiresAt: number;
}

export interface SigningKeyRecord {
  kid: string;
  privateKeyJwk: string;
  publicKeyJwk: string;
  createdAt: number;
  retiredAt: number | null;
  /** When the key may be removed from JWKS (retired_at + token-TTL retention). Null = active. */
  purgeAt: number | null;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly description: string;

  constructor(status: number, code: string, description?: string) {
    super(description ?? code);
    this.status = status;
    this.code = code;
    this.description = description ?? code;
  }
}

export function jsonError(status: number, code: string, description?: string): Response {
  return Response.json(
    { error: code, error_description: description ?? code },
    { status, headers: { 'Content-Type': 'application/json' } },
  );
}
