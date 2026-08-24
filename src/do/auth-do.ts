import type { SqlStorage, SqlStorageValue } from '@cloudflare/workers-types';
import { DurableObject } from 'cloudflare:workers';
import type { Hono } from 'hono';
import { ApiError } from '../types';
import type { Env } from '../types';
import type {
  AuthCodeRecord,
  ChallengeRecord,
  ClientRecord,
  PasskeyRecord,
  RefreshTokenRecord,
  SessionRecord,
  SigningKeyRecord,
  UserRecord,
} from '../types';
import { fromArrayBuffer, randomId, randomToken, toArrayBuffer } from '../lib/base64url';
import type { Bytes } from '../lib/base64url';
import { sha256Hex, timingSafeEqualHex } from '../lib/hash';
import { newSessionId, hashSessionId } from '../auth/session';
import { initSchema, schemaVersion, SCHEMA_VERSION } from '../storage/schema';
import {
  generateJwtKeyPair,
  importPrivateJwk,
  importPublicJwk,
  publicJwksEntry,
  type JwtSigningKeyPair,
} from '../oidc/jwt';
import { buildAuthApp } from '../routes';

type SqlRow = Record<string, SqlStorageValue>;

const ALLOWED_SCOPES = new Set(['openid', 'profile', 'email']);

function asString(value: SqlStorageValue | undefined): string {
  return typeof value === 'string' ? value : '';
}

function asNumber(value: SqlStorageValue | undefined): number {
  return typeof value === 'number' ? value : 0;
}

function asBoolean(value: SqlStorageValue | undefined): boolean {
  return asNumber(value) === 1;
}

function asNullableString(value: SqlStorageValue | undefined): string | null {
  return typeof value === 'string' ? value : null;
}

function asJsonArray<T>(value: SqlStorageValue | undefined): T[] {
  if (typeof value !== 'string' || !value) return [];
  try {
    const parsed = JSON.parse(value) as unknown;
    return Array.isArray(parsed) ? (parsed as T[]) : [];
  } catch {
    return [];
  }
}

/** Matches upstream Pocket ID: 1–50 chars, alphanumeric at both ends. */
function isValidUsername(username: string): boolean {
  return username.length >= 1 && username.length <= 50 && /^[a-zA-Z0-9](?:[a-zA-Z0-9_.\-@]*[a-zA-Z0-9])?$/.test(username);
}

function normalizeAndValidateUsername(raw: string): string {
  const username = raw.trim();
  if (!isValidUsername(username)) throw new ApiError(400, 'invalid_username');
  return username;
}

function validateEmail(email: string | null): void {
  if (email && (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))) {
    throw new ApiError(400, 'invalid_email');
  }
}

function validateShortText(value: string | null, code: string): void {
  if (value && value.length > 100) throw new ApiError(400, code);
}

/** Only SQLite UNIQUE violations may be translated into 4xx conflicts; infrastructure errors must surface as 5xx. */
function isUniqueViolation(error: unknown): boolean {
  return error instanceof Error && /UNIQUE constraint/i.test(error.message);
}

const MAX_URIS_PER_LIST = 20;
const MAX_URI_LENGTH = 2048;

/**
 * Validates redirect / logout URIs: absolute https URLs (http only for
 * loopback native clients), no fragment, no userinfo, deduplicated.
 */
function validateUriList(uris: string[], field: string): string[] {
  if (uris.length > MAX_URIS_PER_LIST) {
    throw new ApiError(400, 'too_many_uris', `At most ${MAX_URIS_PER_LIST} ${field} values are allowed`);
  }
  const out: string[] = [];
  for (const raw of uris) {
    const uri = raw.trim();
    if (!uri) continue;
    if (uri.length > MAX_URI_LENGTH) throw new ApiError(400, 'invalid_uri', `${field} is too long`);
    let parsed: URL;
    try {
      parsed = new URL(uri);
    } catch {
      throw new ApiError(400, 'invalid_uri', `${field} is not a valid absolute URL`);
    }
    const hostname = parsed.hostname.toLowerCase();
    const isLoopback = hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
    if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
      throw new ApiError(400, 'invalid_uri', `${field} must use https (http is only allowed for loopback)`);
    }
    if (parsed.hash) throw new ApiError(400, 'invalid_uri', `${field} must not contain a fragment`);
    if (parsed.username || parsed.password) throw new ApiError(400, 'invalid_uri', `${field} must not contain userinfo`);
    if (!out.includes(uri)) out.push(uri);
  }
  return out;
}

function mapUser(row: SqlRow): UserRecord {
  return {
    id: asString(row['id']),
    username: asString(row['username']),
    firstName: asNullableString(row['first_name']),
    lastName: asNullableString(row['last_name']),
    email: asNullableString(row['email']),
    displayName: asNullableString(row['display_name']),
    isAdmin: asBoolean(row['is_admin']),
    disabled: asBoolean(row['disabled']),
    createdAt: asNumber(row['created_at']),
  };
}

function mapPasskey(row: SqlRow): PasskeyRecord {
  return {
    id: asString(row['id']),
    userId: asString(row['user_id']),
    credentialId: asString(row['credential_id']),
    publicKey: fromArrayBuffer(row['public_key'] as ArrayBuffer | null),
    counter: asNumber(row['counter']),
    transports: asJsonArray<string>(row['transports']),
    name: asNullableString(row['name']),
    createdAt: asNumber(row['created_at']),
    lastUsedAt: row['last_used_at'] === null || row['last_used_at'] === undefined ? null : asNumber(row['last_used_at']),
  };
}

function mapClient(row: SqlRow): ClientRecord {
  return {
    clientId: asString(row['client_id']),
    clientSecretHash: asNullableString(row['client_secret_hash']),
    name: asString(row['name']),
    redirectUris: asJsonArray<string>(row['redirect_uris']),
    logoutUris: asJsonArray<string>(row['logout_uris']),
    allowedScopes: asJsonArray<string>(row['allowed_scopes']),
    publicClient: asBoolean(row['public_client']),
    createdAt: asNumber(row['created_at']),
  };
}

function mapChallenge(row: SqlRow): ChallengeRecord {
  return {
    id: asString(row['id']),
    type: asString(row['type']) as ChallengeRecord['type'],
    challenge: asString(row['challenge']),
    userId: asNullableString(row['user_id']),
    name: asNullableString(row['name']),
    createdAt: asNumber(row['created_at']),
    expiresAt: asNumber(row['expires_at']),
    consumedAt: row['consumed_at'] === null || row['consumed_at'] === undefined ? null : asNumber(row['consumed_at']),
  };
}

function mapAuthCode(row: SqlRow): AuthCodeRecord {
  return {
    codeHash: asString(row['code_hash']),
    clientId: asString(row['client_id']),
    userId: asString(row['user_id']),
    redirectUri: asString(row['redirect_uri']),
    scope: asString(row['scope']),
    codeChallenge: asNullableString(row['code_challenge']),
    codeChallengeMethod: asNullableString(row['code_challenge_method']),
    nonce: asNullableString(row['nonce']),
    authTime: asNumber(row['auth_time']),
    createdAt: asNumber(row['created_at']),
    expiresAt: asNumber(row['expires_at']),
    consumedAt: row['consumed_at'] === null || row['consumed_at'] === undefined ? null : asNumber(row['consumed_at']),
  };
}

function mapRefreshToken(row: SqlRow): RefreshTokenRecord {
  return {
    tokenHash: asString(row['token_hash']),
    clientId: asString(row['client_id']),
    userId: asString(row['user_id']),
    scope: asString(row['scope']),
    authTime: asNumber(row['auth_time']),
    familyId: asString(row['family_id']),
    createdAt: asNumber(row['created_at']),
    expiresAt: asNumber(row['expires_at']),
    revokedAt: row['revoked_at'] === null || row['revoked_at'] === undefined ? null : asNumber(row['revoked_at']),
  };
}

function mapSession(row: SqlRow): SessionRecord {
  return {
    idHash: asString(row['id_hash']),
    userId: asString(row['user_id']),
    authTime: asNumber(row['auth_time']),
    createdAt: asNumber(row['created_at']),
    expiresAt: asNumber(row['expires_at']),
  };
}

function mapSigningKey(row: SqlRow): SigningKeyRecord {
  return {
    kid: asString(row['kid']),
    privateKeyJwk: asString(row['private_key_jwk']),
    publicKeyJwk: asString(row['public_key_jwk']),
    createdAt: asNumber(row['created_at']),
    retiredAt: row['retired_at'] === null || row['retired_at'] === undefined ? null : asNumber(row['retired_at']),
    purgeAt: row['purge_at'] === null || row['purge_at'] === undefined ? null : asNumber(row['purge_at']),
  };
}

export class AuthDO extends DurableObject<Env> {
  private readonly sql: SqlStorage;
  private readonly state: DurableObjectState;
  private readonly app: import('../routes').AuthApp;
  private readyPromise: Promise<void> | null = null;
  private readonly keyCache = new Map<string, JwtSigningKeyPair>();
  private lastCleanupAt = 0;
  private readonly rateBuckets = new Map<string, number[]>();

  constructor(state: DurableObjectState, env: Env) {
    super(state, env);
    this.state = state;
    this.sql = state.storage.sql;
    initSchema(this.sql, (fn) => state.storage.transactionSync(fn));
    this.app = buildAuthApp(this);
    // Housekeeping runs on the DO alarm, independent of request traffic.
    void state.storage
      .getAlarm()
      .then((existing) => {
        if (existing === null) return state.storage.setAlarm(Date.now() + 60_000);
        return undefined;
      })
      .catch(() => undefined);
  }

  private ensureReady(): Promise<void> {
    if (!this.readyPromise) {
      // Reset on failure so a transient storage/crypto error does not
      // permanently wedge the DO until eviction.
      this.readyPromise = this.getOrCreateSigningKeyPair()
        .then(() => undefined)
        .catch((error: unknown) => {
          this.readyPromise = null;
          throw error;
        });
    }
    return this.readyPromise;
  }

  override async fetch(request: Request): Promise<Response> {
    await this.ensureReady();
    // Fallback housekeeping in case the alarm could not be scheduled; expiry
    // is enforced by the consuming queries regardless of this sweep.
    const now = Date.now();
    if (now - this.lastCleanupAt >= 300_000) {
      this.lastCleanupAt = now;
      this.runCleanup();
    }
    return this.app.fetch(request);
  }

  override async alarm(): Promise<void> {
    this.lastCleanupAt = Date.now();
    this.runCleanup();
    await this.state.storage.setAlarm(Date.now() + 60_000);
  }

  // ─────────────────────────────────────────────────────────────────────
  // Generic SQL helpers
  // ─────────────────────────────────────────────────────────────────────

  private rows(query: string, ...bindings: SqlStorageValue[]): SqlRow[] {
    return this.sql.exec(query, ...bindings).toArray();
  }

  private oneRow(query: string, ...bindings: SqlStorageValue[]): SqlRow | undefined {
    return this.sql.exec(query, ...bindings).toArray()[0];
  }

  private run(query: string, ...bindings: SqlStorageValue[]): number {
    return this.sql.exec(query, ...bindings).rowsWritten;
  }

  /** Batched DELETE (max 500 rows per statement) so cleanup never blocks a request for long. */
  private deleteBatched(table: string, where: string, ...params: SqlStorageValue[]): void {
    for (let i = 0; i < 100; i++) {
      const deleted = this.run(
        `DELETE FROM ${table} WHERE rowid IN (SELECT rowid FROM ${table} WHERE ${where} LIMIT 500)`,
        ...params,
      );
      if (deleted < 500) break;
    }
  }

  /**
   * Expiry sweep. Refresh-token tombstones (revoked members of a rotation
   * family) are deliberately kept until the whole family expires: replay
   * detection depends on them existing.
   */
  runCleanup(): void {
    const now = Date.now();
    this.deleteBatched('challenges', 'expires_at <= ?', now);
    this.deleteBatched('sessions', 'expires_at <= ?', now);
    this.deleteBatched('auth_codes', 'expires_at <= ? OR consumed_at IS NOT NULL', now);
    this.deleteBatched(
      'refresh_tokens',
      'family_id IN (SELECT family_id FROM refresh_token_families WHERE expires_at <= ?)',
      now,
    );
    this.deleteBatched('refresh_token_families', 'expires_at <= ?', now);
    // Tokens with no family row (pre-migration leftovers): remove once expired.
    this.deleteBatched(
      'refresh_tokens',
      'expires_at <= ? AND family_id NOT IN (SELECT family_id FROM refresh_token_families)',
      now,
    );
  }

  // ─────────────────────────────────────────────────────────────────────
  // Rate limiting (in-memory; resets on DO eviction — the hard security
  // boundaries are single-use challenges/codes/tokens, this is abuse padding)
  // ─────────────────────────────────────────────────────────────────────

  /** Checks the bucket without recording a hit. */
  checkRate(key: string, maxPerMinute: number): boolean {
    const now = Date.now();
    const timestamps = (this.rateBuckets.get(key) ?? []).filter((t) => now - t < 60_000);
    this.rateBuckets.set(key, timestamps);
    return timestamps.length < maxPerMinute;
  }

  /** Records a hit in the bucket. */
  recordRate(key: string): void {
    const now = Date.now();
    const timestamps = (this.rateBuckets.get(key) ?? []).filter((t) => now - t < 60_000);
    timestamps.push(now);
    this.rateBuckets.set(key, timestamps);
  }

  /** Checks and records in one step. */
  allowRate(key: string, maxPerMinute: number): boolean {
    if (!this.checkRate(key, maxPerMinute)) return false;
    this.recordRate(key);
    return true;
  }

  /** Lightweight rate limit for unauthenticated WebAuthn challenge creation. */
  allowLoginChallengeStart(ip: string | null, maxPerMinute = 60): boolean {
    return this.allowRate(`login_start:${ip ?? 'global'}`, maxPerMinute);
  }

  // ─────────────────────────────────────────────────────────────────────
  // Configuration
  // ─────────────────────────────────────────────────────────────────────

  /** Canonical origin: WEBAUTHN_ORIGIN > ISSUER origin > request origin. */
  expectedOrigin(request: Request): string {
    const configured = this.env.WEBAUTHN_ORIGIN?.trim() || this.issuerDerivedOrigin();
    if (configured) return configured.replace(/\/+$/, '');
    return new URL(request.url).origin;
  }

  private issuerDerivedOrigin(): string | null {
    const issuer = this.env.ISSUER?.trim();
    if (!issuer) return null;
    try {
      return new URL(issuer).origin;
    } catch {
      return null;
    }
  }

  /** Canonical WebAuthn RP ID: WEBAUTHN_RP_ID > expectedOrigin hostname. */
  rpID(request: Request): string {
    const configured = this.env.WEBAUTHN_RP_ID?.trim();
    if (configured) return configured;
    try {
      return new URL(this.expectedOrigin(request)).hostname;
    } catch {
      return new URL(request.url).hostname;
    }
  }

  issuer(request?: Request): string {
    const configured = this.env.ISSUER?.trim();
    if (configured) return configured.replace(/\/+$/, '');
    if (request) return new URL(request.url).origin;
    return 'http://localhost:8787';
  }

  issuerFixed(): boolean {
    return Boolean(this.env.ISSUER?.trim());
  }

  /** Returns a human-readable error when ISSUER is set but malformed. */
  issuerConfigurationError(): string | null {
    const configured = this.env.ISSUER?.trim();
    if (!configured) return null;
    try {
      const url = new URL(configured);
      if (url.protocol !== 'https:') return 'ISSUER must be an https:// URL';
      if (url.search || url.hash) return 'ISSUER must not contain a query or fragment';
      if (url.pathname !== '/' && url.pathname !== '') return 'ISSUER must not contain a path';
      return null;
    } catch {
      return 'ISSUER is not a valid URL';
    }
  }

  appName(): string {
    return this.env.APP_NAME?.trim() || 'Pocket ID Lite';
  }

  bootstrapSecretConfigured(): boolean {
    return Boolean(this.env.BOOTSTRAP_SECRET);
  }

  async verifyBootstrapToken(token: string): Promise<boolean> {
    const secret = this.env.BOOTSTRAP_SECRET;
    if (!secret) return false;
    const [expectedHash, actualHash] = await Promise.all([sha256Hex(secret), sha256Hex(token)]);
    return timingSafeEqualHex(expectedHash, actualHash);
  }

  ttlSeconds(
    key: keyof Pick<
      Env,
      | 'ACCESS_TOKEN_TTL_SECONDS'
      | 'ID_TOKEN_TTL_SECONDS'
      | 'REFRESH_TOKEN_TTL_SECONDS'
      | 'AUTH_CODE_TTL_SECONDS'
      | 'SESSION_TTL_SECONDS'
    >,
    fallback: number,
  ): number {
    const raw = this.env[key];
    const parsed = raw === undefined ? NaN : Number(raw);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
  }

  // ─────────────────────────────────────────────────────────────────────
  // Readiness
  // ─────────────────────────────────────────────────────────────────────

  readiness(): { ok: boolean; schema_version: number; signing_key: string | null; issuer_fixed: boolean; issuer_error: string | null } {
    let ok = false;
    let signingKey: string | null = null;
    let version = 0;
    try {
      this.oneRow('SELECT 1 AS x');
      version = schemaVersion(this.sql);
      signingKey = this.getActiveSigningKeyRecord()?.kid ?? null;
      // A DO that has not applied all expected migrations is not ready,
      // even if a signing key happens to exist (e.g. on a legacy DB).
      ok = signingKey !== null && version === SCHEMA_VERSION && this.issuerConfigurationError() === null;
    } catch {
      ok = false;
    }
    return {
      ok,
      schema_version: version,
      signing_key: signingKey,
      issuer_fixed: this.issuerFixed(),
      issuer_error: this.issuerConfigurationError(),
    };
  }

  // ─────────────────────────────────────────────────────────────────────
  // Users
  // ─────────────────────────────────────────────────────────────────────

  async userCount(): Promise<number> {
    const row = this.oneRow('SELECT COUNT(*) AS count FROM users');
    return row ? asNumber(row['count']) : 0;
  }

  /** The bootstrap setup has been consumed (guard row exists). */
  setupCompleted(): boolean {
    return Boolean(this.oneRow('SELECT 1 AS x FROM setup_guard WHERE id = 1'));
  }

  private insertUser(input: {
    username: string;
    firstName: string | null;
    lastName: string | null;
    email: string | null;
    isAdmin: boolean;
  }): string {
    const id = randomId('usr');
    const displayName = [input.firstName, input.lastName].filter(Boolean).join(' ').trim() || input.username;
    this.run(
      `INSERT INTO users (id, username, first_name, last_name, email, display_name, is_admin, disabled, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`,
      id,
      input.username,
      input.firstName,
      input.lastName,
      input.email,
      displayName,
      input.isAdmin ? 1 : 0,
      Date.now(),
    );
    return id;
  }

  private validateProfile(input: {
    firstName?: string | null;
    lastName?: string | null;
    email?: string | null;
    displayName?: string | null;
  }): void {
    validateShortText(input.firstName ?? null, 'invalid_first_name');
    validateShortText(input.lastName ?? null, 'invalid_last_name');
    validateShortText(input.displayName ?? null, 'invalid_display_name');
    validateEmail(input.email ?? null);
  }

  async createUser(input: {
    username: string;
    firstName?: string | null;
    lastName?: string | null;
    email?: string | null;
    isAdmin?: boolean;
  }): Promise<UserRecord> {
    const username = normalizeAndValidateUsername(input.username);
    const firstName = input.firstName?.trim() || null;
    const lastName = input.lastName?.trim() || null;
    const email = input.email?.trim() || null;
    this.validateProfile({ firstName, lastName, email });

    let id: string;
    try {
      id = this.insertUser({ username, firstName, lastName, email, isAdmin: input.isAdmin ?? false });
    } catch (error) {
      if (isUniqueViolation(error)) throw new ApiError(409, 'username_taken');
      throw error;
    }
    const row = this.oneRow('SELECT * FROM users WHERE id = ?', id);
    if (!row) throw new ApiError(500, 'user_create_failed');
    return mapUser(row);
  }

  /**
   * Creates the first admin atomically: the single-row `setup_guard` INSERT
   * and the user INSERT run in one SQLite transaction, so two concurrent
   * `/setup/account` requests can never both create an admin.
   */
  async createSetupAdmin(input: {
    username: string;
    firstName?: string | null;
    lastName?: string | null;
    email?: string | null;
  }): Promise<UserRecord> {
    const username = normalizeAndValidateUsername(input.username);
    const firstName = input.firstName?.trim() || null;
    const lastName = input.lastName?.trim() || null;
    const email = input.email?.trim() || null;
    this.validateProfile({ firstName, lastName, email });

    let id: string;
    try {
      id = this.state.storage.transactionSync(() => {
        const guardInserted = this.run(
          'INSERT OR IGNORE INTO setup_guard (id, completed_at) VALUES (1, ?)',
          Date.now(),
        );
        if (guardInserted === 0) {
          throw new ApiError(409, 'setup_already_completed', 'The first account already exists');
        }
        return this.insertUser({ username, firstName, lastName, email, isAdmin: true });
      });
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (isUniqueViolation(error)) throw new ApiError(409, 'username_taken');
      throw error;
    }
    const row = this.oneRow('SELECT * FROM users WHERE id = ?', id);
    if (!row) throw new ApiError(500, 'user_create_failed');
    return mapUser(row);
  }

  getUserById(id: string): UserRecord | null {
    const row = this.oneRow('SELECT * FROM users WHERE id = ?', id);
    return row ? mapUser(row) : null;
  }

  getUserByUsername(username: string): UserRecord | null {
    const row = this.oneRow('SELECT * FROM users WHERE username = ? COLLATE NOCASE', username);
    return row ? mapUser(row) : null;
  }

  listUsers(): UserRecord[] {
    return this.rows('SELECT * FROM users ORDER BY created_at ASC').map(mapUser);
  }

  /** Users plus their passkey counts in a single query (no N+1). */
  listUsersWithPasskeyCount(limit = 200, offset = 0): Array<UserRecord & { passkeyCount: number }> {
    const rows = this.rows(
      `SELECT u.*, (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count
       FROM users u ORDER BY u.created_at ASC, u.id ASC LIMIT ? OFFSET ?`,
      limit,
      offset,
    );
    return rows.map((row) => ({ ...mapUser(row), passkeyCount: asNumber(row['passkey_count']) }));
  }

  /** Throws when the change would leave zero enabled administrators. */
  private ensureAdminSurvives(excludeUserId: string): void {
    const row = this.oneRow(
      'SELECT COUNT(*) AS c FROM users WHERE is_admin = 1 AND disabled = 0 AND id != ?',
      excludeUserId,
    );
    if (!row || asNumber(row['c']) === 0) {
      throw new ApiError(409, 'last_admin', 'At least one enabled administrator must remain');
    }
  }

  private revokeCredentialsForUser(userId: string): void {
    const now = Date.now();
    this.run('DELETE FROM sessions WHERE user_id = ?', userId);
    this.run(
      'UPDATE refresh_token_families SET compromised_at = COALESCE(compromised_at, ?) WHERE user_id = ? AND compromised_at IS NULL',
      now,
      userId,
    );
    this.run('UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL', now, userId);
  }

  async updateUser(
    id: string,
    input: {
      username?: string;
      firstName?: string | null;
      lastName?: string | null;
      email?: string | null;
      displayName?: string | null;
      isAdmin?: boolean;
      disabled?: boolean;
    },
  ): Promise<UserRecord> {
    const existing = this.getUserById(id);
    if (!existing) throw new ApiError(404, 'user_not_found');

    const username = input.username?.trim() ?? existing.username;
    const firstName = input.firstName !== undefined ? input.firstName?.trim() || null : existing.firstName;
    const lastName = input.lastName !== undefined ? input.lastName?.trim() || null : existing.lastName;
    const email = input.email !== undefined ? input.email?.trim() || null : existing.email;
    const displayName =
      input.displayName !== undefined ? input.displayName?.trim() || null : existing.displayName;
    const isAdmin = input.isAdmin ?? existing.isAdmin;
    const disabled = input.disabled ?? existing.disabled;

    if (!isValidUsername(username)) throw new ApiError(400, 'invalid_username');
    this.validateProfile({ firstName, lastName, email, displayName });

    // Disabling an account or removing admin privileges must immediately
    // invalidate its existing sessions and refresh tokens.
    const revokeCredentials =
      (disabled && !existing.disabled) || (existing.isAdmin && !isAdmin);

    try {
      this.state.storage.transactionSync(() => {
        if (revokeCredentials && existing.isAdmin) {
          this.ensureAdminSurvives(id);
        }
        this.run(
          `UPDATE users SET username = ?, first_name = ?, last_name = ?, email = ?, display_name = ?, is_admin = ?, disabled = ? WHERE id = ?`,
          username,
          firstName,
          lastName,
          email,
          displayName,
          isAdmin ? 1 : 0,
          disabled ? 1 : 0,
          id,
        );
        if (revokeCredentials) {
          this.revokeCredentialsForUser(id);
        }
      });
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (isUniqueViolation(error)) throw new ApiError(409, 'username_taken');
      throw error;
    }
    const row = this.oneRow('SELECT * FROM users WHERE id = ?', id);
    if (!row) throw new ApiError(500, 'user_update_failed');
    return mapUser(row);
  }

  deleteUser(id: string): void {
    const existing = this.getUserById(id);
    if (!existing) throw new ApiError(404, 'user_not_found');
    this.state.storage.transactionSync(() => {
      if (existing.isAdmin && !existing.disabled) {
        this.ensureAdminSurvives(id);
      }
      // auth_codes / refresh_tokens / families have no FK: remove explicitly.
      // passkeys and sessions cascade via foreign keys.
      this.run('DELETE FROM auth_codes WHERE user_id = ?', id);
      this.run('DELETE FROM refresh_tokens WHERE user_id = ?', id);
      this.run('DELETE FROM refresh_token_families WHERE user_id = ?', id);
      this.run('DELETE FROM users WHERE id = ?', id);
    });
  }

  // ─────────────────────────────────────────────────────────────────────
  // Passkeys
  // ─────────────────────────────────────────────────────────────────────

  listPasskeysForUser(userId: string): PasskeyRecord[] {
    return this.rows('SELECT * FROM passkeys WHERE user_id = ? ORDER BY created_at ASC', userId).map(mapPasskey);
  }

  listAllPasskeys(): PasskeyRecord[] {
    return this.rows('SELECT * FROM passkeys ORDER BY created_at ASC').map(mapPasskey);
  }

  getPasskeyById(id: string): PasskeyRecord | null {
    const row = this.oneRow('SELECT * FROM passkeys WHERE id = ?', id);
    return row ? mapPasskey(row) : null;
  }

  getPasskeyByCredentialId(credentialId: string): PasskeyRecord | null {
    const row = this.oneRow('SELECT * FROM passkeys WHERE credential_id = ?', credentialId);
    return row ? mapPasskey(row) : null;
  }

  createPasskey(input: {
    userId: string;
    credentialId: string;
    publicKey: Bytes;
    counter: number;
    transports: string[];
    name?: string | null;
  }): PasskeyRecord {
    const id = randomId('pk');
    const now = Date.now();
    try {
      this.run(
        `INSERT INTO passkeys (id, user_id, credential_id, public_key, counter, transports, name, created_at, last_used_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
        id,
        input.userId,
        input.credentialId,
        toArrayBuffer(input.publicKey),
        input.counter,
        JSON.stringify(input.transports),
        input.name?.trim() || null,
        now,
      );
    } catch (error) {
      if (isUniqueViolation(error)) throw new ApiError(409, 'credential_already_registered');
      throw error;
    }
    const passkey = this.getPasskeyById(id);
    if (!passkey) throw new ApiError(500, 'passkey_create_failed');
    return passkey;
  }

  /**
   * Monotonic counter update: a late-arriving verification from an older
   * authentication can never roll the stored counter back.
   */
  updatePasskeyUsage(id: string, counter: number): void {
    const now = Date.now();
    if (counter > 0) {
      this.run('UPDATE passkeys SET counter = ?, last_used_at = ? WHERE id = ? AND counter < ?', counter, now, id, counter);
    }
    this.run('UPDATE passkeys SET last_used_at = ? WHERE id = ?', now, id);
  }

  deletePasskey(id: string): void {
    const passkey = this.getPasskeyById(id);
    if (!passkey) throw new ApiError(404, 'passkey_not_found');
    const user = this.getUserById(passkey.userId);
    if (user && user.isAdmin && !user.disabled) {
      const countRow = this.oneRow('SELECT COUNT(*) AS c FROM passkeys WHERE user_id = ?', user.id);
      if (countRow && asNumber(countRow['c']) <= 1) {
        // Last passkey of an enabled admin: only allow when another enabled
        // admin still has a passkey to sign in with.
        const others = this.oneRow(
          `SELECT COUNT(*) AS c FROM users u
           WHERE u.is_admin = 1 AND u.disabled = 0 AND u.id != ?
             AND EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = u.id)`,
          user.id,
        );
        if (!others || asNumber(others['c']) === 0) {
          throw new ApiError(
            409,
            'last_admin_passkey',
            'Cannot revoke the last passkey of the last enabled administrator; register another passkey or another admin first',
          );
        }
      }
    }
    this.run('DELETE FROM passkeys WHERE id = ?', id);
  }

  // ─────────────────────────────────────────────────────────────────────
  // Challenges (WebAuthn two-step flow)
  // ─────────────────────────────────────────────────────────────────────

  createChallenge(input: {
    type: ChallengeRecord['type'];
    challenge: string;
    userId?: string | null;
    name?: string | null;
    ttlSeconds?: number;
  }): ChallengeRecord {
    const id = randomId('chg');
    const now = Date.now();
    const expiresAt = now + (input.ttlSeconds ?? 300) * 1000;
    this.run(
      `INSERT INTO challenges (id, type, challenge, user_id, name, created_at, expires_at, consumed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
      id,
      input.type,
      input.challenge,
      input.userId ?? null,
      input.name ?? null,
      now,
      expiresAt,
    );
    const challenge = this.getChallengeById(id);
    if (!challenge) throw new ApiError(500, 'challenge_create_failed');
    return challenge;
  }

  getChallengeById(id: string): ChallengeRecord | null {
    const row = this.oneRow('SELECT * FROM challenges WHERE id = ?', id);
    return row ? mapChallenge(row) : null;
  }

  /** Single-use consumption: exactly one request can ever win this race. */
  consumeChallenge(id: string, type: ChallengeRecord['type']): ChallengeRecord | null {
    const now = Date.now();
    const updated = this.run(
      `UPDATE challenges SET consumed_at = ?
       WHERE id = ? AND type = ? AND consumed_at IS NULL AND expires_at > ?`,
      now,
      id,
      type,
      now,
    );
    if (updated !== 1) return null;
    return this.getChallengeById(id);
  }

  // ─────────────────────────────────────────────────────────────────────
  // OIDC clients
  // ─────────────────────────────────────────────────────────────────────

  listClients(limit = 500): ClientRecord[] {
    return this.rows('SELECT * FROM clients ORDER BY created_at ASC LIMIT ?', limit).map(mapClient);
  }

  getClientById(clientId: string): ClientRecord | null {
    const row = this.oneRow('SELECT * FROM clients WHERE client_id = ?', clientId);
    return row ? mapClient(row) : null;
  }

  async createClient(input: {
    name: string;
    redirectUris: string[];
    logoutUris?: string[];
    allowedScopes?: string[];
    publicClient?: boolean;
    secret?: string | null;
  }): Promise<{ client: ClientRecord; plainSecret: string | null }> {
    const name = input.name.trim();
    if (!name || name.length > 100) throw new ApiError(400, 'invalid_name');
    const redirectUris = validateUriList(input.redirectUris, 'redirect_uri');
    if (redirectUris.length === 0) throw new ApiError(400, 'missing_redirect_uri');
    const logoutUris = validateUriList(input.logoutUris ?? [], 'logout_uri');
    const allowedScopes = (input.allowedScopes ?? ['openid', 'profile', 'email'])
      .map((scope) => scope.trim())
      .filter(Boolean);
    if (allowedScopes.length === 0) throw new ApiError(400, 'invalid_scope');
    for (const scope of allowedScopes) {
      if (!ALLOWED_SCOPES.has(scope)) {
        throw new ApiError(400, 'invalid_scope', `Unsupported scope: ${scope}`);
      }
    }
    const publicClient = input.publicClient ?? true;
    const clientId = randomId('client', 16);
    const plainSecret = publicClient ? null : input.secret ?? randomToken(32);

    const now = Date.now();
    this.run(
      `INSERT INTO clients (client_id, client_secret_hash, name, redirect_uris, logout_uris, allowed_scopes, public_client, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      clientId,
      plainSecret ? await sha256Hex(plainSecret) : null,
      name,
      JSON.stringify(redirectUris),
      JSON.stringify(logoutUris),
      JSON.stringify(allowedScopes),
      publicClient ? 1 : 0,
      now,
    );
    const client = this.getClientById(clientId);
    if (!client) throw new ApiError(500, 'client_create_failed');
    return { client, plainSecret };
  }

  async rotateClientSecret(clientId: string): Promise<{ client: ClientRecord; plainSecret: string }> {
    const client = this.getClientById(clientId);
    if (!client) throw new ApiError(404, 'client_not_found');
    if (client.publicClient) throw new ApiError(400, 'client_is_public');
    const plainSecret = randomToken(32);
    this.run('UPDATE clients SET client_secret_hash = ? WHERE client_id = ?', await sha256Hex(plainSecret), clientId);
    const updated = this.getClientById(clientId);
    if (!updated) throw new ApiError(500, 'client_update_failed');
    return { client: updated, plainSecret };
  }

  async verifyClientSecret(client: ClientRecord, secret: unknown): Promise<boolean> {
    if (client.publicClient) return true;
    if (typeof secret !== 'string' || secret.length === 0) return false;
    if (!client.clientSecretHash) return false;
    const hash = await sha256Hex(secret);
    return timingSafeEqualHex(hash, client.clientSecretHash);
  }

  deleteClient(clientId: string): void {
    const client = this.getClientById(clientId);
    if (!client) throw new ApiError(404, 'client_not_found');
    this.state.storage.transactionSync(() => {
      this.run('DELETE FROM auth_codes WHERE client_id = ?', clientId);
      this.run('DELETE FROM refresh_tokens WHERE client_id = ?', clientId);
      this.run('DELETE FROM refresh_token_families WHERE client_id = ?', clientId);
      this.run('DELETE FROM clients WHERE client_id = ?', clientId);
    });
  }

  /** Per-user×client consent record (upstream's `hasAlreadyAuthorizedClient` logic). */
  hasConsented(userId: string, clientId: string): boolean {
    return Boolean(
      this.oneRow('SELECT 1 AS x FROM client_consents WHERE user_id = ? AND client_id = ?', userId, clientId),
    );
  }

  recordConsent(userId: string, clientId: string): void {
    this.run(
      'INSERT OR IGNORE INTO client_consents (user_id, client_id, created_at) VALUES (?, ?, ?)',
      userId,
      clientId,
      Date.now(),
    );
  }

  // ─────────────────────────────────────────────────────────────────────
  // Sessions
  // ─────────────────────────────────────────────────────────────────────

  async createSession(
    userId: string,
    authTimeSeconds?: number,
    ttlSeconds?: number,
  ): Promise<{ sessionId: string; expiresAt: number }> {
    const sessionId = newSessionId();
    const idHash = await hashSessionId(sessionId);
    const now = Date.now();
    const authTime = authTimeSeconds ?? Math.floor(now / 1000);
    const expiresAt = now + (ttlSeconds ?? this.ttlSeconds('SESSION_TTL_SECONDS', 2592000)) * 1000;
    this.run(
      'INSERT INTO sessions (id_hash, user_id, auth_time, created_at, expires_at) VALUES (?, ?, ?, ?, ?)',
      idHash,
      userId,
      authTime,
      now,
      expiresAt,
    );
    return { sessionId, expiresAt };
  }

  /**
   * Session lookup. Disabled accounts never resolve to a user: revocation
   * takes effect immediately, not when the session cookie happens to expire.
   */
  async getUserBySessionId(sessionId: string | null): Promise<UserRecord | null> {
    if (!sessionId) return null;
    const idHash = await hashSessionId(sessionId);
    const now = Date.now();
    const row = this.oneRow(
      `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.id_hash = ? AND s.expires_at > ? AND u.disabled = 0`,
      idHash,
      now,
    );
    return row ? mapUser(row) : null;
  }

  /** Returns the user plus the full session record (needed for the real `auth_time`). */
  async getSessionWithUserBySessionId(
    sessionId: string | null,
  ): Promise<{ user: UserRecord; session: SessionRecord } | null> {
    if (!sessionId) return null;
    const idHash = await hashSessionId(sessionId);
    const now = Date.now();
    const sessionRow = this.oneRow('SELECT * FROM sessions WHERE id_hash = ? AND expires_at > ?', idHash, now);
    if (!sessionRow) return null;
    const session = mapSession(sessionRow);
    const user = this.getUserById(session.userId);
    if (!user || user.disabled) return null;
    return { user, session };
  }

  deleteSession(sessionId: string | null): Promise<void> {
    return hashSessionIdOr(sessionId).then((idHash) => {
      if (idHash) this.run('DELETE FROM sessions WHERE id_hash = ?', idHash);
    });
  }

  // ─────────────────────────────────────────────────────────────────────
  // Authorization codes
  // ─────────────────────────────────────────────────────────────────────

  async createAuthCode(input: {
    clientId: string;
    userId: string;
    redirectUri: string;
    scope: string;
    codeChallenge: string | null;
    codeChallengeMethod: string | null;
    nonce?: string | null;
    /** Unix seconds of the original authentication; carried into issued tokens. */
    authTime: number;
    ttlSeconds?: number;
  }): Promise<{ code: string; record: AuthCodeRecord }> {
    const code = randomToken(32);
    const codeHash = await sha256Hex(code);
    const now = Date.now();
    const expiresAt = now + (input.ttlSeconds ?? this.ttlSeconds('AUTH_CODE_TTL_SECONDS', 300)) * 1000;
    this.run(
      `INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, auth_time, created_at, expires_at, consumed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      codeHash,
      input.clientId,
      input.userId,
      input.redirectUri,
      input.scope,
      input.codeChallenge,
      input.codeChallengeMethod,
      input.nonce ?? null,
      input.authTime,
      now,
      expiresAt,
    );
    const record = this.getAuthCodeByHash(codeHash);
    if (!record) throw new ApiError(500, 'code_create_failed');
    return { code, record };
  }

  getAuthCodeByHash(codeHash: string): AuthCodeRecord | null {
    const row = this.oneRow('SELECT * FROM auth_codes WHERE code_hash = ?', codeHash);
    return row ? mapAuthCode(row) : null;
  }

  /**
   * Non-destructive read of a live, client-bound code. Used to validate
   * redirect_uri and PKCE BEFORE the code is consumed: a client bug (or an
   * attacker with a stolen code but no verifier) must not burn the grant.
   */
  async peekAuthCode(code: string, clientId: string): Promise<AuthCodeRecord | null> {
    const codeHash = await sha256Hex(code);
    const now = Date.now();
    const row = this.oneRow(
      'SELECT * FROM auth_codes WHERE code_hash = ? AND client_id = ? AND consumed_at IS NULL AND expires_at > ?',
      codeHash,
      clientId,
      now,
    );
    return row ? mapAuthCode(row) : null;
  }

  /**
   * Atomically consumes the code and creates the first refresh token of a
   * new family in one transaction: either both happen or neither does.
   */
  async consumeAuthCodeWithRefreshToken(input: {
    code: string;
    clientId: string;
    redirectUri: string;
    refreshTtlSeconds: number;
  }): Promise<{ record: AuthCodeRecord; refreshToken: string } | null> {
    const codeHash = await sha256Hex(input.code);
    const refreshToken = randomToken(48);
    const tokenHash = await sha256Hex(refreshToken);
    const familyId = randomId('rtf', 16);
    const now = Date.now();
    const refreshExpiresAt = now + input.refreshTtlSeconds * 1000;

    return this.state.storage.transactionSync((): { record: AuthCodeRecord; refreshToken: string } | null => {
      const updated = this.run(
        `UPDATE auth_codes SET consumed_at = ?
         WHERE code_hash = ? AND client_id = ? AND redirect_uri = ? AND consumed_at IS NULL AND expires_at > ?`,
        now,
        codeHash,
        input.clientId,
        input.redirectUri,
        now,
      );
      if (updated !== 1) return null;
      const row = this.oneRow('SELECT * FROM auth_codes WHERE code_hash = ?', codeHash);
      if (!row) return null;
      const record = mapAuthCode(row);
      this.run(
        `INSERT INTO refresh_token_families (family_id, client_id, user_id, created_at, expires_at, compromised_at)
         VALUES (?, ?, ?, ?, ?, NULL)`,
        familyId,
        record.clientId,
        record.userId,
        now,
        refreshExpiresAt,
      );
      this.run(
        `INSERT INTO refresh_tokens (token_hash, client_id, user_id, scope, auth_time, family_id, created_at, expires_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
        tokenHash,
        record.clientId,
        record.userId,
        record.scope,
        record.authTime,
        familyId,
        now,
        refreshExpiresAt,
      );
      return { record, refreshToken };
    });
  }

  // ─────────────────────────────────────────────────────────────────────
  // Refresh tokens (rotating, family-based replay detection)
  // ─────────────────────────────────────────────────────────────────────

  private markFamilyCompromised(familyId: string): void {
    if (!familyId) return;
    const now = Date.now();
    this.run(
      'UPDATE refresh_token_families SET compromised_at = COALESCE(compromised_at, ?) WHERE family_id = ?',
      now,
      familyId,
    );
    this.run('UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL', now, familyId);
  }

  /**
   * Non-destructive read of a live refresh token. Presenting a token that
   * was already rotated (or expired) marks the entire family compromised —
   * replay detection — and returns null.
   */
  async peekRefreshToken(token: string, clientId: string): Promise<RefreshTokenRecord | null> {
    const tokenHash = await sha256Hex(token);
    const now = Date.now();
    const row = this.oneRow('SELECT * FROM refresh_tokens WHERE token_hash = ? AND client_id = ?', tokenHash, clientId);
    if (!row) return null;
    const record = mapRefreshToken(row);
    if (record.revokedAt !== null || record.expiresAt <= now) {
      this.markFamilyCompromised(record.familyId);
      return null;
    }
    return record;
  }

  /**
   * Commits a rotation: CAS-revoke the old token, verify the family is not
   * compromised, and insert the successor token — all in one transaction,
   * so no interleaving replay can leave a "revoked family with a live
   * successor" behind.
   */
  async commitRefreshRotation(
    token: string,
    clientId: string,
    ttlSeconds: number,
  ): Promise<{ newToken: string } | null> {
    const tokenHash = await sha256Hex(token);
    const newToken = randomToken(48);
    const newTokenHash = await sha256Hex(newToken);
    const now = Date.now();
    const newExpiresAt = now + ttlSeconds * 1000;

    return this.state.storage.transactionSync((): { newToken: string } | null => {
      const row = this.oneRow('SELECT * FROM refresh_tokens WHERE token_hash = ? AND client_id = ?', tokenHash, clientId);
      if (!row) return null;
      const familyId = asString(row['family_id']);
      const cas = this.run(
        `UPDATE refresh_tokens SET revoked_at = ?
         WHERE token_hash = ? AND client_id = ? AND revoked_at IS NULL AND expires_at > ?`,
        now,
        tokenHash,
        clientId,
        now,
      );
      if (cas !== 1) {
        this.markFamilyCompromised(familyId);
        return null;
      }
      const family = this.oneRow('SELECT * FROM refresh_token_families WHERE family_id = ?', familyId);
      const compromised = !family || (family['compromised_at'] !== null && family['compromised_at'] !== undefined);
      if (compromised) {
        this.markFamilyCompromised(familyId);
        return null;
      }
      this.run(
        `INSERT INTO refresh_tokens (token_hash, client_id, user_id, scope, auth_time, family_id, created_at, expires_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
        newTokenHash,
        clientId,
        asString(row['user_id']),
        asString(row['scope']),
        asNumber(row['auth_time']),
        familyId,
        now,
        newExpiresAt,
      );
      this.run(
        'UPDATE refresh_token_families SET expires_at = MAX(expires_at, ?) WHERE family_id = ?',
        newExpiresAt,
        familyId,
      );
      return { newToken };
    });
  }

  /**
   * RFC 7009 revocation, bound to the authenticated client: a client can
   * only revoke tokens that belong to it. Revoking any member kills the
   * whole family.
   */
  async revokeRefreshToken(token: string, clientId: string): Promise<void> {
    const tokenHash = await sha256Hex(token);
    const row = this.oneRow('SELECT * FROM refresh_tokens WHERE token_hash = ? AND client_id = ?', tokenHash, clientId);
    if (!row) return;
    const familyId = asString(row['family_id']);
    this.markFamilyCompromised(familyId);
  }

  // ─────────────────────────────────────────────────────────────────────
  // Signing keys
  // ─────────────────────────────────────────────────────────────────────

  private getActiveSigningKeyRecord(): SigningKeyRecord | null {
    const row = this.oneRow('SELECT * FROM signing_keys WHERE retired_at IS NULL ORDER BY created_at DESC LIMIT 1');
    return row ? mapSigningKey(row) : null;
  }

  /** Keys still valid for verification: active, or retired but inside the retention window. */
  private verifiableKeyFilter(now: number): string {
    return `(retired_at IS NULL OR purge_at IS NULL OR purge_at > ${now})`;
  }

  async getOrCreateSigningKeyPair(): Promise<JwtSigningKeyPair> {
    const record = this.getActiveSigningKeyRecord();
    if (record) {
      const cached = this.keyCache.get(record.kid);
      if (cached) return cached;
      const privateKey = await importPrivateJwk(JSON.parse(record.privateKeyJwk) as JsonWebKey);
      const publicKey = await importPublicJwk(JSON.parse(record.publicKeyJwk) as JsonWebKey);
      const pair: JwtSigningKeyPair = {
        kid: record.kid,
        privateKey,
        publicKey,
        privateJwk: JSON.parse(record.privateKeyJwk) as JsonWebKey,
        publicJwk: JSON.parse(record.publicKeyJwk) as JsonWebKey,
      };
      this.keyCache.set(record.kid, pair);
      return pair;
    }

    const kid = `key_${new Date().toISOString().slice(0, 10).replace(/-/g, '')}_${randomToken(6)}`;
    const pair = await generateJwtKeyPair(kid);
    this.run(
      `INSERT INTO signing_keys (kid, private_key_jwk, public_key_jwk, created_at, retired_at, purge_at)
       VALUES (?, ?, ?, ?, NULL, NULL)`,
      kid,
      JSON.stringify(pair.privateJwk),
      JSON.stringify(pair.publicJwk),
      Date.now(),
    );
    this.keyCache.set(kid, pair);
    return pair;
  }

  /**
   * Rotates the signing key. The previous key stops signing immediately but
   * stays in the JWKS (and keeps verifying tokens) until `retentionSeconds`
   * have passed, so already-issued tokens remain valid.
   */
  async rotateSigningKey(retentionSeconds: number): Promise<{ previousKid: string | null; kid: string }> {
    const previous = this.getActiveSigningKeyRecord();
    const kid = `key_${new Date().toISOString().slice(0, 10).replace(/-/g, '')}_${randomToken(6)}`;
    const pair = await generateJwtKeyPair(kid);
    const now = Date.now();
    const purgeAt = now + retentionSeconds * 1000;
    this.state.storage.transactionSync(() => {
      if (previous) {
        this.run(
          'UPDATE signing_keys SET retired_at = ?, purge_at = ? WHERE kid = ? AND retired_at IS NULL',
          now,
          purgeAt,
          previous.kid,
        );
      }
      this.run(
        `INSERT INTO signing_keys (kid, private_key_jwk, public_key_jwk, created_at, retired_at, purge_at)
         VALUES (?, ?, ?, ?, NULL, NULL)`,
        kid,
        JSON.stringify(pair.privateJwk),
        JSON.stringify(pair.publicJwk),
        now,
      );
    });
    this.keyCache.set(kid, pair);
    return { previousKid: previous?.kid ?? null, kid };
  }

  async getPublicJwks(): Promise<{ keys: ReturnType<typeof publicJwksEntry>[] }> {
    const now = Date.now();
    const records = this.rows(
      `SELECT * FROM signing_keys WHERE ${this.verifiableKeyFilter(now)} ORDER BY created_at ASC`,
    ).map(mapSigningKey);
    return {
      keys: records.map((record) => publicJwksEntry(record.kid, JSON.parse(record.publicKeyJwk) as JsonWebKey)),
    };
  }

  async getVerificationKey(kid: string): Promise<CryptoKey | null> {
    const now = Date.now();
    const row = this.oneRow(
      `SELECT * FROM signing_keys WHERE kid = ? AND ${this.verifiableKeyFilter(now)}`,
      kid,
    );
    if (!row) return null;
    const record = mapSigningKey(row);
    return importPublicJwk(JSON.parse(record.publicKeyJwk) as JsonWebKey);
  }
}

async function hashSessionIdOr(sessionId: string | null): Promise<string | null> {
  if (!sessionId) return null;
  return hashSessionId(sessionId);
}
