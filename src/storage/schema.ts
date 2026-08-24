import type { SqlStorage } from '@cloudflare/workers-types';

/**
 * Versioned, transactional schema migrations for the SQLite-backed Durable
 * Object.
 *
 * Design rules (learned the hard way — see the production review):
 *
 * 1. Every migration has a monotonically increasing version and runs at most
 *    once, recorded in `schema_migrations`.
 * 2. Every migration runs inside a single SQLite transaction, so a failed
 *    migration never leaves the schema half-upgraded.
 * 3. Column additions (`ensureColumn`) always happen BEFORE any index is
 *    created on that column. The old code created
 *    `idx_refresh_tokens_family_id` before making sure the column existed on
 *    legacy databases, which permanently broke DO activation.
 * 4. Destructive migrations are avoided; backfills are idempotent.
 *
 * Legacy databases (created by pre-versioning code) have all tables but no
 * `schema_migrations` rows, so migrations 1..N replay safely: the CREATE
 * statements are IF NOT EXISTS and the backfills are conditional.
 */

/** The schema version this build expects to be applied. Exported so `/readyz` can
 * reject a DO whose migrations are not at the expected version. */
export const SCHEMA_VERSION = 4;

function ensureColumn(sql: SqlStorage, table: string, column: string, ddl: string): void {
  const columns = sql.exec(`PRAGMA table_info(${table})`).toArray() as Array<Record<string, SqlStorageValue>>;
  if (columns.some((row) => row['name'] === column)) return;
  sql.exec(`ALTER TABLE ${table} ADD COLUMN ${ddl}`);
}

/** Runs `fn` inside a transaction; falls back to running it directly when no transaction provider is available. */
type TransactionRunner = (fn: () => void) => void;

function migrate1Base(sql: SqlStorage): void {
  // Single-row guard that makes first-admin bootstrap creation atomic.
  sql.exec(`
    CREATE TABLE IF NOT EXISTS setup_guard (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      completed_at INTEGER NOT NULL
    );
  `);

  sql.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      first_name TEXT,
      last_name TEXT,
      email TEXT COLLATE NOCASE,
      display_name TEXT,
      is_admin INTEGER NOT NULL DEFAULT 0,
      disabled INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );
  `);

  sql.exec(`
    CREATE TABLE IF NOT EXISTS passkeys (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      credential_id TEXT NOT NULL UNIQUE,
      public_key BLOB NOT NULL,
      counter INTEGER NOT NULL DEFAULT 0,
      transports TEXT,
      name TEXT,
      created_at INTEGER NOT NULL,
      last_used_at INTEGER
    );
  `);
  sql.exec('CREATE INDEX IF NOT EXISTS idx_passkeys_user_id ON passkeys(user_id);');

  sql.exec(`
    CREATE TABLE IF NOT EXISTS clients (
      client_id TEXT PRIMARY KEY,
      client_secret_hash TEXT,
      name TEXT NOT NULL,
      redirect_uris TEXT NOT NULL,
      logout_uris TEXT NOT NULL DEFAULT '[]',
      allowed_scopes TEXT NOT NULL,
      public_client INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );
  `);
  ensureColumn(sql, 'clients', 'logout_uris', "logout_uris TEXT NOT NULL DEFAULT '[]'");

  sql.exec(`
    CREATE TABLE IF NOT EXISTS auth_codes (
      code_hash TEXT PRIMARY KEY,
      client_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      redirect_uri TEXT NOT NULL,
      scope TEXT NOT NULL,
      code_challenge TEXT,
      code_challenge_method TEXT,
      nonce TEXT,
      auth_time INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      consumed_at INTEGER
    );
  `);
  sql.exec('CREATE INDEX IF NOT EXISTS idx_auth_codes_expires_at ON auth_codes(expires_at);');
  ensureColumn(sql, 'auth_codes', 'auth_time', 'auth_time INTEGER NOT NULL DEFAULT 0');
  sql.exec('UPDATE auth_codes SET auth_time = created_at / 1000 WHERE auth_time = 0');

  sql.exec(`
    CREATE TABLE IF NOT EXISTS refresh_tokens (
      token_hash TEXT PRIMARY KEY,
      client_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      scope TEXT NOT NULL,
      auth_time INTEGER NOT NULL DEFAULT 0,
      family_id TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      revoked_at INTEGER
    );
  `);
  sql.exec('CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires_at ON refresh_tokens(expires_at);');
  // CRITICAL: the column must exist on legacy databases before the index is
  // created, otherwise activation fails with "no such column: family_id".
  ensureColumn(sql, 'refresh_tokens', 'auth_time', 'auth_time INTEGER NOT NULL DEFAULT 0');
  sql.exec('UPDATE refresh_tokens SET auth_time = created_at / 1000 WHERE auth_time = 0');
  ensureColumn(sql, 'refresh_tokens', 'family_id', "family_id TEXT NOT NULL DEFAULT ''");
  sql.exec('CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family_id ON refresh_tokens(family_id);');

  sql.exec(`
    CREATE TABLE IF NOT EXISTS sessions (
      id_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      auth_time INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );
  `);
  sql.exec('CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);');
  sql.exec('CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);');
  ensureColumn(sql, 'sessions', 'auth_time', 'auth_time INTEGER NOT NULL DEFAULT 0');
  sql.exec('UPDATE sessions SET auth_time = created_at / 1000 WHERE auth_time = 0');

  sql.exec(`
    CREATE TABLE IF NOT EXISTS signing_keys (
      kid TEXT PRIMARY KEY,
      private_key_jwk TEXT NOT NULL,
      public_key_jwk TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      retired_at INTEGER
    );
  `);

  sql.exec(`
    CREATE TABLE IF NOT EXISTS challenges (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL CHECK (type IN ('register', 'login')),
      challenge TEXT NOT NULL,
      user_id TEXT,
      name TEXT,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      consumed_at INTEGER
    );
  `);
  sql.exec('CREATE INDEX IF NOT EXISTS idx_challenges_expires_at ON challenges(expires_at);');
}

function migrate2RefreshFamilies(sql: SqlStorage): void {
  /**
   * Refresh-token rotation families. A family row outlives its revoked member
   * tokens so that replay detection (revoked-token tombstones) survives
   * cleanup: a family is only removable once it is fully expired.
   */
  sql.exec(`
    CREATE TABLE IF NOT EXISTS refresh_token_families (
      family_id TEXT PRIMARY KEY,
      client_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      compromised_at INTEGER
    );
  `);
  sql.exec('CREATE INDEX IF NOT EXISTS idx_refresh_families_expires_at ON refresh_token_families(expires_at);');
  sql.exec('CREATE INDEX IF NOT EXISTS idx_refresh_families_user_id ON refresh_token_families(user_id);');
  sql.exec('CREATE INDEX IF NOT EXISTS idx_refresh_families_client_id ON refresh_token_families(client_id);');

  // Legacy rows may have family_id = '' (pre-family schema): give each its own
  // family keyed by token hash so backfill is deterministic.
  sql.exec("UPDATE refresh_tokens SET family_id = token_hash WHERE family_id = ''");
  sql.exec(`
    INSERT OR IGNORE INTO refresh_token_families (family_id, client_id, user_id, created_at, expires_at, compromised_at)
    SELECT r.family_id, r.client_id, r.user_id, MIN(r.created_at), MAX(r.expires_at), NULL
    FROM refresh_tokens r
    WHERE r.family_id != ''
    GROUP BY r.family_id, r.client_id, r.user_id
  `);
}

function migrate3SigningKeyPurge(sql: SqlStorage): void {
  /**
   * `purge_at` separates "stopped signing with this key" (retired_at) from
   * "safe to remove from JWKS" (purge_at). Retired keys keep verifying
   * already-issued tokens until the retention window passes, so rotation does
   * not invalidate live tokens.
   */
  ensureColumn(sql, 'signing_keys', 'purge_at', 'purge_at INTEGER');
}

function migrate4ClientConsents(sql: SqlStorage): void {
  /**
   * Per-user, per-client consent records (upstream's
   * `hasAlreadyAuthorizedClient` logic): the consent screen is shown once per
   * user×client pair unless the request carries `prompt=consent`. Rows cascade
   * away with their user or client.
   */
  sql.exec(`
    CREATE TABLE IF NOT EXISTS client_consents (
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
      created_at INTEGER NOT NULL,
      PRIMARY KEY (user_id, client_id)
    );
  `);
}

const MIGRATIONS: Array<{ version: number; run: (sql: SqlStorage) => void }> = [
  { version: 1, run: migrate1Base },
  { version: 2, run: migrate2RefreshFamilies },
  { version: 3, run: migrate3SigningKeyPurge },
  { version: 4, run: migrate4ClientConsents },
];

export function initSchema(sql: SqlStorage, runInTransaction: TransactionRunner): void {
  sql.exec('PRAGMA foreign_keys = ON;');

  sql.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      applied_at INTEGER NOT NULL
    );
  `);

  const applied = new Set(
    (sql.exec('SELECT version FROM schema_migrations').toArray() as Array<Record<string, SqlStorageValue>>).map(
      (row) => asNumber(row['version']),
    ),
  );

  for (const migration of MIGRATIONS) {
    if (applied.has(migration.version)) continue;
    runInTransaction(() => {
      // Re-check inside the transaction: concurrent DO activations must not
      // double-apply a migration.
      const already = sql
        .exec('SELECT 1 AS x FROM schema_migrations WHERE version = ?', migration.version)
        .toArray();
      if (already.length > 0) return;
      migration.run(sql);
      sql.exec('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', migration.version, Date.now());
    });
  }
}

/** The highest applied migration version, or 0 when no migration has run. */
export function schemaVersion(sql: SqlStorage): number {
  const rows = sql.exec('SELECT MAX(version) AS v FROM schema_migrations').toArray() as Array<
    Record<string, SqlStorageValue>
  >;
  return rows[0] ? asNumber(rows[0]['v']) : 0;
}

function asNumber(value: SqlStorageValue | undefined): number {
  return typeof value === 'number' ? value : 0;
}
