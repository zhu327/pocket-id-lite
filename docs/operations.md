# Operations runbook

Production operating procedures for Pocket ID Lite. All identity state
(users, passkeys, OIDC clients, sessions, refresh tokens, signing keys) lives
in **one SQLite database inside one Durable Object** (`AuthDO("main")`).
Everything below follows from that single fact.

## 1. Deployment

### Required production configuration

```bash
npx wrangler secret put BOOTSTRAP_SECRET   # openssl rand -base64 32
npx wrangler deploy
```

| Variable | Required | Notes |
| --- | --- | --- |
| `BOOTSTRAP_SECRET` | yes (once) | Unlocks `/setup` before the first account exists. **Delete or rotate it after bootstrap.** |
| `ISSUER` | **yes** | Canonical `https://auth.example.com` — scheme + host only, no path/query/fragment. Requests arriving on any other host get a 308 redirect to it. `/readyz` fails on malformed values. |
| `WEBAUTHN_ORIGIN` | optional | Defaults to the ISSUER origin. Set only if the WebAuthn origin differs. |
| `WEBAUTHN_RP_ID` | optional | Defaults to the WEBAUTHN_ORIGIN hostname. |
| `APP_NAME` | optional | UI name. |

Why `ISSUER` matters: issuer, discovery URLs, JWKS URL and the WebAuthn RP
identity are all derived from it. Leaving it unset (request-origin fallback)
means a worker reachable under several hostnames would mint tokens with
inconsistent issuers and passkeys bound to the wrong RP.

### Deploy with quality gates

`npm run deploy` runs the type check and the full test suite before
`wrangler deploy`. Never deploy with `wrangler deploy` directly.

### Post-deploy verification (every release)

```bash
curl -fsS https://auth.example.com/livez        # Worker alive
curl -fsS https://auth.example.com/readyz       # DO + SQLite + signing key + issuer config
curl -fsS https://auth.example.com/.well-known/openid-configuration
curl -fsS https://auth.example.com/.well-known/jwks.json
```

`/readyz` returns 503 when SQLite is unreachable, migrations are not applied,
the active signing key is missing, or `ISSUER` is misconfigured. Then run one
manual login (or a client smoke test: authorize → token → userinfo).

### Rollbacks

Worker code can be rolled back (`wrangler rollback` or the dashboard), but
Durable Object schema migrations are **forward-only**. Migration policy:

- Migrations are additive (new tables/columns only) and versioned in
  `src/storage/schema.ts` under `schema_migrations`.
- After any release that includes a migration, verify `/readyz` reports the
  expected `schema_version` before declaring the deploy healthy.
- If a release must be rolled back after a migration ran, verify the old code
  tolerates the new columns (all migrations in this repo are additive, so old
  code ignores new columns safely).

## 2. Backups and disaster recovery

Cloudflare provides point-in-time recovery (PITR) for SQLite-backed Durable
Objects. Because this deployment keeps everything in one DO, one bookmark
covers the whole identity system.

### Backup procedure (weekly, or before risky changes)

1. Record the current restore point:
   ```bash
   npx wrangler durable-object backup bookmark \
     --account-id <ACCOUNT_ID> \
     --namespace-id <AUTH_NAMESPACE_ID> \
     --name "weekly-$(date +%F)"
   ```
2. Record alongside the bookmark (in your password manager / ops notes):
   - bookmark name and timestamp,
   - Worker name and deployment version (`wrangler deployments list`),
   - schema version (`curl -s $ISSUER/readyz | jq .schema_version`),
   - Cloudflare account ID and DO namespace ID.
3. Verify the bookmark shows up in the dashboard (Storage & Databases →
   Durable Objects → Backups).

### Recovery procedure (target RTO: 1 hour)

1. Restore the bookmark to a **staging** Worker first (see Cloudflare docs on
   restoring DO backups); never test directly against production data.
2. After restore, run the acceptance checks:
   ```bash
   curl -fsS https://staging.example.com/readyz   # must be ok + expected schema_version
   ```
   plus in the DO SQLite console (dashboard → DO → SQL):
   ```sql
   PRAGMA integrity_check;
   PRAGMA foreign_key_check;
   SELECT version FROM schema_migrations;
   ```
3. Verify the JWKS matches the restored signing key: fetch
   `/.well-known/jwks.json` and confirm the `kid`s are unchanged — otherwise
   every previously issued JWT stops validating.
4. Run an OIDC smoke test (login + authorize + token).
5. Only then repeat the restore against production.

### What is lost / kept on restore

- Everything up to the bookmark timestamp is kept.
- Sessions and refresh tokens issued after the bookmark become invalid —
  users simply re-authenticate with their passkeys.
- If the restore point predates a signing-key rotation, tokens signed by the
  newer key will fail validation after the old JWKS is restored; clients
  re-authenticate.

Define your own RPO by bookmark frequency; weekly bookmarks give a 7-day RPO.
Do a restore drill at least quarterly.

## 3. Signing key lifecycle

- One active key signs all tokens. `POST /admin/api/signing-keys/rotate`
  (button in the admin UI → Deployment) retires it and creates a successor.
- The retired key remains in the JWKS and keeps verifying tokens for the
  longest token TTL + 24 h (`purge_at`), then disappears automatically.
- Rotate immediately (and revoke refresh tokens by disabling/re-enabling
  affected users, which kills their sessions and refresh families) if you
  suspect the DO storage was exposed.
- The private key never leaves DO storage; there is no export path. The
  backup bookmarks above are the only recovery mechanism for the key material.

## 4. Monitoring & alerting

Observability is enabled in `wrangler.jsonc`. Logs are structured JSON with
`request_id`; expected 4xx are `warn` events (`request_rejected`), unexpected
errors are `error` events (`request_failed`).

Recommended alerts (via `wrangler tail` → Logpush → your platform):

| Signal | Alert when |
| --- | --- |
| `request_failed` (5xx) rate | > 1% over 5 min |
| token endpoint latency | p95 > 500 ms |
| `request_rejected` with `code=invalid_grant` spikes | possible token/code replay attacks |
| `/readyz` | non-200 |
| DO storage size | sustained growth beyond a few hundred MB |
| 429 rate-limited responses | abuse or a misbehaving RP |

Use Cloudflare's dashboard Workers metrics (requests, errors, CPU) for the
Worker, and Durable Objects metrics for the DO.

## 5. Abuse protection

- In-DO rate limits (in-memory, reset on eviction — padding, not a boundary):
  login challenge creation, bootstrap attempts, token endpoint failures.
- For internet-facing production, additionally enable Cloudflare WAF / Rate
  Limiting rules on `/passkey/*`, `/oauth/token`, `/setup/*` keyed by source
  IP with a managed challenge on abuse.
- All challenges, authorization codes and refresh tokens are single-use; a
  replayed refresh token revokes its whole rotation family.

## 6. Bootstrap secret hygiene

1. Set `BOOTSTRAP_SECRET` (`wrangler secret put`).
2. Visit `/setup`, type the secret into the form (it is submitted in the POST
   body only — never appears in URLs or logs).
3. Create the first admin, register a passkey.
4. **Remove the secret** so `/setup` can never be replayed:
   ```bash
   # secrets cannot be deleted, only overwritten — clobber it with a random
   # value that nobody knows, or an empty-ish unusable one:
   npx wrangler secret put BOOTSTRAP_SECRET   # enter: disabled
   ```
   The setup page is also permanently disabled once the `setup_guard` row
   exists, but removing the secret is defense in depth.

## 7. Incident response quick actions

| Scenario | Action |
| --- | --- |
| Compromised user account | Admin UI → disable the user (immediately kills sessions + refresh families) → revoke their passkeys → re-enable when clean |
| Stolen refresh token (client-side leak) | It self-revokes on next rotation; or revoke from the client via `/oauth/revoke` |
| Suspected signing key compromise | Rotate key (admin UI), disable/re-enable users to kill refresh families |
| Corrupt/failing DO | `/readyz` → 503; restore from bookmark (§2), then redeploy |
| Accidental user/client deletion | Restore bookmark to staging, export the row, re-create via admin API |
