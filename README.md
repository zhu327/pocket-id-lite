# Pocket ID Lite

A passkey-first OIDC provider that runs on **one Cloudflare Worker + one
SQLite-backed Durable Object**. No VPS, no Docker, no Postgres, no Redis, no
D1/KV/R2, no SMTP.

It intentionally implements the valuable core of
[Pocket ID](https://github.com/pocket-id/pocket-id) — passkey login and the
OIDC Authorization Code flow — while keeping everything else out.

```
Internet
   │
   ▼
Cloudflare Worker (stateless)
   │  forwards every request
   ▼
AuthDO("main")
   └─ SQLite: users, passkeys, clients, sessions, auth_codes,
              refresh_tokens, challenges, signing_keys, client_consents
```

## Features

- **Passkeys only** — no passwords, no email verification, no magic links
  - registration + login with resident keys, `userVerification: "required"`,
    `attestation: "none"`
  - multiple passkeys per user, sign-counter tracking, credential revocation
  - WebAuthn verification via [`@simplewebauthn/server`](https://simplewebauthn.dev)
- **OIDC core**
  - `/.well-known/openid-configuration` + `/.well-known/jwks.json`
  - Authorization Code flow (**PKCE S256 required for public clients**; confidential clients may use a client secret without PKCE)
  - `prompt=login` / `prompt=none` / `prompt=consent` / `max_age` semantics
  - Pocket ID-style consent screen, shown once per user×client pair
    (deny → `access_denied`, `prompt=consent` forces it, `prompt=none`
    without prior consent → `consent_required`)
  - RS256-signed ID tokens / RFC 9068 `at+jwt` access tokens (Web Crypto, no JWT library)
  - UserInfo, revocation, refresh-token rotation, end-session endpoint
  - Public clients (PKCE) and confidential clients (client secret)
  - `openid`, `profile`, `email` scopes; unknown scopes (e.g. `groups`) are
    silently dropped like upstream's `IgnoreUnknownScopes`
  - ID tokens carry `jti`, `amr: ["phr"]`, `at_hash`, `nonce` and the real
    passkey `auth_time` (refresh does not reset it)
  - `post_logout_redirect_uri` honored only with a valid `id_token_hint` and
    an exact match against the client's registered logout URIs
  - `/oauth/revoke` requires client authentication and can only revoke
    tokens belonging to the authenticated client (RFC 7009)
  - Signing keys can be rotated from the admin UI; the old public key keeps
    verifying live tokens until they expire
- **One-time bootstrap** with a `BOOTSTRAP_SECRET` env var (zero SMTP)
- **Minimal admin UI** — Pocket ID-inspired look (Gloock logo, centered
  login, sidebar admin): users, OIDC clients, passkeys, deployment settings;
  destructive actions use confirm dialogs, feedback uses toasts, client
  credentials get copy-to-clipboard buttons
- **Self-service account** — every signed-in user (not just admins) lands on
  `/settings`: edit own profile and register/revoke own passkeys. Admins keep
  using `/admin`; non-admins are redirected away from it
- **RP-initiated logout with CSRF guard** — a bare GET link can no longer
  silently end a session: without a valid `id_token_hint`, a confirmation
  page is rendered and the session is only destroyed by a same-origin POST
- **Pocket ID-style login & consent UX** — the logo doubles as a status
  indicator (animated red cross on error, green checkmark on success),
  errors replace the subtitle, friendly WebAuthn error messages, and a
  consent screen (scope list, account card, "use a different account")
  shown once per user×client pair
- Single-use authorization codes and rotating refresh tokens
  - replaying a rotated refresh token revokes the entire token family
    (detection is persistent: it survives the cleanup sweep)
  - revocation kills the whole family too, bound to the authenticated client
- One-time bootstrap admin creation is atomic (single-row `setup_guard` table,
  no TOCTOU race); the bootstrap secret is only ever submitted in a POST body
- Opaque HttpOnly `__Host-auth` session cookie (hashed server-side)
- Disabling an account immediately kills its sessions and refresh tokens
- Lockout protection: the last enabled admin (and their last passkey)
  cannot be removed

## Quickstart

```bash
npm install
cp .dev.vars.example .dev.vars
# edit .dev.vars: BOOTSTRAP_SECRET=<random secret>
npm run dev        # wrangler dev on http://localhost:8787
```

1. Open `http://localhost:8787/setup`
2. Enter your bootstrap secret and create the first account (becomes the first
   admin) — the secret is submitted in the POST body, never in a URL
3. Register a passkey
4. Open `/admin`, create your first OIDC client (e.g. Grafana)

Deploy:

```bash
npx wrangler secret put BOOTSTRAP_SECRET
npm run deploy    # runs type check + tests, then wrangler deploy
```

**Set `ISSUER` (a var) to your canonical origin in production**, e.g.
`https://auth.example.com` — scheme + host only, no path. Requests arriving
via any other host (workers.dev previews, aliases) are 308-redirected to it,
keeping the OIDC issuer and the WebAuthn RP identity stable. `/readyz`
fails when `ISSUER` is set but malformed.

After bootstrapping the first admin, overwrite `BOOTSTRAP_SECRET` with an
unusable value (see [docs/operations.md](docs/operations.md) §6).

## OIDC endpoints

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/.well-known/openid-configuration` | GET | discovery |
| `/.well-known/jwks.json` | GET | RS256 public keys |
| `/oauth/authorize` (alias `/authorize`) | GET/POST | auth code (+ PKCE for public clients, optional for confidential); supports `prompt=login\|none\|consent`, `max_age`. GET renders the consent screen (first authorization per user×client, or `prompt=consent`); POST submits the consent decision (`approve` / `deny`) |
| `/oauth/token` (alias `/token`) | POST | code / refresh exchange |
| `/oauth/userinfo` (alias `/userinfo`) | GET/POST | user claims |
| `/oauth/revoke` (alias `/revoke`) | POST | refresh token revocation (client auth required, client-bound) |
| `/oauth/logout` (alias `/logout`) | GET | end session; `post_logout_redirect_uri` only with valid `id_token_hint` + registered logout URI |
| `/livez` | GET | Worker liveness (never touches the DO) |
| `/readyz` | GET | readiness: SQLite + migrations + signing key + issuer config |

Client example (Grafana generic OAuth):

```ini
[auth.generic_oauth]
name = Pocket ID Lite
enabled = true
client_id = <client_id from /admin>
client_secret = <leave empty for public client>
scopes = openid profile email
auth_url = https://auth.example.com/oauth/authorize
token_url = https://auth.example.com/oauth/token
api_url = https://auth.example.com/oauth/userinfo
use_pkce = true
```

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `BOOTSTRAP_SECRET` | — | unlocks `/setup` before the first user exists (POST body only) |
| `ISSUER` | request origin | canonical issuer URL. **Required in production.** Other hosts get a 308 redirect |
| `WEBAUTHN_ORIGIN` | ISSUER origin | canonical WebAuthn origin |
| `WEBAUTHN_RP_ID` | origin hostname | canonical WebAuthn RP ID |
| `APP_NAME` | `Pocket ID Lite` | UI / RP name |
| `ACCESS_TOKEN_TTL_SECONDS` | `900` | access token lifetime |
| `ID_TOKEN_TTL_SECONDS` | `3600` | ID token lifetime |
| `REFRESH_TOKEN_TTL_SECONDS` | `2592000` | refresh token lifetime |
| `AUTH_CODE_TTL_SECONDS` | `300` | auth code / WebAuthn challenge lifetime |
| `SESSION_TTL_SECONDS` | `2592000` | browser session lifetime |

## Security model

- Passkey private keys never leave the authenticator; only credential id,
  public key, counter and transports are stored.
- Session ids, authorization codes, refresh tokens and client secrets are
  only stored as SHA-256 hashes.
- Authorization codes and WebAuthn challenges are consumed atomically
  (`UPDATE ... WHERE consumed_at IS NULL`) inside the single-threaded DO, so
  replay is impossible. Codes are only consumed **after** redirect_uri (and
  PKCE, when the code was issued with a challenge) validation, so a wrong
  verifier never burns a valid grant.
- Refresh tokens rotate on every use; presenting an already-rotated token
  revokes the whole rotation family (fosite-compatible). Replay detection is
  persistent: revoked tombstones are kept until the family expires, so the
  cleanup sweep cannot silently disarm it. Rotation (revoke old + check
  family + insert successor) runs in one SQLite transaction.
- `auth_time` in tokens is the original passkey login time, propagated through
  the session → auth code → refresh-token chain. `prompt=login` and `max_age`
  force a fresh passkey ceremony when the RP asks for it.
- Disabling an account immediately invalidates its existing sessions and
  refresh tokens.
- Lockout protection: the last enabled admin (and their last passkey)
  cannot be removed.
- `post_logout_redirect_uri` is ignored without a signature-verified
  `id_token_hint` whose client registered that exact URI.
- `/oauth/revoke` authenticates the client and can only revoke tokens that
  belong to that client.
- Bootstrap admin creation is guarded by a single-row `setup_guard` table, so
  concurrent `/setup/account` requests cannot create two admins. The
  bootstrap secret is submitted in the POST body only — never in a URL.
- Unknown scopes are dropped from the intersection (upstream
  `IgnoreUnknownScopes`); a request with no supported scope is rejected.
  Client redirect/logout URIs are validated at creation time (https, or
  loopback http; no fragment/userinfo).
- Login challenge creation, bootstrap attempts and token-endpoint failures
  have in-DO rate limits; challenges themselves are single-use and expire.
- `S256` PKCE is required for public clients; confidential clients may omit
  PKCE for compatibility with RPs such as Cloudflare Access. If PKCE is used,
  only `S256` is accepted; `plain` is rejected.
- Session cookie is `HttpOnly`, `SameSite=Lax`, `Secure` on HTTPS and uses the
  `__Host-` prefix there. State-changing endpoints check `Origin` and
  `Sec-Fetch-Site`.
- HTML pages are served with a strict nonce-based CSP, `frame-ancestors
  'none'`, `no-store`, `nosniff` and `no-referrer`.
- `email_verified` is always `false`: there is no email ownership
  verification, so relying parties must not auto-trust the address.
- Schema changes are applied through versioned, transactional migrations
  (`schema_migrations`); `/readyz` reports the applied version.

## Project layout

```
src/
├── index.ts               # stateless Worker entrypoint (livez + canonical-host redirect)
├── routes/                # Hono routes (auth, passkey, oidc, admin, discovery)
├── auth/                  # session cookie + OIDC claims
├── oidc/                  # authorize/token/jwt/pkce helpers
├── webauthn/              # SimpleWebAuthn register/login wrappers
├── storage/schema.ts      # versioned SQLite migrations
├── do/auth-do.ts          # the single Durable Object + repository
└── ui/                    # Pocket ID-inspired vanilla HTML/CSS/JS pages
tests/
├── base64url.test.ts      # crypto primitives + RFC 7636 vector
├── jwt.test.ts            # RS256 verification negative tests
├── webauthn.test.ts       # two-step challenge lifecycle
├── integration.test.ts    # full OIDC + admin flow via cloudflare:test
└── hardening.test.ts      # disabled sessions, replay persistence, open
                           # redirect, prompt/max_age, lockout guards, key
                           # rotation, URI validation, rate limits
```

See [docs/verification.md](docs/verification.md) for the acceptance matrix and
[docs/operations.md](docs/operations.md) for the production runbook
(deployment, backups/PITR, monitoring, incident response). CI runs the type
check, tests, build, audit and a bundle-size gate on every PR
(`.github/workflows/ci.yml`).

## Non-goals (on purpose)

Dynamic client registration, SAML, LDAP, SCIM, federation, device code, PAR,
DPoP, mTLS, JAR, JARM, CIBA, token exchange, organizations, RBAC, passwords,
email OTP, magic links, multi-tenancy.

See [docs/verification.md](docs/verification.md) for the acceptance matrix.
