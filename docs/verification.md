# Verification & acceptance matrix

How to verify the ten acceptance criteria from `feat.md`, plus the OIDC
interoperability matrix.

## Architecture acceptance criteria

| # | Criterion | Status | How to verify |
| --- | --- | --- | --- |
| 1 | One `wrangler deploy` deploys everything | ✅ | `npm run deploy` (set `BOOTSTRAP_SECRET` first) |
| 2 | Only 1 Worker + 1 Durable Object | ✅ | `wrangler.jsonc` declares a single `AUTH` DO binding; every request goes through `AuthDO("main")` |
| 3 | No D1/KV/Postgres/Redis | ✅ | `package.json` + `wrangler.jsonc` have no such bindings |
| 4 | Passkey registration works | ⏳ expected | `/setup` → create account → register passkey (see WebAuthn matrix below) |
| 5 | Passkey login works | ⏳ expected | `/login` → authenticate → session cookie (see WebAuthn matrix below) |
| 6 | `/authorize` + PKCE S256 works | ✅ | automated in `tests/integration.test.ts` |
| 7 | `/token` works | ✅ | automated in `tests/integration.test.ts` |
| 8 | ID token verifies (Grafana/Immich etc.) | ⏳ untested with real clients | JWKS + RS256 verified cryptographically in tests; real-client runs pending |
| 9 | Codes / refresh tokens cannot be replayed | ✅ | negative tests in `tests/integration.test.ts`, including refresh-token family revocation |
| 10 | Worker bundle ≤ 500 KB | ✅ | `npm run build` → `gzip dist/index.js` is ~169 KiB (raw ~939 KiB); MVP phase per `feat.md` §21 |

## Automated tests

```bash
npm run check   # tsc --noEmit
npm test        # vitest via @cloudflare/vitest-plugin (workerd + SQLite DO)
```

| Suite | What it proves |
| --- | --- |
| `tests/base64url.test.ts` | base64url round-trips, SHA-256, RFC 7636 S256 vector |
| `tests/jwt.test.ts` | JWKS generation and rejection of modified RS256 tokens |
| `tests/webauthn.test.ts` | challenge generation, origin/session guards, fabricated-assertion rejection, challenge single-use |
| `tests/integration.test.ts` | discovery, JWKS, authorize → token → userinfo → refresh rotation, PKCE/wrong-secret/wrong-redirect-uri negatives, code replay, refresh-family replay revocation, expired code/session, logout redirect whitelist, revoke client auth, userinfo 401/403, unknown-scope handling, real `auth_time` propagation, setup guard, username rules, admin UI protection |

## Security negative checklist

- ✅ wrong `redirect_uri` → `invalid_request`, no redirect
- ✅ wrong `client_id` → `invalid_request`
- ✅ wrong `client_secret` → `invalid_client` (401)
- ✅ wrong PKCE verifier → `invalid_grant`
- ✅ reused authorization code → `invalid_grant`
- ✅ expired auth code / refresh token → `invalid_grant` (consuming queries check expiry; DELETE sweep is throttled housekeeping)
- ✅ expired session → no session user
- ✅ modified JWT signature → rejected (`tests/jwt.test.ts`)
- ✅ wrong issuer / audience → rejected in `verifyJwt` (userinfo now requires the issuer in the token `aud`)
- ✅ replayed WebAuthn challenge → `invalid_challenge` (single-use UPDATE)
- ✅ replayed refresh token → `invalid_grant` **and the whole token family is revoked** (upstream fosite behavior)
- ✅ `/oauth/revoke` requires client authentication (RFC 7009)
- ✅ `post_logout_redirect_uri` is ignored unless `id_token_hint` verifies and the URI exactly matches the client's registered logout URIs
- ✅ `/setup/account` is TOCTOU-free: a single-row `setup_guard` table makes first-admin creation atomic
- ✅ userinfo rejects non-`at+jwt` tokens, forged tokens, and access tokens without the `openid` scope (403 `insufficient_scope`)
- ✅ unknown scopes are silently dropped (fosite `IgnoreUnknownScopes`); a request with zero known scopes still gets `invalid_scope`
- ✅ `auth_time` is the real passkey-login time, carried through session → auth code → refresh-token chain (refresh does not "wash" it)

## Manual OIDC interoperability matrix

> **Status: not yet executed against real clients.** Everything below is the
> expected result based on the automated protocol tests, mirroring the honest
> "✅ expected" wording of the WebAuthn matrix. This is currently the largest
> "claimed vs. actually done" gap and must be run against at least Grafana and
> one confidential client before production use (`feat.md` §26).

Run locally (`npm run dev`), create a client in `/admin`, then point the
client at the endpoints above.

| Client | Discovery | JWKS | Code+PKCE | ID Token | UserInfo | Refresh | Logout |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Grafana (generic_oauth) | ⏳ | ⏳ | ⏳ | ⏳ | ⏳ | n/a | ⏳ |
| Immich | ⏳ | ⏳ | ⏳ | ⏳ | ⏳ | n/a | ⏳ |
| Jellyfin | ⏳ | ⏳ | ⏳ | ⏳ | ⏳ | n/a | ⏳ |
| Nextcloud (user_oidc) | ⏳ | ⏳ | ⏳ | ⏳ | ⏳ | ⏳ | ⏳ |
| Gitea/Forgejo | ⏳ | ⏳ | ⏳ | ⏳ | ⏳ | n/a | ⏳ |
| Vaultwarden | ⏳ | ⏳ | ⏳ | ⏳ | ⏳ | n/a | ⏳ |

Notes:

- Public clients: leave `client_secret` empty, enable PKCE in the client.
- Confidential clients: use the generated secret with
  `client_secret_basic` or `client_secret_post`. They may also omit PKCE for
  relying parties that do not send `code_challenge` (e.g. Cloudflare Access).
- Set the client's issuer to `https://<your-domain>` and enable
  "use discovery" where supported.
- For logout redirects, register the client's post-logout return URL under
  "Post-logout redirect URIs" in `/admin`; the client must send
  `id_token_hint`.

## WebAuthn real-device checklist

| Authenticator | Registration | Login |
| --- | --- | --- |
| Chrome / macOS Touch ID (platform) | ✅ expected | ✅ expected |
| Chrome / Windows Hello (platform) | ✅ expected | ✅ expected |
| Safari / iPhone (platform) | ✅ expected | ✅ expected |
| YubiKey (roaming, discoverable) | ✅ expected | ✅ expected |
| Android passkey (platform) | ✅ expected | ✅ expected |

At least one platform authenticator and one roaming authenticator should be
tested manually before production use.

## Known differences from upstream Pocket ID (documented on purpose)

- `/oauth/authorize` also accepts POST, but only for the consent decision
  (`{ "decision": "approve" | "deny" }` re-posting the original query string,
  answered with `{ "redirect": … }` JSON); no `response_mode` support —
  `response_modes_supported` advertises `["query"]`.
  `prompt=login`, `prompt=none`, `prompt=consent` and `max_age` **are**
  supported. Consent follows the upstream interaction logic: the consent
  screen appears once per user×client pair (recorded in `client_consents`),
  `prompt=consent` always forces it, and `prompt=none` returns
  `consent_required` when consent has not been given yet.
- `email_verified` is always `false`: there is no SMTP pipeline, so the
  address is an administrator-entered value and must not be presented as a
  verified address to relying parties.
- Access tokens use the RFC 9068 shape (`typ: at+jwt`, array `aud` including
  the issuer, `scp` claim) instead of upstream's format. ID tokens carry
  `jti`, `amr: ["phr"]` and `at_hash`.
- `/oauth/revoke` exists (upstream does not advertise a revocation endpoint)
  and requires client authentication per RFC 7009; revocation is bound to the
  authenticated client (a client can only revoke its own tokens).
- Refresh-token replay revokes the whole rotation family, like upstream
  fosite.
- `groups` is not a real scope yet; unknown scopes such as `groups` are
  silently dropped from the intersection (fosite `IgnoreUnknownScopes`
  behavior), so Grafana/Outline/Headscale-style
  `openid profile email groups` requests succeed with the supported subset.
- Login challenge creation has an in-DO rate limit (~60/min, reset on DO
  eviction); bootstrap attempts and token-endpoint failures have their own
  buckets. For internet-facing deployments, add Cloudflare WAF / Rate
  Limiting rules on top (see docs/operations.md §5).

## Performance sanity targets (from `feat.md`)

| Endpoint | Target | Notes |
| --- | --- | --- |
| discovery / JWKS | < 50 ms server-side | static metadata + one SQLite read |
| token exchange | < 200 ms p95 | code consume + RS256 sign inside DO |
| WebAuthn verification | < 200 ms p95 | SimpleWebAuthn on Web Crypto |
| normal OIDC login | < 500 ms p95 server-side | excluding authenticator/user time |

The single-DO design targets < 50 auth requests/sec sustained, which is far
below Cloudflare's published single-DO soft throughput and plenty for
homelab / small-team IdP use. The expired-row DELETE sweep is throttled to at
most once per minute per DO activation; consuming queries enforce expiry
independently of the sweep.
