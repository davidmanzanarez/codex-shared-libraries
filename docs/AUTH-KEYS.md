# Hub signing keys (asymmetric JWT)

Status: 0.3.0; failure handling for the shared cookie: 0.3.1. Placeholder values throughout (`hub.example.com`, the
audience `suite`, the service `notes`): substitute your own in the service
code, never in this public repository.

## Why

With one symmetric secret (HS256) every service that can *verify* a session
can also *mint* one, for itself and for every sibling. After this migration
only the hub holds a private key; services hold the public key, which can
verify and cannot sign. Tokens also name their issuer and audience, so a
token minted for one purpose cannot be replayed for another.

## The contract

1. **Algorithm ES384.** The hub's private key comes from env
   `HUB_JWT_PRIVATE_KEY`: a PKCS#8 PEM, base64-encoded onto one line. The
   key id (`kid`) is the RFC 7638 JWK thumbprint of the public key, unless
   `HUB_JWT_KID` overrides it.
2. **`HUB_JWT_SIGNING`** = `hs256` (default) or `es384`. With `hs256`, or
   with no key configured, the hub signs exactly as before (HS256 with the
   shared secret), so the code deploys before the key exists. With `es384`
   every token the hub issues (browser `auth_token`, refreshed tokens, agent
   tokens) is ES384 with a `kid` header. `es384` without a usable key fails
   the hub at startup in production.
3. **`GET /.well-known/jwks.json`** on the hub: public, `Cache-Control:
   public, max-age=300`, public keys only, `{"keys": []}` when no key is
   configured. Whenever a key is configured it is published, in either
   signing mode, so services can learn it before the hub starts using it.
4. **Claims.** Every hub token, in both modes: `iss` = the hub's public
   origin (here `https://hub.example.com`). Browser session tokens: `aud` =
   the suite's session audience (here `suite`). Agent tokens keep their
   per-service `aud` and `scope`. All existing claims stay (`id`, `email`,
   `name`, `picture`, `iat`, `exp`, `auth_time`, `token_use`, `scope`,
   `grant_id`, `act`, `jti`).
5. **Verification rule** (`createHubTokenVerifier`; the hub applies the same
   rule to its own cookies and agent tokens). The header is read without
   trusting it, only to choose one path, and each path pins its algorithm:
   - `alg: ES384`: the `kid` must be in the hub key set; verify with that key
     and `algorithms: ['ES384']`; require `iss`; require the audience the
     caller passes (the session audience for cookies, the service's own
     audience for agent tokens).
   - `alg: HS256`: only while legacy acceptance is on (env
     `ACCEPT_LEGACY_HS256`, default on, `false` turns it off) and a legacy
     secret is configured; verify with `algorithms: ['HS256']`. A legacy token
     that carries `iss`/`aud` must carry the expected values; older tokens
     without them pass.
   - anything else (`none`, RS*, ES256, HS384, no alg) is rejected.
   - The public key is never used as an HMAC secret, so the classic
     algorithm-confusion forgery (HS256 "signed" with the public key) fails
     in every configuration.

   Failures reject with `HubTokenError` and a `code`: `malformed`,
   `unsupported_alg`, `unknown_kid`, `legacy_disabled`, `wrong_audience`
   (valid signature, wrong audience: answer 403 if you distinguish it),
   `expired`, `invalid`.

   **What a failure may do to the cookie (0.3.1).** The `auth_token` cookie
   is shared by the whole suite, so a service that deletes it signs the owner
   out everywhere. `classifyHubTokenFailure(err)` sorts every failure into
   one of three kinds, and only the first may delete it:

   | Kind | Cases | Cookie | `GET /me` | `requireAuth` / agent |
   |------|-------|--------|-----------|------------------------|
   | `rejected` | `malformed`, `unsupported_alg`, ES384 without a `kid`, bad signature under a known key (`invalid`), wrong `iss` (`invalid`), `wrong_audience`, `expired`, `nbf` in the future, HS256 with the wrong secret; any error that is not a `HubTokenError` (the HS256-only path) | deleted | 200, unauthenticated | 401 / login redirect |
   | `unavailable` | `unknown_kid` with `transient: true`: a `kid` not in the key set this service holds (a rotation it has not fetched yet, or a withdrawn key), or no key set loaded at all (hub down, no `HUB_URL`) | kept | 503 + `Retry-After: 5`, `error: 'auth_unavailable'` | 503 + `Retry-After: 5` |
   | `not_accepted` | `legacy_disabled`: HS256 while this service has `ACCEPT_LEGACY_HS256=false` (or no legacy secret) | kept | 200, unauthenticated | 401 / login redirect (unchanged) |

   - **Expired beats both "keep" kinds.** For a token the service cannot or
     will not check, the unverified `exp` is read; once it has passed
     (same comparison and tolerance as the verified path) the error is
     `expired` and the cookie is deleted. A token past its `exp` is refused
     by every verifier, so deleting it never ends a live session. This is
     also what eventually clears a cookie signed by a withdrawn key on a
     service without the refresh flow.
   - **Why legacy HS256 is kept, not deleted.** During a staggered close of
     the window, one service may have `ACCEPT_LEGACY_HS256=false` while the
     hub and its siblings still accept the same cookie. Deleting it there
     would sign the owner out of services that consider it valid. It expires
     within 24 h on its own (and is deleted then, by the rule above); with the
     refresh flow, `GET /me` asks the hub for a fresh token, which replaces it.
   - **Refresh flow.** When `GET /me` or `POST /refresh` exchanges the
     refresh cookie, the hub has rotated it before the service verifies the
     new access token, and replaying the old one after the hub's grace window
     revokes the session. So the rotated refresh cookie is always stored. If
     the new access token is `unavailable` (signed with a key this service
     has not loaded), it is stored too, for the suite, and the answer is 503;
     if it is `rejected`, it is not stored and the answer is 503 as before.
   - **Misconfiguration.** A service with the wrong `issuer` or session
     audience sees every token as `rejected` and deletes the cookie on each
     `GET /me`. That is the "definitely bad" rule working as specified, so
     check the `[hub-keys]` startup line and one signed-in `/me` after every
     deploy that touches these values.
   - A service's own composite verifier can mark a failure transient by
     throwing any error with `transient: true`.
6. **Key set for services** (`createHubKeySet`): fetched from
   `${HUB_URL}/.well-known/jwks.json` and cached in memory. An unknown `kid`
   triggers a refresh at most once a minute; a set older than 5 minutes is
   refreshed in the background; a failed fetch keeps the last good set; each
   fetch has a 3 s deadline; concurrent callers share one fetch; nothing
   throws into the request path. Until the first load succeeds, a failed
   load is retried at most every 5 s, so a service that starts before the hub
   recovers by itself. `HUB_JWT_PUBLIC_KEYS` (a JWKS JSON string) is a static
   override with no network at all; a malformed override throws at startup.
7. **Per-service tokens** (`loadServiceTokenKey`): a service that mints its
   own tokens (for example for a native app) gets its own ES384 key pair,
   generated on first start and stored through a two-method interface
   (`get(name)` / `set(name, value)`) backed by the service's database. Its
   tokens carry `iss` = `aud` = the service name and are verified only by that
   service. The private key never leaves it.

## Environment

| Variable | Where | Meaning |
|----------|-------|---------|
| `HUB_JWT_PRIVATE_KEY` | hub only | base64 of the PKCS#8 PEM. Never in a repo or any service. |
| `HUB_JWT_SIGNING` | hub only | `hs256` (default) or `es384` |
| `HUB_JWT_KID` | hub only, optional | overrides the thumbprint kid |
| `HUB_JWT_RETIRED_PUBLIC_KEYS` | hub only, optional | JWKS of previous public keys (rotation window): published and still accepted |
| `ACCEPT_LEGACY_HS256` | hub and services | default on; `false` ends the HS256 window |
| `HUB_URL` | services (already set) | the hub's internal URL; the key set is fetched from it |
| `HUB_JWT_PUBLIC_KEYS` | services, optional | static JWKS instead of fetching |
| `HUB_JWT_ISSUER` | services, optional | issuer, if not passed in code |
| `JWT_SECRET` | hub and services, until the window closes | legacy HS256 secret; remove from services after `ACCEPT_LEGACY_HS256=false` |

## What a service changes

Bump the pin to the 0.3.0 commit, then build one verifier per process:

```ts
// auth/hubTokens.ts (new)
import { createHubTokenVerifier, hubSessionTokenVerifier, hubAgentTokenVerifier } from '@codex/shared';

export const hubTokens = createHubTokenVerifier({
  issuer: 'https://hub.example.com',      // the hub's public origin
  legacySecret: env.jwtSecret,            // HS256 window; drop once ACCEPT_LEGACY_HS256=false
  // keySet defaults to createHubKeySet(): HUB_JWT_PUBLIC_KEYS, else ${HUB_URL}/.well-known/jwks.json
});
export const verifySession = hubSessionTokenVerifier(hubTokens, 'suite');
export const verifyAgent = hubAgentTokenVerifier(hubTokens);
```

Cookie middleware, before / after:

```ts
// before
createAuthMiddleware({ jwtSecret: env.jwtSecret, hubPublicUrl, frontendUrl, ownerUserId });
// after
createAuthMiddleware({ jwtSecret: env.jwtSecret, hubPublicUrl, frontendUrl, ownerUserId, verifyToken: verifySession });
```

Hub-proxy routes, before / after:

```ts
// before
createAuthRoutes({ jwtSecret: env.jwtSecret, hubPublicUrl, selfUrl, frontendUrl, cookieDomain });
// after
createAuthRoutes({ jwtSecret: env.jwtSecret, hubPublicUrl, selfUrl, frontendUrl, cookieDomain, verifyToken: verifySession });
```

Agent endpoints, before / after:

```ts
// before
createAgentAuthMiddleware({ jwtSecret: env.jwtSecret, ownerUserId, audience: 'notes', requiredScope: 'notes:write' });
// after
createAgentAuthMiddleware({ jwtSecret: env.jwtSecret, ownerUserId, audience: 'notes', requiredScope: 'notes:write', verifyToken: verifyAgent });
```

Any hand-written `jwt.verify(token, secret, { algorithms: ['HS256'] })` on
the `auth_token` cookie (handoff routes, a service-local `/me`), before /
after:

```ts
// before
const u = jwt.verify(token, env.jwtSecret, { algorithms: ['HS256'] }) as Record<string, unknown>;
// after (the function is async now; wrap in try/catch exactly as before)
const u = await verifySession(token);
```

A service that also mints its own tokens and accepts them on the same
cookie (a native-app session) composes the two, routing by the untrusted
`kid`:

```ts
const own = await loadServiceTokenKey({
  service: 'notes',
  store: {
    get: (name) => db.prepare('SELECT value FROM kv WHERE name = ?').pluck().get(name) as string | undefined,
    set: (name, value) => { db.prepare('INSERT OR IGNORE INTO kv (name, value) VALUES (?, ?)').run(name, value); },
  },
});
const verifyCookie = async (token: string) =>
  peekJwtHeader(token)?.kid === own.kid ? own.verify(token) : verifySession(token);
// mint: own.sign({ id, email, name, picture }, { expiresInSeconds: 3600 })
```

During the window the service's old HS256 native tokens still pass through
`verifySession`'s legacy path.

Without `verifyToken`, every factory behaves exactly as in 0.2.x.

## Rollout order

1. **Library.** Publish 0.3.0 (this change). Nothing deployed changes.
2. **Hub code.** Deploy the hub with this migration and no new env: hs256,
   empty JWKS. Tokens gain `iss` (and `aud` on sessions); HS256 verifiers
   that pass no `issuer`/`audience` option ignore both.
3. **Key.** Generate the key, set `HUB_JWT_PRIVATE_KEY` on the hub only,
   restart it. Still hs256, but the JWKS now publishes the public key.
4. **Services.** Convert each service as above and deploy. Each verifies its
   cookies and agent tokens through the verifier, still accepting HS256.
   Check each one fetched the key set (log line on failure; `kids()` on the
   key set).
5. **Flip.** `HUB_JWT_SIGNING=es384` on the hub, restart. New tokens are
   ES384; cookies issued before keep working through the legacy path until
   they expire (browser sessions: 24 h; agent tokens: 10 min; the refresh
   cookie mints ES384 replacements).
6. **Close the window.** After the longest-lived HS256 token has expired
   (24 h after step 5 for browser sessions; longer for any service-minted
   HS256 native token, see that service's lifetime), set
   `ACCEPT_LEGACY_HS256=false` on the hub and every service, then remove
   `JWT_SECRET` from the services. From then on no service holds anything
   that can mint a suite token. (The hub refuses to start with
   `ACCEPT_LEGACY_HS256=false` while it still signs HS256.)

Rolling back step 5 is setting `HUB_JWT_SIGNING=hs256` again: services still
accept HS256 until step 6.

## Rotating the hub key

1. Copy the current public key set from the hub's
   `/.well-known/jwks.json`.
2. Generate a new key. Set it as `HUB_JWT_PRIVATE_KEY` and put the copied
   set in `HUB_JWT_RETIRED_PUBLIC_KEYS`. Restart the hub. It now signs with
   the new key and publishes both; it still accepts tokens signed with the
   old one.
3. Services pick up the new `kid` on the first token that carries it (an
   unknown kid forces a refresh, at most once a minute per service) or
   within 5 minutes anyway.
4. After the longest token lifetime (24 h), remove
   `HUB_JWT_RETIRED_PUBLIC_KEYS` and restart. Within 5 minutes services drop
   the old key from their cache and its tokens stop verifying.

A compromised key skips the wait in step 4: rotate without
`HUB_JWT_RETIRED_PUBLIC_KEYS`. Every session signed with the old key fails at
once (services that use the refresh flow get a new one transparently), and
services drop the old key at their next refresh (at most 5 minutes; restart
them to make it immediate). Services pinned to `HUB_JWT_PUBLIC_KEYS` must have
that value updated by hand in every rotation.
