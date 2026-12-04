# Changelog

All notable changes to this package. Consumers pin a commit or tag, so a
line here describes what a bump brings, not what is already deployed.

## 0.3.1 - 2026-12-04

A failed verification no longer signs the owner out of the whole suite
when the token is only unverifiable for the moment. The behavior change is
limited to consumers that pass `verifyToken` (the Hub verifier); without it,
every factory behaves as in 0.3.0. Taxonomy and reasoning:
`docs/AUTH-KEYS.md`, "What a failure may do to the cookie".

### Added
- `classifyHubTokenFailure(err)` -> `'rejected' | 'unavailable' | 'not_accepted'`
  and type `HubTokenFailureKind`.
- `HubTokenError.transient` (and an optional third constructor argument
  `{ transient }`): `true` for an ES384 token whose `kid` is not in the key
  set this service holds, or when no key set is loaded. The code stays
  `unknown_kid`, so code that matches on it is unaffected; the message tells
  the two apart (`kid not in the Hub key set` / `Hub key set unavailable`).

### Changed
- `createAuthRoutes` `GET /me`: deletes `auth_token` only for a `rejected`
  token. An `unavailable` one keeps the cookie and answers `503` with
  `Retry-After: 5` and `{ authenticated: false, user: null, loginUrl,
  error: 'auth_unavailable' }`; a `legacy_disabled` one keeps the cookie and
  answers `authenticated: false` (200).
- `createAuthRoutes` refresh flow (`GET /me`, `POST /refresh`): the rotated
  refresh cookie from the Hub is stored even when the new access token does
  not verify here (the old one is already spent; replaying it later revoked
  the session). An access token signed with a key not loaded yet is stored
  too and the answer is 503.
- `createAuthRoutes` `GET /callback`: `?error=auth_unavailable` instead of
  `?error=invalid_token` for an `unavailable` token (it never touched the
  cookie and still does not).
- `createAuthMiddleware` `requireAuth` and `createAgentAuthMiddleware`:
  `503` + `Retry-After: 5` for an `unavailable` token instead of 401 or a
  login redirect (which looped back while the Hub was down).
- `createHubTokenVerifier`: a token it cannot check (unknown `kid`, no key
  set) or will not check (`legacy_disabled`) whose unverified `exp` has
  passed is reported as `expired`, so it is deleted rather than kept. A key
  set whose `getKey` or `kids` throws counts as not loaded.

## 0.3.0 - 2026-12-04

Asymmetric hub tokens. Purely additive for the token API: every new
behavior is behind a new export or a new option, and a service that bumps
without using them keeps HS256 + `jwtSecret` exactly as before. See
`docs/AUTH-KEYS.md`.

### Added
- `@codex/shared/tokens` (also re-exported from the root):
  `createHubTokenVerifier`, `createHubKeySet`, `hubSessionTokenVerifier`,
  `hubAgentTokenVerifier`, `HubTokenError`, `loadServiceTokenKey` (per-service
  ES384 key kept in the service's own storage), `peekJwtHeader`,
  `es384PublicJwk`, `jwkThumbprint`, `parseJwkSet`, `HUB_JWKS_PATH`.
- Option `verifyToken` on `createAuthMiddleware`, `createAuthRoutes` and
  `createAgentAuthMiddleware`. When set, `jwtSecret` may be `''`; the
  agent-token, owner, audience and scope checks still run on its result.
- Tests for the verification rule (good path, unknown kid, wrong iss/aud,
  expiry, algorithm confusion, `alg: none`, legacy on/off), the key-set
  client (refresh on unknown kid, hub down with and without a cached set,
  timeout, static override) and the per-service key.

### Changed (unreleased commits after 0.2.1, first shipped by this version)
A consumer bumping from 0.2.1 also gets these `createAuthRoutes` changes
(they are not opt-in):
- `GET /login` only forwards a `returnTo` that is a relative path, an
  `https` URL on the suite's own domain, or (outside production) an `http`
  localhost URL; anything else falls back to the service callback.
- `GET /me` and `GET /callback` treat an agent token in the cookie as no
  session (`authenticated: false`, `?error=invalid_token`).
- `POST /logout` also deletes the refresh cookie (`ddk_refresh`, path
  `/api/auth`) when the request carries one.
- Opt-in (`hubInternalUrl` + `hubSecret`): `POST /refresh`, transparent
  refresh inside `GET /me`, hub-side revocation on logout; option
  `ownerUserId`.
- Dev dependencies: hono 4.13.18, @hono/node-server 2.1.8; CI on Node 24,
  actions pinned by SHA.

## 0.2.1 - 2026-09-23

Fixes from an external review of 0.2.0.

### Fixed
- `RateLimitEntry.windowMs` is optional again. 0.2.0 made it required,
  which broke consumers that build entries by hand or pass a structurally
  compatible Map (TS2345) although the runtime tolerated both.
- `isInternalRequest` no longer treats all of `172.*` as internal. Only
  RFC 1918 space (`10/8`, `172.16/12`, `192.168/16`), loopback and `::1`
  qualify; octets are validated; the IPv6-mapped forms follow the same rule.

### Added
- `createServiceAuthMiddleware` option `contextKey` (default
  `serviceUserId`), so an inline guard whose handlers read a different key
  can be replaced without touching the handlers.
- `npm run typecheck:compat`: a 0.1.0-shaped consumer fixture type-checked
  against the committed declarations, in CI.

### Changed
- The CI committed-`dist/` guard now fails on untracked output too; it
  used `git diff`, which ignores never-committed files.
- Note on 0.2.0's claim of "nothing changes without new options": bumping
  a consumer does change default metrics behavior (browser requests stop
  counting as bots, programmatic user agents start, `''` is never an IP
  key) and the rate-limit cleanup for windows over five minutes. What
  stays opt-in is the socket-address resolver and `skip`.

## 0.2.0 - 2026-09-23

### Added
- `createServiceAuthMiddleware`: shared-secret auth for service-to-service
  calls (constant-time compare, required user-id header, configurable
  header names). The third principal class next to users and agents.
- `safeEqual`: constant-time string comparison for secrets.
- `getClientIP` option `socketAddress`: fall back to the transport peer
  address when no proxy header is present, so calls that bypass the proxy
  resolve to their real network address instead of `''`.
- `@codex/shared/node` subpath with `nodeSocketAddress` for
  `@hono/node-server` (optional peer dependency).
- `metricsLogger` options `resolveIP` and `skip`; `rateLimiter` option
  `resolveIP`.
- `HubSummaryResponse.metrics.primary.trend`.
- Exported `RateLimitStore` / `RateLimitEntry` types.
- Test suite (`node --test`, 53 tests) and CI on Node 18/20/22 with a
  committed-`dist/` drift check.
- `engines.node >= 18.18`, `sideEffects: false`.

### Fixed
- Metrics: the bot pattern `moz` matched every `Mozilla/5.0` user agent, so
  real browsers were counted as bots. Now matches Moz's actual crawlers
  (`rogerbot`, `dotbot`).
- Metrics: an unresolved IP (`''`) is no longer admitted as a
  `requestsByIP` key.
- Rate limiter: the periodic store cleanup dropped timestamps older than a
  fixed five minutes, silently resetting any limit configured with a longer
  window. Entries now remember their own window.
- Rate limiter: the oldest timestamp is read directly instead of spreading
  the array into `Math.min`.
- IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are normalized so internal
  network patterns can match them.

### Changed
- Programmatic user agents (`node`, `undici`, `curl`, `wget`,
  `python-requests`, `go-http-client`, `okhttp`) from outside the network
  now count as bots in the metrics aggregates.
- Dev dependencies refreshed (hono 4.13, TypeScript 5.9). Peer ranges are
  unchanged.
- README rewritten around the three-principal model; CLAUDE.md documents
  the committed-`dist/` rule and the consumer bump procedure.

## 0.1.0

Initial extraction: cookie-JWT user middleware with owner admission,
agent-token middleware, hub-proxy auth routes, sliding-window rate
limiter, request metrics middleware and routes, client-IP helpers, shared
types.
