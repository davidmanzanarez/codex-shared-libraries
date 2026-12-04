/**
 * Verify a token issued by the Hub (the suite's only token issuer).
 *
 * The header is read without trusting it, only to choose ONE path, and each
 * path pins its own algorithm list:
 *
 *  - `alg: ES384`: the `kid` must name a key in the Hub key set; the signature
 *    is checked with that public key and `algorithms: ['ES384']`; `iss` must
 *    equal the configured issuer and `aud` must contain the audience the
 *    caller expects (browser sessions and agent tokens use different ones).
 *  - `alg: HS256` (legacy, the shared-secret era): accepted only while legacy
 *    acceptance is on (`acceptLegacyHs256`, default env
 *    `ACCEPT_LEGACY_HS256` != 'false') AND a legacy secret is configured;
 *    checked with that secret and `algorithms: ['HS256']`. A legacy token that
 *    carries `iss` or `aud` must carry the expected values; old tokens without
 *    them still pass.
 *  - anything else (`none`, RS*, ES256, HS384, a missing alg...) is rejected.
 *
 * Failures fall into three kinds (`classifyHubTokenFailure`), and only the
 * first may end a session, because the `auth_token` cookie is shared by the
 * whole suite:
 *  - `rejected`: the token can never verify (malformed, algorithm not allowed,
 *    bad signature with a known key, wrong issuer or audience, expired).
 *  - `unavailable`: it cannot be verified right now (its `kid` is not in the
 *    key set this service holds, or no key set could be loaded). The error has
 *    `transient: true`. A Hub outage or a key this service has not fetched yet
 *    looks exactly like this, so the token must be kept.
 *  - `not_accepted`: this verifier's policy refuses it (`legacy_disabled`), but
 *    the Hub or a sibling still on the legacy window may accept it.
 * A token whose (unverified) `exp` has already passed is reported as `expired`
 * on the second and third paths: it cannot become valid anywhere, so clearing
 * it never signs out a live session.
 *
 * The public key is never used as an HMAC secret: the HS256 path only ever
 * sees the legacy secret, so a token "signed" with the public key (the
 * classic algorithm-confusion forgery) fails on every configuration.
 */
import jwt from 'jsonwebtoken';
import { peekJwtHeader } from './header.js';
import { createHubKeySet, type HubKeySet } from './hubKeySet.js';

export type HubTokenErrorCode =
  | 'malformed'        // not a compact JWS, or the payload is not a claims object
  | 'unsupported_alg'  // alg other than ES384 / HS256
  | 'unknown_kid'      // ES384 with no kid (transient: false), or a kid not in the key set / no key set loaded (transient: true)
  | 'legacy_disabled'  // HS256 while legacy acceptance is off or no legacy secret is configured
  | 'wrong_audience'   // valid signature, but the token was minted for another audience
  | 'expired'
  | 'invalid';         // bad signature, wrong iss, not yet valid, ...

export class HubTokenError extends Error {
  readonly code: HubTokenErrorCode;
  /**
   * True when the token could not be verified right now (its key is not in the
   * key set this service holds, or no key set is loaded), as opposed to being
   * bad. Callers must not delete a session cookie for a transient failure.
   */
  readonly transient: boolean;
  constructor(code: HubTokenErrorCode, message?: string, options: { transient?: boolean } = {}) {
    super(message ?? code);
    this.name = 'HubTokenError';
    this.code = code;
    this.transient = options.transient === true;
  }
}

/**
 * What a verification failure means for a session cookie:
 *  - `rejected`: definitely bad; the cookie may be deleted.
 *  - `unavailable`: cannot verify right now; keep the cookie, answer 503.
 *  - `not_accepted`: refused by this service's policy (legacy HS256 after the
 *    window closed here) but possibly still valid at the Hub; keep the cookie,
 *    answer unauthenticated.
 */
export type HubTokenFailureKind = 'rejected' | 'unavailable' | 'not_accepted';

/**
 * Classify anything a `verifyToken` function threw. Duck-typed so it works
 * across copies of this package: any error with `transient: true` is
 * `unavailable` (a service's own composite verifier can use that too), a
 * `HubTokenError` with code `legacy_disabled` is `not_accepted`, everything
 * else (including plain jsonwebtoken errors on the HS256-only path) is
 * `rejected`, which is the pre-0.3.1 behavior.
 */
export function classifyHubTokenFailure(err: unknown): HubTokenFailureKind {
  if (err && typeof err === 'object') {
    const e = err as { name?: unknown; code?: unknown; transient?: unknown };
    if (e.transient === true) return 'unavailable';
    if (e.name === 'HubTokenError' && e.code === 'legacy_disabled') return 'not_accepted';
  }
  return 'rejected';
}

/** The token's `exp` when it is a number, read WITHOUT verifying anything. */
function peekExp(token: string): number | undefined {
  const payload = token.split('.')[1];
  if (!payload) return undefined;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    const exp = parsed && typeof parsed === 'object' ? (parsed as { exp?: unknown }).exp : undefined;
    return typeof exp === 'number' && Number.isFinite(exp) ? exp : undefined;
  } catch {
    return undefined;
  }
}

/** Claims of a Hub-issued token. Every claim the Hub sets is preserved. */
export interface HubTokenClaims {
  id: string;
  email?: string;
  name?: string;
  picture?: string;
  iat?: number;
  exp?: number;
  iss?: string;
  aud?: string | string[];
  auth_time?: number;
  token_use?: string;
  scope?: string;
  grant_id?: string;
  [claim: string]: unknown;
}

export interface HubTokenVerifierOptions {
  /** Required `iss` for ES384 tokens (the Hub's public origin). Default: env `HUB_JWT_ISSUER`. Required. */
  issuer?: string;
  /** Where ES384 public keys come from. Default: createHubKeySet() (env `HUB_JWT_PUBLIC_KEYS`, else `${HUB_URL}/.well-known/jwks.json`). */
  keySet?: HubKeySet;
  /** The legacy shared secret (today's JWT_SECRET). Omit once legacy acceptance is retired. */
  legacySecret?: string;
  /** Accept HS256 tokens signed with legacySecret. Default: env `ACCEPT_LEGACY_HS256` !== 'false' (on). */
  acceptLegacyHs256?: boolean;
  /** Seconds of clock skew tolerated on exp/nbf. Default 0. */
  clockToleranceSeconds?: number;
  /** Clock in ms (tests). Default: the real clock. */
  now?: () => number;
}

export interface VerifyHubTokenOptions {
  /** The audience this caller accepts, e.g. the suite's session audience or the service's agent audience. */
  audience: string;
}

export interface HubTokenVerifier {
  /** Resolves the claims of a valid token; rejects with HubTokenError otherwise. */
  verify(token: string, options: VerifyHubTokenOptions): Promise<HubTokenClaims>;
  readonly issuer: string;
  readonly acceptsLegacyHs256: boolean;
}

/** `ACCEPT_LEGACY_HS256`: on unless explicitly 'false' (or '0' / 'off' / 'no'). */
export function legacyHs256AcceptedFromEnv(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = (env.ACCEPT_LEGACY_HS256 ?? '').trim().toLowerCase();
  return !(raw === 'false' || raw === '0' || raw === 'off' || raw === 'no');
}

function audienceMatches(aud: unknown, expected: string): boolean {
  return Array.isArray(aud) ? aud.includes(expected) : aud === expected;
}

function mapJwtError(err: unknown): HubTokenError {
  if (err instanceof HubTokenError) return err;
  if (err instanceof jwt.TokenExpiredError) return new HubTokenError('expired', 'token expired');
  return new HubTokenError('invalid', err instanceof Error ? err.message : 'invalid token');
}

export function createHubTokenVerifier(options: HubTokenVerifierOptions = {}): HubTokenVerifier {
  const issuer = options.issuer ?? process.env.HUB_JWT_ISSUER ?? '';
  if (!issuer) {
    throw new Error('HubTokenVerifier: issuer is required (option `issuer` or env HUB_JWT_ISSUER)');
  }
  const keySet = options.keySet ?? createHubKeySet();
  const legacySecret = options.legacySecret || undefined;
  const acceptLegacy = (options.acceptLegacyHs256 ?? legacyHs256AcceptedFromEnv()) && !!legacySecret;
  const clockTolerance = options.clockToleranceSeconds ?? 0;
  const clock = options.now;

  async function verify(token: string, { audience }: VerifyHubTokenOptions): Promise<HubTokenClaims> {
    if (!audience) throw new HubTokenError('invalid', 'audience is required');
    const header = peekJwtHeader(token);
    if (!header) throw new HubTokenError('malformed', 'not a JWT');
    const clockTimestamp = clock ? Math.floor(clock() / 1000) : undefined;

    // For a token this verifier cannot check (or will not): an `exp` already in
    // the past makes it dead everywhere, so say `expired` rather than keep it.
    // Same comparison as jsonwebtoken (expired once now >= exp + tolerance).
    const unlessExpired = (err: HubTokenError): HubTokenError => {
      const exp = peekExp(token);
      const nowSeconds = clockTimestamp ?? Math.floor(Date.now() / 1000);
      return exp !== undefined && nowSeconds >= exp + clockTolerance
        ? new HubTokenError('expired', 'token expired')
        : err;
    };

    let payload: unknown;
    if (header.alg === 'ES384') {
      const kid = header.kid;
      if (typeof kid !== 'string' || kid.length === 0) throw new HubTokenError('unknown_kid', 'missing kid');
      // A key set is documented never to throw; one that does (a custom
      // implementation) is treated like one that could not load.
      const key = await Promise.resolve().then(() => keySet.getKey(kid)).catch(() => null);
      if (!key) {
        let loaded = false;
        try { loaded = keySet.kids().length > 0; } catch { /* treated as not loaded */ }
        throw unlessExpired(!loaded
          ? new HubTokenError('unknown_kid', 'Hub key set unavailable', { transient: true })
          : new HubTokenError('unknown_kid', 'kid not in the Hub key set', { transient: true }));
      }
      try {
        payload = jwt.verify(token, key, {
          algorithms: ['ES384'],
          issuer,
          clockTolerance,
          clockTimestamp,
        });
      } catch (err) {
        throw mapJwtError(err);
      }
      // Checked here rather than by jsonwebtoken so a wrong audience has its own code
      // (callers answer 403 for it); the signature, issuer and expiry are already verified.
      if (!audienceMatches((payload as { aud?: unknown } | null)?.aud, audience)) {
        throw new HubTokenError('wrong_audience', 'token minted for another audience');
      }
    } else if (header.alg === 'HS256') {
      if (!acceptLegacy || !legacySecret) throw unlessExpired(new HubTokenError('legacy_disabled', 'legacy HS256 tokens are not accepted'));
      try {
        payload = jwt.verify(token, legacySecret, {
          algorithms: ['HS256'],
          clockTolerance,
          clockTimestamp,
        });
      } catch (err) {
        throw mapJwtError(err);
      }
      const claims = payload as Record<string, unknown>;
      if (claims && typeof claims === 'object') {
        if (claims.iss !== undefined && claims.iss !== issuer) throw new HubTokenError('invalid', 'wrong issuer');
        if (claims.aud !== undefined && !audienceMatches(claims.aud, audience)) throw new HubTokenError('wrong_audience', 'token minted for another audience');
      }
    } else {
      throw new HubTokenError('unsupported_alg', 'unsupported algorithm');
    }

    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new HubTokenError('malformed', 'payload is not a claims object');
    }
    const claims = payload as HubTokenClaims;
    if (typeof claims.id !== 'string') throw new HubTokenError('malformed', 'missing id claim');
    return claims;
  }

  return { verify, issuer, acceptsLegacyHs256: acceptLegacy };
}

/**
 * Adapter for the `verifyToken` option of createAuthMiddleware / createAuthRoutes:
 * verifies browser-session tokens against one fixed audience.
 */
export function hubSessionTokenVerifier(verifier: HubTokenVerifier, audience: string) {
  if (!audience) throw new Error('hubSessionTokenVerifier: audience is required');
  return (token: string): Promise<HubTokenClaims> => verifier.verify(token, { audience });
}

/** Adapter for the `verifyToken` option of createAgentAuthMiddleware. */
export function hubAgentTokenVerifier(verifier: HubTokenVerifier) {
  return (token: string, audience: string): Promise<HubTokenClaims> => verifier.verify(token, { audience });
}
