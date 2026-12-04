import { type HubKeySet } from './hubKeySet.js';
export type HubTokenErrorCode = 'malformed' | 'unsupported_alg' | 'unknown_kid' | 'legacy_disabled' | 'wrong_audience' | 'expired' | 'invalid';
export declare class HubTokenError extends Error {
    readonly code: HubTokenErrorCode;
    /**
     * True when the token could not be verified right now (its key is not in the
     * key set this service holds, or no key set is loaded), as opposed to being
     * bad. Callers must not delete a session cookie for a transient failure.
     */
    readonly transient: boolean;
    constructor(code: HubTokenErrorCode, message?: string, options?: {
        transient?: boolean;
    });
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
export declare function classifyHubTokenFailure(err: unknown): HubTokenFailureKind;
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
export declare function legacyHs256AcceptedFromEnv(env?: NodeJS.ProcessEnv): boolean;
export declare function createHubTokenVerifier(options?: HubTokenVerifierOptions): HubTokenVerifier;
/**
 * Adapter for the `verifyToken` option of createAuthMiddleware / createAuthRoutes:
 * verifies browser-session tokens against one fixed audience.
 */
export declare function hubSessionTokenVerifier(verifier: HubTokenVerifier, audience: string): (token: string) => Promise<HubTokenClaims>;
/** Adapter for the `verifyToken` option of createAgentAuthMiddleware. */
export declare function hubAgentTokenVerifier(verifier: HubTokenVerifier): (token: string, audience: string) => Promise<HubTokenClaims>;
//# sourceMappingURL=hubTokenVerifier.d.ts.map