import { type Es384PublicJwk, type JwkSet } from './jwk.js';
/** Where the service keeps its private key. Back it with your own table. */
export interface KeyValueStore {
    get(name: string): string | null | undefined | Promise<string | null | undefined>;
    /**
     * Store `value` under `name`. Ideally insert-if-absent: if two processes
     * race on first start, the value read back after set() is the one used.
     */
    set(name: string, value: string): void | Promise<void>;
}
export interface ServiceTokenKeyOptions {
    /** The service name; becomes `iss` and `aud` of every token. */
    service: string;
    store: KeyValueStore;
    /** Storage name of the private key. Default 'service_token_signing_key'. */
    keyName?: string;
    /** Seconds of clock skew tolerated on exp/nbf. Default 0. */
    clockToleranceSeconds?: number;
    /** Clock in ms (tests). Default: the real clock. */
    now?: () => number;
}
export interface ServiceTokenClaims {
    iss: string;
    aud: string;
    iat: number;
    exp: number;
    [claim: string]: unknown;
}
export interface ServiceTokenKey {
    readonly service: string;
    /** RFC 7638 thumbprint of the public key. */
    readonly kid: string;
    readonly publicJwk: Es384PublicJwk;
    /** Sign `claims` (iss/aud/iat/exp are set here and cannot be overridden). */
    sign(claims: Record<string, unknown>, options: {
        expiresInSeconds: number;
    }): string;
    /** Claims of a token this service minted; throws HubTokenError otherwise. */
    verify(token: string): ServiceTokenClaims;
    /** The public key as a JWKS (only if the service chooses to publish it; nothing requires that). */
    jwks(): JwkSet;
}
export declare const DEFAULT_SERVICE_KEY_NAME = "service_token_signing_key";
/**
 * Load the service's signing key from `store`, creating and storing a new one
 * on first start. A stored value that is not a usable key throws (it is never
 * silently replaced: that would sign every native client out and hide the
 * corruption).
 */
export declare function loadServiceTokenKey(options: ServiceTokenKeyOptions): Promise<ServiceTokenKey>;
//# sourceMappingURL=serviceTokenKey.d.ts.map