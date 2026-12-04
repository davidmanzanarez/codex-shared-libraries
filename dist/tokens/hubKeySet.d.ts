/**
 * The Hub's public signing keys, as a service sees them.
 *
 * Two sources, in this order:
 *  1. A static override (`staticJwks`, default env `HUB_JWT_PUBLIC_KEYS`, a
 *     JWKS JSON string). No network at all. For tests, and for a service that
 *     must not depend on the fetch. A malformed override throws at creation,
 *     so a bad deploy fails at startup instead of rejecting every request.
 *  2. `${hubUrl}/.well-known/jwks.json` (hubUrl default env `HUB_URL`), kept
 *     in memory.
 *
 * Fetch rules (the request path is never blocked for long and never throws):
 *  - first use loads the set; until a load has succeeded, a failed load is
 *    retried at most every `initialRetryIntervalMs` (default 5 s), so a
 *    service that starts before the Hub recovers by itself;
 *  - after that, an unknown `kid` triggers a refresh at most once every
 *    `unknownKidRefreshIntervalMs` (default 60 s), so random kids cannot turn
 *    the service into a fetch amplifier against the Hub;
 *  - a set older than `maxAgeMs` (default 5 min, the Hub's cache lifetime) is
 *    refreshed in the background while the cached keys keep answering, so a
 *    key the Hub has withdrawn stops verifying within minutes;
 *  - every fetch has a `timeoutMs` (default 3 s) deadline, concurrent callers
 *    share one in-flight fetch, and a failure keeps the last good set.
 */
import type { KeyObject } from 'node:crypto';
import { type JwkSet } from './jwk.js';
export declare const HUB_JWKS_PATH = "/.well-known/jwks.json";
export interface HubKeySetOptions {
    /** Hub base URL reachable from this service. Default: env `HUB_URL`. */
    hubUrl?: string;
    /** Static key set (JWKS object or JSON string). Default: env `HUB_JWT_PUBLIC_KEYS`. When set, nothing is fetched. */
    staticJwks?: string | JwkSet;
    /** Injectable fetch (tests). Default: globalThis.fetch. */
    fetchFn?: typeof fetch;
    /** Deadline for one fetch, ms. Default 3000. */
    timeoutMs?: number;
    /** Minimum spacing of refreshes caused by an unknown kid, ms. Default 60000. */
    unknownKidRefreshIntervalMs?: number;
    /** Minimum spacing of retries before the first successful load, ms. Default 5000. */
    initialRetryIntervalMs?: number;
    /** Age after which the cached set is refreshed in the background, ms. Default 300000. */
    maxAgeMs?: number;
    /** Clock (tests). Default Date.now. */
    now?: () => number;
    /** Receives a one-line reason whenever a fetch fails. Default console.warn. */
    onError?: (message: string) => void;
}
export interface HubKeySet {
    /** The public key for `kid`, or null. Never throws. May wait for one fetch (bounded by timeoutMs). */
    getKey(kid: string): Promise<KeyObject | null>;
    /** Fetch now (ignores the spacing rules; shares an in-flight fetch). Resolves true when a set was loaded. Never throws. */
    refresh(): Promise<boolean>;
    /** The kids currently cached. */
    kids(): string[];
    /** 'static' (override), 'remote' (fetched from the Hub) or 'none' (neither configured: no key ever matches). */
    readonly source: 'static' | 'remote' | 'none';
}
export declare function createHubKeySet(options?: HubKeySetOptions): HubKeySet;
//# sourceMappingURL=hubKeySet.d.ts.map