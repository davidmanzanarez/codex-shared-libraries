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
import { parseJwkSet, type JwkSet } from './jwk.js';

export const HUB_JWKS_PATH = '/.well-known/jwks.json';
const MAX_JWKS_BYTES = 64 * 1024;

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

export function createHubKeySet(options: HubKeySetOptions = {}): HubKeySet {
  const staticJwks = options.staticJwks ?? (process.env.HUB_JWT_PUBLIC_KEYS || undefined);
  const hubUrl = (options.hubUrl ?? process.env.HUB_URL ?? '').replace(/\/+$/, '');
  const fetchFn = options.fetchFn ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 3000;
  const unknownKidInterval = options.unknownKidRefreshIntervalMs ?? 60_000;
  const initialRetryInterval = options.initialRetryIntervalMs ?? 5_000;
  const maxAgeMs = options.maxAgeMs ?? 300_000;
  const now = options.now ?? Date.now;
  const onError = options.onError ?? ((m: string) => console.warn(`[hub-keys] ${m}`));

  if (staticJwks !== undefined) {
    // Throws on a malformed override: a configuration error belongs at startup.
    const keys = parseJwkSet(staticJwks);
    return {
      source: 'static',
      getKey: async (kid) => keys.get(kid) ?? null,
      refresh: async () => true,
      kids: () => [...keys.keys()],
    };
  }

  if (!hubUrl) {
    return {
      source: 'none',
      getKey: async () => null,
      refresh: async () => false,
      kids: () => [],
    };
  }

  const url = `${hubUrl}${HUB_JWKS_PATH}`;
  let keys: Map<string, KeyObject> | null = null;
  let loadedAt = 0;
  let lastAttemptAt = Number.NEGATIVE_INFINITY;
  let inflight: Promise<boolean> | null = null;

  async function load(): Promise<boolean> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const controller = new AbortController();
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Error(`timed out after ${timeoutMs} ms`));
      }, timeoutMs); // not unref'd: it is cleared as soon as the fetch settles
    });
    try {
      const fetched = (async () => {
        const res = await fetchFn(url, { headers: { accept: 'application/json' }, signal: controller.signal });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const text = await res.text();
        if (text.length > MAX_JWKS_BYTES) throw new Error('key set too large');
        return parseJwkSet(text);
      })();
      fetched.catch(() => {}); // the race below may settle first; never leave a rejection unhandled
      keys = await Promise.race([fetched, deadline]);
      loadedAt = now();
      return true;
    } catch (err) {
      onError(`could not load ${url}: ${err instanceof Error ? err.message : String(err)}${keys ? ' (keeping the cached set)' : ''}`);
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  function fetchOnce(): Promise<boolean> {
    if (inflight) return inflight;
    lastAttemptAt = now();
    inflight = load().finally(() => { inflight = null; });
    return inflight;
  }

  return {
    source: 'remote',
    kids: () => (keys ? [...keys.keys()] : []),
    refresh: () => fetchOnce(),
    async getKey(kid: string): Promise<KeyObject | null> {
      try {
        const t = now();
        const cached = keys?.get(kid);
        if (cached) {
          if (t - loadedAt >= maxAgeMs && !inflight && t - lastAttemptAt >= initialRetryInterval) {
            void fetchOnce(); // background; the cached key answers this request
          }
          return cached;
        }
        if (inflight) {
          await inflight;
        } else {
          const spacing = keys ? unknownKidInterval : initialRetryInterval;
          if (t - lastAttemptAt >= spacing) await fetchOnce();
        }
        return keys?.get(kid) ?? null;
      } catch {
        return null;
      }
    },
  };
}
