import { parseJwkSet } from './jwk.js';
export const HUB_JWKS_PATH = '/.well-known/jwks.json';
const MAX_JWKS_BYTES = 64 * 1024;
export function createHubKeySet(options = {}) {
    const staticJwks = options.staticJwks ?? (process.env.HUB_JWT_PUBLIC_KEYS || undefined);
    const hubUrl = (options.hubUrl ?? process.env.HUB_URL ?? '').replace(/\/+$/, '');
    const fetchFn = options.fetchFn ?? globalThis.fetch;
    const timeoutMs = options.timeoutMs ?? 3000;
    const unknownKidInterval = options.unknownKidRefreshIntervalMs ?? 60_000;
    const initialRetryInterval = options.initialRetryIntervalMs ?? 5_000;
    const maxAgeMs = options.maxAgeMs ?? 300_000;
    const now = options.now ?? Date.now;
    const onError = options.onError ?? ((m) => console.warn(`[hub-keys] ${m}`));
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
    let keys = null;
    let loadedAt = 0;
    let lastAttemptAt = Number.NEGATIVE_INFINITY;
    let inflight = null;
    async function load() {
        let timer;
        const controller = new AbortController();
        const deadline = new Promise((_, reject) => {
            timer = setTimeout(() => {
                controller.abort();
                reject(new Error(`timed out after ${timeoutMs} ms`));
            }, timeoutMs); // not unref'd: it is cleared as soon as the fetch settles
        });
        try {
            const fetched = (async () => {
                const res = await fetchFn(url, { headers: { accept: 'application/json' }, signal: controller.signal });
                if (!res.ok)
                    throw new Error(`HTTP ${res.status}`);
                const text = await res.text();
                if (text.length > MAX_JWKS_BYTES)
                    throw new Error('key set too large');
                return parseJwkSet(text);
            })();
            fetched.catch(() => { }); // the race below may settle first; never leave a rejection unhandled
            keys = await Promise.race([fetched, deadline]);
            loadedAt = now();
            return true;
        }
        catch (err) {
            onError(`could not load ${url}: ${err instanceof Error ? err.message : String(err)}${keys ? ' (keeping the cached set)' : ''}`);
            return false;
        }
        finally {
            clearTimeout(timer);
        }
    }
    function fetchOnce() {
        if (inflight)
            return inflight;
        lastAttemptAt = now();
        inflight = load().finally(() => { inflight = null; });
        return inflight;
    }
    return {
        source: 'remote',
        kids: () => (keys ? [...keys.keys()] : []),
        refresh: () => fetchOnce(),
        async getKey(kid) {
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
                }
                else {
                    const spacing = keys ? unknownKidInterval : initialRetryInterval;
                    if (t - lastAttemptAt >= spacing)
                        await fetchOnce();
                }
                return keys?.get(kid) ?? null;
            }
            catch {
                return null;
            }
        },
    };
}
//# sourceMappingURL=hubKeySet.js.map