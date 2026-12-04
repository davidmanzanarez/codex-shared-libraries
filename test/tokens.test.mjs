process.env.NODE_ENV = 'production';
delete process.env.HUB_JWT_PUBLIC_KEYS;
delete process.env.HUB_URL;
delete process.env.HUB_JWT_ISSUER;
delete process.env.ACCEPT_LEGACY_HS256;

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { Hono } from 'hono';
import jwt from 'jsonwebtoken';

const {
  createHubKeySet,
  createHubTokenVerifier,
  hubSessionTokenVerifier,
  hubAgentTokenVerifier,
  loadServiceTokenKey,
  es384PublicJwk,
  jwkThumbprint,
  parseJwkSet,
  peekJwtHeader,
  HubTokenError,
  HUB_JWKS_PATH,
} = await import('../dist/tokens/index.js');
const { createAuthMiddleware, createAgentAuthMiddleware } = await import('../dist/middleware/index.js');
const { createAuthRoutes } = await import('../dist/routes/index.js');
const root = await import('../dist/index.js');

const ISSUER = 'https://issuer.example.com';
const SESSION_AUD = 'suite-session';
const LEGACY = 'legacy-test-secret-not-a-real-one';
const OWNER = { id: 'owner-1', email: 'owner@example.com', name: 'Owner', picture: '' };

function newKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const jwk = es384PublicJwk(privateKey);
  return { privateKey, publicKey, jwk, kid: jwk.kid };
}
const HUB = newKey();
const HUB2 = newKey();
const jwks = (...keys) => ({ keys: keys.map((k) => k.jwk) });

const defined = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
const signEs = (claims = {}, { key = HUB, kid = key.kid, ...opts } = {}) => jwt.sign(
  defined({ ...OWNER, iss: ISSUER, aud: SESSION_AUD, auth_time: 1, ...claims }),
  key.privateKey,
  defined({ algorithm: 'ES384', keyid: kid, expiresIn: 3600, ...opts }),
);
const signHs = (claims = {}, secret = LEGACY, opts = {}) => jwt.sign(
  defined({ ...OWNER, ...claims }), secret, defined({ algorithm: 'HS256', expiresIn: 3600, ...opts }),
);
const b64u = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

function verifier(over = {}) {
  return createHubTokenVerifier({
    issuer: ISSUER,
    keySet: createHubKeySet({ staticJwks: jwks(HUB) }),
    legacySecret: LEGACY,
    acceptLegacyHs256: true,
    ...over,
  });
}
async function rejects(promise, code) {
  await assert.rejects(promise, (err) => {
    assert.ok(err instanceof HubTokenError, `expected HubTokenError, got ${err}`);
    if (code) assert.equal(err.code, code);
    return true;
  });
}

// ---------------------------------------------------------------- JWK helpers

test('kid is the RFC 7638 thumbprint and the published JWK has no private member', () => {
  const pub = HUB.publicKey.export({ format: 'jwk' });
  const expected = createHash('sha256')
    .update(`{"crv":"P-384","kty":"EC","x":"${pub.x}","y":"${pub.y}"}`).digest('base64url');
  assert.equal(HUB.kid, expected);
  assert.equal(jwkThumbprint(pub), expected);
  assert.deepEqual(Object.keys(HUB.jwk).sort(), ['alg', 'crv', 'kid', 'kty', 'use', 'x', 'y']);
  assert.equal(es384PublicJwk(HUB.publicKey).kid, HUB.kid, 'same kid from the public or the private half');
});

test('parseJwkSet skips private, foreign-curve, non-EC and kid-less keys', () => {
  const p256 = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ format: 'jwk' });
  const priv = HUB2.privateKey.export({ format: 'jwk' });
  const set = parseJwkSet({
    keys: [
      HUB.jwk,
      { ...priv, kid: 'private' },
      { ...p256, kid: 'p256' },
      { kty: 'oct', k: 'c2VjcmV0', kid: 'oct' },
      { ...HUB2.jwk, kid: undefined },
      { ...HUB2.jwk, kid: 'rs', alg: 'RS256' },
    ],
  });
  assert.deepEqual([...set.keys()], [HUB.kid]);
  assert.throws(() => parseJwkSet({ nope: true }));
  assert.throws(() => parseJwkSet('not json'));
});

test('peekJwtHeader reads only well-formed compact tokens', () => {
  assert.equal(peekJwtHeader(signEs()).kid, HUB.kid);
  assert.equal(peekJwtHeader('a.b'), null);
  assert.equal(peekJwtHeader(`${b64u([1])}.e30.x`), null);
  assert.equal(peekJwtHeader('x'.repeat(9000)), null);
  assert.equal(peekJwtHeader(undefined), null);
});

test('the root entry point re-exports the token API', () => {
  assert.equal(typeof root.createHubTokenVerifier, 'function');
  assert.equal(typeof root.loadServiceTokenKey, 'function');
  assert.equal(HUB_JWKS_PATH, '/.well-known/jwks.json');
});

// ------------------------------------------------------------ verification rule

test('ES384 good path: claims preserved, iss and aud enforced', async () => {
  const claims = await verifier().verify(signEs({ token_use: undefined }), { audience: SESSION_AUD });
  assert.equal(claims.id, OWNER.id);
  assert.equal(claims.email, OWNER.email);
  assert.equal(claims.iss, ISSUER);
  assert.equal(claims.aud, SESSION_AUD);
  assert.equal(claims.auth_time, 1);
});

test('ES384 agent token: verified against the caller\'s own audience', async () => {
  const token = signEs({ aud: 'notes-service', token_use: 'agent', scope: 'notes:write', grant_id: 'g1' }, { expiresIn: 600 });
  const claims = await verifier().verify(token, { audience: 'notes-service' });
  assert.equal(claims.grant_id, 'g1');
  await rejects(verifier().verify(token, { audience: SESSION_AUD }), 'wrong_audience');
});

test('ES384 with an unknown kid, or no kid, is rejected', async () => {
  await rejects(verifier().verify(signEs({}, { kid: 'not-a-known-kid' }), { audience: SESSION_AUD }), 'unknown_kid');
  await rejects(verifier().verify(signEs({}, { key: HUB2 }), { audience: SESSION_AUD }), 'unknown_kid');
  const noKid = jwt.sign({ ...OWNER, iss: ISSUER, aud: SESSION_AUD }, HUB.privateKey, { algorithm: 'ES384' });
  await rejects(verifier().verify(noKid, { audience: SESSION_AUD }), 'unknown_kid');
});

test('ES384 signed by another key but naming the Hub kid fails the signature', async () => {
  await rejects(verifier().verify(signEs({}, { key: HUB2, kid: HUB.kid }), { audience: SESSION_AUD }), 'invalid');
});

test('ES384 with the wrong issuer, or none, is rejected', async () => {
  await rejects(verifier().verify(signEs({ iss: 'https://evil.example.com' }), { audience: SESSION_AUD }), 'invalid');
  await rejects(verifier().verify(signEs({ iss: undefined }), { audience: SESSION_AUD }), 'invalid');
});

test('ES384 with the wrong audience, or none, is rejected', async () => {
  await rejects(verifier().verify(signEs({ aud: 'other' }), { audience: SESSION_AUD }), 'wrong_audience');
  await rejects(verifier().verify(signEs({ aud: undefined }), { audience: SESSION_AUD }), 'wrong_audience');
  assert.equal((await verifier().verify(signEs({ aud: ['x', SESSION_AUD] }), { audience: SESSION_AUD })).id, OWNER.id, 'array aud');
});

test('expired tokens are rejected on both paths', async () => {
  const past = { iat: Math.floor(Date.now() / 1000) - 7200, exp: Math.floor(Date.now() / 1000) - 3600 };
  await rejects(verifier().verify(signEs(past, { expiresIn: undefined }), { audience: SESSION_AUD }), 'expired');
  await rejects(verifier().verify(signHs(past, LEGACY, { expiresIn: undefined }), { audience: SESSION_AUD }), 'expired');
});

test('the injected clock decides expiry', async () => {
  const token = signEs();
  const later = verifier({ now: () => Date.now() + 2 * 3600 * 1000 });
  await rejects(later.verify(token, { audience: SESSION_AUD }), 'expired');
});

test('algorithm confusion: HS256 "signed" with the Hub public key is rejected, legacy on or off', async () => {
  const pem = HUB.publicKey.export({ format: 'pem', type: 'spki' }).toString();
  const forgedWithPem = jwt.sign({ ...OWNER, iss: ISSUER, aud: SESSION_AUD }, pem, { algorithm: 'HS256', keyid: HUB.kid });
  const forgedWithJwk = jwt.sign({ ...OWNER, iss: ISSUER, aud: SESSION_AUD }, JSON.stringify(HUB.jwk), { algorithm: 'HS256', keyid: HUB.kid });
  for (const legacyOn of [true, false]) {
    const v = verifier({ acceptLegacyHs256: legacyOn });
    await rejects(v.verify(forgedWithPem, { audience: SESSION_AUD }), legacyOn ? 'invalid' : 'legacy_disabled');
    await rejects(v.verify(forgedWithJwk, { audience: SESSION_AUD }), legacyOn ? 'invalid' : 'legacy_disabled');
  }
  // Same forgery with the header claiming ES384: the HMAC bytes are not an ECDSA signature.
  const [, body, sig] = forgedWithPem.split('.');
  const relabelled = `${b64u({ alg: 'ES384', typ: 'JWT', kid: HUB.kid })}.${body}.${sig}`;
  await rejects(verifier().verify(relabelled, { audience: SESSION_AUD }), 'invalid');
});

test('alg none and every other algorithm are rejected', async () => {
  const body = b64u({ ...OWNER, iss: ISSUER, aud: SESSION_AUD, exp: Math.floor(Date.now() / 1000) + 600 });
  for (const alg of ['none', 'None', 'NONE']) {
    await rejects(verifier().verify(`${b64u({ alg, typ: 'JWT' })}.${body}.`, { audience: SESSION_AUD }), 'unsupported_alg');
  }
  await rejects(verifier().verify(`${b64u({ typ: 'JWT' })}.${body}.`, { audience: SESSION_AUD }), 'unsupported_alg');
  const es256 = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
  await rejects(verifier().verify(jwt.sign({ ...OWNER }, es256, { algorithm: 'ES256', keyid: HUB.kid }), { audience: SESSION_AUD }), 'unsupported_alg');
  await rejects(verifier().verify(jwt.sign({ ...OWNER }, LEGACY, { algorithm: 'HS384' }), { audience: SESSION_AUD }), 'unsupported_alg');
  await rejects(verifier().verify('garbage', { audience: SESSION_AUD }), 'malformed');
});

test('legacy HS256 on: old tokens (no iss/aud) and stamped tokens pass, wrong iss/aud and wrong secret fail', async () => {
  const v = verifier();
  assert.equal(v.acceptsLegacyHs256, true);
  assert.equal((await v.verify(signHs(), { audience: SESSION_AUD })).id, OWNER.id);
  assert.equal((await v.verify(signHs({ iss: ISSUER, aud: SESSION_AUD }), { audience: SESSION_AUD })).aud, SESSION_AUD);
  await rejects(v.verify(signHs({ iss: 'https://evil.example.com' }), { audience: SESSION_AUD }), 'invalid');
  await rejects(v.verify(signHs({ aud: 'notes-service' }), { audience: SESSION_AUD }), 'wrong_audience');
  await rejects(v.verify(signHs({}, 'another-secret'), { audience: SESSION_AUD }), 'invalid');
});

test('legacy HS256 off: by option, by env ACCEPT_LEGACY_HS256=false, or with no legacy secret', async () => {
  await rejects(verifier({ acceptLegacyHs256: false }).verify(signHs(), { audience: SESSION_AUD }), 'legacy_disabled');
  await rejects(verifier({ legacySecret: undefined }).verify(signHs(), { audience: SESSION_AUD }), 'legacy_disabled');
  process.env.ACCEPT_LEGACY_HS256 = 'false';
  try {
    const v = verifier({ acceptLegacyHs256: undefined });
    assert.equal(v.acceptsLegacyHs256, false);
    await rejects(v.verify(signHs(), { audience: SESSION_AUD }), 'legacy_disabled');
    // ES384 is unaffected
    assert.equal((await v.verify(signEs(), { audience: SESSION_AUD })).id, OWNER.id);
  } finally {
    delete process.env.ACCEPT_LEGACY_HS256;
  }
  assert.equal(verifier({ acceptLegacyHs256: undefined }).acceptsLegacyHs256, true, 'default is on');
});

test('the issuer is required, from the option or env HUB_JWT_ISSUER', () => {
  assert.throws(() => createHubTokenVerifier({ keySet: createHubKeySet({ staticJwks: jwks(HUB) }) }), /issuer/);
  process.env.HUB_JWT_ISSUER = ISSUER;
  try {
    assert.equal(createHubTokenVerifier({ keySet: createHubKeySet({ staticJwks: jwks(HUB) }) }).issuer, ISSUER);
  } finally {
    delete process.env.HUB_JWT_ISSUER;
  }
});

// -------------------------------------------------------------- key set client

function fakeHub(initial) {
  const state = { set: initial, mode: 'ok', calls: 0, urls: [] };
  const fetchFn = async (url, init) => {
    state.calls += 1;
    state.urls.push(String(url));
    if (state.mode === 'down') throw new TypeError('fetch failed');
    if (state.mode === '500') return new Response('oops', { status: 500 });
    if (state.mode === 'hang') {
      return new Promise((_, reject) => init?.signal?.addEventListener('abort', () => reject(new Error('aborted'))));
    }
    return new Response(JSON.stringify(state.set), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  return { state, fetchFn };
}
function clock(start = 1_800_000_000_000) {
  let t = start;
  return { now: () => t, advance: (ms) => { t += ms; } };
}
const quiet = () => {};

test('key set: fetched from HUB_URL lazily, cached, and refreshed on an unknown kid at most once a minute', async () => {
  const hub = fakeHub(jwks(HUB));
  const clk = clock();
  const ks = createHubKeySet({ hubUrl: 'http://hub.internal:1234/', fetchFn: hub.fetchFn, now: clk.now, onError: quiet });
  assert.equal(ks.source, 'remote');
  assert.equal(hub.state.calls, 0, 'nothing fetched before first use');
  const v = verifier({ keySet: ks });

  await v.verify(signEs(), { audience: SESSION_AUD });
  assert.equal(hub.state.calls, 1);
  assert.equal(hub.state.urls[0], 'http://hub.internal:1234/.well-known/jwks.json');
  await v.verify(signEs(), { audience: SESSION_AUD });
  assert.equal(hub.state.calls, 1, 'cached');

  // Hub rotates: publishes HUB2. A token with the new kid triggers one refresh.
  hub.state.set = jwks(HUB2, HUB);
  clk.advance(61_000);
  assert.equal((await v.verify(signEs({}, { key: HUB2 }), { audience: SESSION_AUD })).id, OWNER.id);
  assert.equal(hub.state.calls, 2);

  // Random kids within the minute: no further fetches.
  for (let i = 0; i < 5; i++) {
    await rejects(v.verify(signEs({}, { kid: `random-${i}` }), { audience: SESSION_AUD }), 'unknown_kid');
  }
  assert.equal(hub.state.calls, 2);
  clk.advance(60_000);
  await rejects(v.verify(signEs({}, { kid: 'random-x' }), { audience: SESSION_AUD }), 'unknown_kid');
  assert.equal(hub.state.calls, 3, 'one refresh after the minute');
});

test('key set: concurrent requests share one fetch', async () => {
  const hub = fakeHub(jwks(HUB));
  const ks = createHubKeySet({ hubUrl: 'http://hub.internal:1234', fetchFn: hub.fetchFn, onError: quiet });
  const v = verifier({ keySet: ks });
  await Promise.all(Array.from({ length: 10 }, () => v.verify(signEs(), { audience: SESSION_AUD })));
  assert.equal(hub.state.calls, 1);
});

test('key set: a stale set is refreshed in the background and a withdrawn key stops verifying', async () => {
  const hub = fakeHub(jwks(HUB, HUB2));
  const clk = clock();
  const ks = createHubKeySet({ hubUrl: 'http://hub.internal:1234', fetchFn: hub.fetchFn, now: clk.now, onError: quiet });
  const v = verifier({ keySet: ks });
  await v.verify(signEs({}, { key: HUB2 }), { audience: SESSION_AUD });
  hub.state.set = jwks(HUB); // HUB2 withdrawn
  clk.advance(300_000);
  await v.verify(signEs({}, { key: HUB2 }), { audience: SESSION_AUD }); // served from cache, refresh kicked off
  await ks.refresh(); // join the in-flight background fetch
  assert.deepEqual(ks.kids(), [HUB.kid]);
  await rejects(v.verify(signEs({}, { key: HUB2 }), { audience: SESSION_AUD }), 'unknown_kid');
});

test('key set: Hub unreachable with no cached set: rejects without throwing, retries, recovers by itself', async () => {
  const hub = fakeHub(jwks(HUB));
  hub.state.mode = 'down';
  const clk = clock();
  const errors = [];
  const ks = createHubKeySet({ hubUrl: 'http://hub.internal:1234', fetchFn: hub.fetchFn, now: clk.now, onError: (m) => errors.push(m) });
  const v = verifier({ keySet: ks });

  assert.equal(await ks.getKey(HUB.kid), null, 'getKey resolves null, never throws');
  await rejects(v.verify(signEs(), { audience: SESSION_AUD }), 'unknown_kid');
  assert.equal(hub.state.calls, 1, 'retry spacing holds before the first success');
  assert.ok(errors.length >= 1 && /could not load/.test(errors[0]));
  hub.state.mode = '500';
  clk.advance(5_000);
  await rejects(v.verify(signEs(), { audience: SESSION_AUD }), 'unknown_kid');
  assert.equal(hub.state.calls, 2);

  hub.state.mode = 'ok'; // the Hub has started
  clk.advance(5_000);
  assert.equal((await v.verify(signEs(), { audience: SESSION_AUD })).id, OWNER.id);
  assert.equal(hub.state.calls, 3);
});

test('key set: Hub unreachable with a cached set keeps serving the last good keys', async () => {
  const hub = fakeHub(jwks(HUB));
  const clk = clock();
  const ks = createHubKeySet({ hubUrl: 'http://hub.internal:1234', fetchFn: hub.fetchFn, now: clk.now, onError: quiet });
  const v = verifier({ keySet: ks });
  await v.verify(signEs(), { audience: SESSION_AUD });

  hub.state.mode = 'down';
  clk.advance(600_000); // stale: a background refresh is attempted and fails
  assert.equal((await v.verify(signEs(), { audience: SESSION_AUD })).id, OWNER.id);
  assert.equal(await ks.refresh(), false);
  assert.equal((await v.verify(signEs(), { audience: SESSION_AUD })).id, OWNER.id);
  hub.state.mode = '500';
  clk.advance(61_000);
  await rejects(v.verify(signEs({}, { key: HUB2 }), { audience: SESSION_AUD }), 'unknown_kid'); // refresh fails
  assert.equal((await v.verify(signEs(), { audience: SESSION_AUD })).id, OWNER.id, 'still the last good set');
  // A malformed answer is a failure too, not an empty set.
  hub.state.mode = 'ok';
  hub.state.set = { not: 'a key set' };
  assert.equal(await ks.refresh(), false);
  assert.deepEqual(ks.kids(), [HUB.kid]);
});

test('key set: a hanging Hub is abandoned after the timeout', async () => {
  const hub = fakeHub(jwks(HUB));
  hub.state.mode = 'hang';
  const ks = createHubKeySet({ hubUrl: 'http://hub.internal:1234', fetchFn: hub.fetchFn, timeoutMs: 50, onError: quiet });
  const started = Date.now();
  assert.equal(await ks.getKey(HUB.kid), null);
  assert.ok(Date.now() - started < 2000, 'bounded by the timeout');
});

test('key set: an empty published set (Hub without a key) is a valid, empty answer', async () => {
  const hub = fakeHub({ keys: [] });
  const ks = createHubKeySet({ hubUrl: 'http://hub.internal:1234', fetchFn: hub.fetchFn, onError: quiet });
  await rejects(verifier({ keySet: ks }).verify(signEs(), { audience: SESSION_AUD }), 'unknown_kid');
  assert.equal(await verifier({ keySet: ks }).verify(signHs(), { audience: SESSION_AUD }).then((c) => c.id), OWNER.id);
});

test('key set: static override from env HUB_JWT_PUBLIC_KEYS wins and never fetches; a bad override throws at creation', async () => {
  const hub = fakeHub(jwks(HUB2));
  process.env.HUB_JWT_PUBLIC_KEYS = JSON.stringify(jwks(HUB));
  try {
    const ks = createHubKeySet({ hubUrl: 'http://hub.internal:1234', fetchFn: hub.fetchFn });
    assert.equal(ks.source, 'static');
    assert.ok(await ks.getKey(HUB.kid));
    assert.equal(await ks.getKey(HUB2.kid), null);
    assert.equal(hub.state.calls, 0);
    process.env.HUB_JWT_PUBLIC_KEYS = '{"keys": nope';
    assert.throws(() => createHubKeySet({}));
  } finally {
    delete process.env.HUB_JWT_PUBLIC_KEYS;
  }
  assert.equal(createHubKeySet({}).source, 'none');
});

// ----------------------------------------------------- per-service signing key

function memoryStore() {
  const m = new Map();
  return { m, get: (k) => m.get(k), set: (k, v) => { if (!m.has(k)) m.set(k, v); } };
}

test('service key: generated once, persisted, round trip with iss = aud = service', async () => {
  const store = memoryStore();
  const a = await loadServiceTokenKey({ service: 'svc-a', store });
  assert.equal(store.m.size, 1);
  assert.match([...store.m.values()][0], /BEGIN PRIVATE KEY/);
  const again = await loadServiceTokenKey({ service: 'svc-a', store });
  assert.equal(again.kid, a.kid, 'the stored key is reused');

  const token = a.sign({ id: OWNER.id, iss: 'forged', aud: 'forged', exp: 1 }, { expiresInSeconds: 3600 });
  const header = peekJwtHeader(token);
  assert.equal(header.alg, 'ES384');
  assert.equal(header.kid, a.kid);
  const claims = again.verify(token);
  assert.equal(claims.id, OWNER.id);
  assert.equal(claims.iss, 'svc-a');
  assert.equal(claims.aud, 'svc-a');
  assert.equal(claims.exp - claims.iat, 3600, 'reserved claims are set by the helper, not the caller');
  assert.deepEqual(a.jwks(), { keys: [a.publicJwk] });
  assert.equal('d' in a.publicJwk, false);
});

test('service key: a token from one service is refused by another service and by the Hub path', async () => {
  const a = await loadServiceTokenKey({ service: 'svc-a', store: memoryStore() });
  const b = await loadServiceTokenKey({ service: 'svc-b', store: memoryStore() });
  const tokenA = a.sign({ id: OWNER.id }, { expiresInSeconds: 600 });
  assert.throws(() => b.verify(tokenA), (e) => e instanceof HubTokenError && e.code === 'unknown_kid');
  await rejects(verifier().verify(tokenA, { audience: 'svc-a' }), 'unknown_kid');
  assert.throws(() => a.verify(signEs({ aud: 'svc-a', iss: 'svc-a' })), (e) => e.code === 'unknown_kid');
  assert.throws(() => a.verify(signHs({ aud: 'svc-a' })), (e) => e.code === 'unsupported_alg');
  // Same key material but a different service name: iss/aud mismatch.
  const store = memoryStore();
  const x = await loadServiceTokenKey({ service: 'svc-x', store });
  const y = await loadServiceTokenKey({ service: 'svc-y', store });
  assert.throws(() => y.verify(x.sign({ id: OWNER.id }, { expiresInSeconds: 600 })), (e) => e.code === 'invalid');
});

test('service key: expiry, a corrupt stored key and bad arguments', async () => {
  let t = 1_800_000_000_000;
  const k = await loadServiceTokenKey({ service: 'svc-a', store: memoryStore(), now: () => t });
  const token = k.sign({ id: OWNER.id }, { expiresInSeconds: 60 });
  t += 61_000;
  assert.throws(() => k.verify(token), (e) => e.code === 'expired');
  assert.throws(() => k.sign({}, { expiresInSeconds: 0 }));
  await assert.rejects(loadServiceTokenKey({ service: 'svc-a', store: { get: () => 'garbage', set: () => {} } }), /unusable/);
  await assert.rejects(loadServiceTokenKey({ service: '', store: memoryStore() }), /service/);
});

test('service key: async store, first writer wins', async () => {
  const m = new Map([['k', undefined]]);
  const store = {
    get: async (n) => m.get(n),
    set: async (n, v) => { if (!m.get(n)) m.set(n, v); },
  };
  const [a, b] = await Promise.all([
    loadServiceTokenKey({ service: 's', store, keyName: 'k' }),
    loadServiceTokenKey({ service: 's', store, keyName: 'k' }),
  ]);
  assert.equal(a.kid, b.kid);
});

// ------------------------------------------------------- opt-in middleware

function sessionApp(verifyToken, extra = {}) {
  const { requireAuth, getUser } = createAuthMiddleware({
    jwtSecret: verifyToken ? '' : LEGACY,
    hubPublicUrl: 'https://hub.example.com',
    frontendUrl: 'https://app.example.com',
    ownerUserId: OWNER.id,
    verifyToken,
    ...extra,
  });
  const app = new Hono();
  app.get('/api/me', requireAuth, (c) => c.json(getUser(c)));
  return app;
}
const cookie = (token) => ({ headers: { cookie: `auth_token=${token}` } });

test('createAuthMiddleware with verifyToken: ES384 and legacy cookies pass, agent and foreign tokens do not', async () => {
  const app = sessionApp(hubSessionTokenVerifier(verifier(), SESSION_AUD));
  assert.equal((await app.request('/api/me', cookie(signEs()))).status, 200);
  assert.equal((await (await app.request('/api/me', cookie(signEs()))).json()).iss, ISSUER);
  assert.equal((await app.request('/api/me', cookie(signHs()))).status, 200);
  assert.equal((await app.request('/api/me', cookie(signEs({ id: 'someone-else' })))).status, 403);
  // An agent token never opens the cookie door: wrong audience (401) or token_use (403).
  assert.equal((await app.request('/api/me', cookie(signEs({ aud: 'notes-service', token_use: 'agent' })))).status, 401);
  assert.equal((await app.request('/api/me', cookie(signEs({ token_use: 'agent' })))).status, 403);
  // A kid the key set does not hold cannot be verified right now: 503, not 401 (0.3.1).
  assert.equal((await app.request('/api/me', cookie(signEs({}, { key: HUB2 })))).status, 503);
  assert.equal((await app.request('/api/me', cookie(signHs({}, 'wrong')))).status, 401);
});

test('createAuthMiddleware without verifyToken is unchanged: HS256 only', async () => {
  const app = sessionApp(undefined);
  assert.equal((await app.request('/api/me', cookie(signHs()))).status, 200);
  assert.equal((await app.request('/api/me', cookie(signEs()))).status, 401);
  assert.throws(() => createAuthMiddleware({ jwtSecret: '', hubPublicUrl: 'h', frontendUrl: 'f' }), /jwtSecret/);
});

test('createAuthMiddleware with a combined verifier also accepts the service\'s own tokens', async () => {
  const own = await loadServiceTokenKey({ service: 'svc-a', store: memoryStore() });
  const hub = hubSessionTokenVerifier(verifier(), SESSION_AUD);
  const app = sessionApp(async (token) => (peekJwtHeader(token)?.kid === own.kid ? own.verify(token) : hub(token)));
  assert.equal((await app.request('/api/me', cookie(own.sign({ ...OWNER }, { expiresInSeconds: 600 })))).status, 200);
  assert.equal((await app.request('/api/me', cookie(signEs()))).status, 200);
});

test('createAgentAuthMiddleware with verifyToken: audience, scope and owner still enforced', async () => {
  const { requireAgentAuth, getAgentClaims } = createAgentAuthMiddleware({
    jwtSecret: '',
    ownerUserId: OWNER.id,
    audience: 'notes-service',
    requiredScope: 'notes:write',
    verifyToken: hubAgentTokenVerifier(verifier()),
  });
  const app = new Hono();
  app.post('/api/agent/notes', requireAgentAuth, (c) => c.json(getAgentClaims(c)));
  const call = (token) => app.request('/api/agent/notes', { method: 'POST', headers: { authorization: `Bearer ${token}` } });
  const agent = (c = {}, o = {}) => signEs({ aud: 'notes-service', token_use: 'agent', scope: 'notes:write', ...c }, { expiresIn: 600, ...o });

  assert.equal((await call(agent())).status, 200);
  assert.equal((await (await call(agent())).json()).iss, ISSUER);
  assert.equal((await call(agent({ aud: 'other-service' }))).status, 401);
  assert.equal((await call(agent({ scope: 'notes:read' }))).status, 403);
  assert.equal((await call(agent({ id: 'someone-else' }))).status, 403);
  assert.equal((await call(signEs())).status, 401, 'a session token has the session audience');
  // Legacy HS256 agent token during the window: still needs the audience.
  assert.equal((await call(signHs({ aud: 'notes-service', token_use: 'agent', scope: 'notes:write' }))).status, 200);
  assert.equal((await call(signHs({ token_use: 'agent', scope: 'notes:write' }))).status, 401, 'no aud: refused');
});

test('createAuthRoutes with verifyToken: /me and /callback accept ES384 cookies', async () => {
  const routes = createAuthRoutes({
    jwtSecret: '',
    verifyToken: hubSessionTokenVerifier(verifier(), SESSION_AUD),
    hubPublicUrl: 'https://hub.example.com',
    selfUrl: 'https://api.example.com',
    frontendUrl: 'https://app.example.com',
    ownerUserId: OWNER.id,
  });
  const app = new Hono();
  app.route('/api/auth', routes);
  const me = await (await app.request('/api/auth/me', cookie(signEs()))).json();
  assert.equal(me.authenticated, true);
  assert.equal(me.user.id, OWNER.id);
  assert.equal((await (await app.request('/api/auth/me', cookie(signEs({}, { key: HUB2 })))).json()).authenticated, false);
  const cb = await app.request('/api/auth/callback', cookie(signEs()));
  assert.equal(cb.status, 302);
  assert.equal(cb.headers.get('location'), 'https://app.example.com');
});

test('createAuthRoutes with verifyToken: an access token from the Hub refresh endpoint is verified the same way', async () => {
  let minted = signEs();
  const routes = createAuthRoutes({
    jwtSecret: '',
    verifyToken: hubSessionTokenVerifier(verifier(), SESSION_AUD),
    hubPublicUrl: 'https://hub.example.com',
    hubInternalUrl: 'http://hub.internal:1234',
    hubSecret: 'internal-test-secret',
    selfUrl: 'https://api.example.com',
    frontendUrl: 'https://app.example.com',
    fetchFn: async () => new Response(JSON.stringify({ accessToken: minted, refreshToken: 'r'.repeat(43), expiresIn: 3600 }), { status: 200 }),
  });
  const app = new Hono();
  app.route('/api/auth', routes);
  const ok = await app.request('/api/auth/refresh', { method: 'POST', headers: { cookie: 'ddk_refresh=abc' } });
  assert.equal(ok.status, 200);
  minted = signEs({}, { key: HUB2 }); // a token the key set does not know
  const bad = await app.request('/api/auth/refresh', { method: 'POST', headers: { cookie: 'ddk_refresh=abc' } });
  assert.equal(bad.status, 503);
});
