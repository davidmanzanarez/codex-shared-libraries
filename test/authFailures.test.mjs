// 0.3.1: which verification failures may delete the suite-wide auth_token cookie.
// Only a token that is definitely bad is cleared; one that cannot be verified
// right now (unknown kid, key set unavailable) or that only this service's
// policy refuses (legacy HS256 after the window closed here) is kept.
process.env.NODE_ENV = 'production';
delete process.env.HUB_JWT_PUBLIC_KEYS;
delete process.env.HUB_URL;
delete process.env.HUB_JWT_ISSUER;
delete process.env.ACCEPT_LEGACY_HS256;

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { Hono } from 'hono';
import jwt from 'jsonwebtoken';

const {
  createHubKeySet,
  createHubTokenVerifier,
  hubSessionTokenVerifier,
  hubAgentTokenVerifier,
  es384PublicJwk,
  HubTokenError,
  classifyHubTokenFailure,
} = await import('../dist/tokens/index.js');
const { createAuthMiddleware, createAgentAuthMiddleware } = await import('../dist/middleware/index.js');
const { createAuthRoutes } = await import('../dist/routes/index.js');
const root = await import('../dist/index.js');

const ISSUER = 'https://issuer.example.com';
const SESSION_AUD = 'suite-session';
const LEGACY = 'legacy-test-secret-not-a-real-one';
const OWNER = { id: 'owner-1', email: 'owner@example.com', name: 'Owner', picture: '' };

function newKey() {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const jwk = es384PublicJwk(privateKey);
  return { privateKey, jwk, kid: jwk.kid };
}
const HUB = newKey();
const HUB2 = newKey(); // a key the service has not seen (rotation) or that was withdrawn
const jwks = (...keys) => ({ keys: keys.map((k) => k.jwk) });
const defined = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
const signEs = (claims = {}, { key = HUB, kid = key.kid, ...opts } = {}) => jwt.sign(
  defined({ ...OWNER, iss: ISSUER, aud: SESSION_AUD, ...claims }),
  key.privateKey,
  defined({ algorithm: 'ES384', keyid: kid, expiresIn: 3600, ...opts }),
);
const signHs = (claims = {}, secret = LEGACY, opts = {}) => jwt.sign(
  defined({ ...OWNER, ...claims }), secret, defined({ algorithm: 'HS256', expiresIn: 3600, ...opts }),
);
const b64u = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const quiet = () => {};

/** A remote key set whose Hub is down: nothing ever loads. */
const deadKeySet = () => createHubKeySet({
  hubUrl: 'http://hub.internal:1234',
  fetchFn: async () => { throw new TypeError('fetch failed'); },
  onError: quiet,
});

function verifier(over = {}) {
  return createHubTokenVerifier({
    issuer: ISSUER,
    keySet: createHubKeySet({ staticJwks: jwks(HUB) }),
    legacySecret: LEGACY,
    acceptLegacyHs256: true,
    ...over,
  });
}
const noLegacy = () => verifier({ acceptLegacyHs256: false });

async function failureOf(v, token, audience = SESSION_AUD) {
  try {
    await v.verify(token, { audience });
  } catch (err) {
    assert.ok(err instanceof HubTokenError, `expected HubTokenError, got ${err}`);
    return { code: err.code, transient: err.transient, kind: classifyHubTokenFailure(err), message: err.message };
  }
  assert.fail('token verified');
}

// --------------------------------------------------------------- taxonomy

test('definitely bad tokens are "rejected" (not transient)', async () => {
  const v = verifier();
  const cases = {
    'not a JWT': ['garbage', 'malformed'],
    'alg none': [`${b64u({ alg: 'none', typ: 'JWT' })}.${b64u({ ...OWNER, iss: ISSUER, aud: SESSION_AUD })}.`, 'unsupported_alg'],
    'HS384': [jwt.sign({ ...OWNER }, LEGACY, { algorithm: 'HS384' }), 'unsupported_alg'],
    'ES384 without a kid': [jwt.sign({ ...OWNER, iss: ISSUER, aud: SESSION_AUD }, HUB.privateKey, { algorithm: 'ES384' }), 'unknown_kid'],
    'bad signature under a known kid': [signEs({}, { key: HUB2, kid: HUB.kid }), 'invalid'],
    'wrong issuer': [signEs({ iss: 'https://evil.example.com' }), 'invalid'],
    'wrong audience': [signEs({ aud: 'another-audience' }), 'wrong_audience'],
    'expired ES384': [signEs({}, { expiresIn: -10 }), 'expired'],
    'expired HS256': [signHs({}, LEGACY, { expiresIn: -10 }), 'expired'],
    'HS256 with the wrong secret': [signHs({}, 'not-the-secret'), 'invalid'],
  };
  for (const [name, [token, code]] of Object.entries(cases)) {
    const f = await failureOf(v, token);
    assert.equal(f.code, code, name);
    assert.equal(f.transient, false, name);
    assert.equal(f.kind, 'rejected', name);
  }
});

test('a kid the key set does not hold is "unavailable" (transient)', async () => {
  const f = await failureOf(verifier(), signEs({}, { key: HUB2 }));
  assert.deepEqual([f.code, f.transient, f.kind], ['unknown_kid', true, 'unavailable']);
  assert.match(f.message, /not in the Hub key set/);
});

test('no key set loaded (Hub unreachable) is "unavailable" (transient), with its own message', async () => {
  const f = await failureOf(verifier({ keySet: deadKeySet() }), signEs());
  assert.deepEqual([f.code, f.transient, f.kind], ['unknown_kid', true, 'unavailable']);
  assert.match(f.message, /key set unavailable/);
  // No HUB_URL and no static set: still "cannot verify", never a reason to sign out.
  const none = await failureOf(verifier({ keySet: createHubKeySet({}) }), signEs());
  assert.equal(none.kind, 'unavailable');
});

test('a custom key set that throws is treated as unavailable, not as a bad token', async () => {
  const throwing = { source: 'remote', kids: () => { throw new Error('boom'); }, refresh: async () => false, getKey: () => { throw new Error('boom'); } };
  const f = await failureOf(verifier({ keySet: throwing }), signEs());
  assert.equal(f.kind, 'unavailable');
});

test('legacy HS256 after the window closed here is "not_accepted"', async () => {
  const f = await failureOf(noLegacy(), signHs());
  assert.deepEqual([f.code, f.transient, f.kind], ['legacy_disabled', false, 'not_accepted']);
});

test('an unverifiable token whose exp has passed is "expired": it cannot be valid anywhere', async () => {
  const past = { expiresIn: -10 };
  assert.equal((await failureOf(verifier(), signEs({}, { key: HUB2, ...past }))).code, 'expired');
  assert.equal((await failureOf(verifier({ keySet: deadKeySet() }), signEs({}, past))).code, 'expired');
  assert.equal((await failureOf(noLegacy(), signHs({}, LEGACY, past))).code, 'expired');
  // The injected clock and the tolerance decide, as on the verified path.
  let t = 1_800_000_000_000;
  const v = verifier({ now: () => t, clockToleranceSeconds: 30, keySet: deadKeySet() });
  const token = signEs({ iat: 1_800_000_000, exp: 1_800_000_060 }, { expiresIn: undefined });
  assert.equal((await failureOf(v, token)).kind, 'unavailable');
  t += 89_000;
  assert.equal((await failureOf(v, token)).kind, 'unavailable', 'inside exp + tolerance');
  t += 1_000;
  assert.equal((await failureOf(v, token)).code, 'expired');
});

test('classifyHubTokenFailure: duck-typed, anything unknown is "rejected"', () => {
  assert.equal(classifyHubTokenFailure(new Error('jwt malformed')), 'rejected');
  assert.equal(classifyHubTokenFailure(new jwt.JsonWebTokenError('invalid signature')), 'rejected');
  assert.equal(classifyHubTokenFailure(undefined), 'rejected');
  assert.equal(classifyHubTokenFailure('string'), 'rejected');
  assert.equal(classifyHubTokenFailure(Object.assign(new Error('x'), { transient: true })), 'unavailable');
  assert.equal(classifyHubTokenFailure({ name: 'HubTokenError', code: 'legacy_disabled' }), 'not_accepted');
  assert.equal(classifyHubTokenFailure(new HubTokenError('unknown_kid')), 'rejected', 'transient defaults to false');
  assert.equal(root.classifyHubTokenFailure, classifyHubTokenFailure, 'exported from the root');
});

// ------------------------------------------------------------ /me, /callback

const cookieHeader = (pairs) => ({ headers: { cookie: Object.entries(pairs).map(([k, v]) => `${k}=${v}`).join('; ') } });
const authCookie = (token) => cookieHeader({ auth_token: token });
const cleared = (res, name = 'auth_token') => res.headers.getSetCookie().some((c) => c.startsWith(`${name}=;`) && /Max-Age=0/.test(c));

function routesApp(v, extra = {}) {
  const app = new Hono();
  app.route('/api/auth', createAuthRoutes({
    jwtSecret: '',
    verifyToken: hubSessionTokenVerifier(v, SESSION_AUD),
    hubPublicUrl: 'https://hub.example.com',
    selfUrl: 'https://api.example.com',
    frontendUrl: 'https://app.example.com',
    cookieDomain: '.example.com',
    ownerUserId: OWNER.id,
    ...extra,
  }));
  return app;
}

test('GET /me clears a definitely bad cookie', async () => {
  const app = routesApp(verifier());
  for (const token of [
    'garbage',
    signEs({}, { key: HUB2, kid: HUB.kid }),
    signEs({ iss: 'https://evil.example.com' }),
    signEs({ aud: 'another-audience' }),
    signEs({}, { expiresIn: -10 }),
    jwt.sign({ ...OWNER, iss: ISSUER, aud: SESSION_AUD }, HUB.privateKey, { algorithm: 'ES384' }),
    `${b64u({ alg: 'none' })}.${b64u(OWNER)}.`,
  ]) {
    const res = await app.request('/api/auth/me', authCookie(token));
    assert.equal(res.status, 200);
    assert.equal((await res.json()).authenticated, false);
    assert.ok(cleared(res), `cleared: ${token.slice(0, 20)}`);
  }
});

test('GET /me keeps the cookie and answers 503 when the kid is unknown (rotation not seen yet)', async () => {
  const res = await routesApp(verifier()).request('/api/auth/me', authCookie(signEs({}, { key: HUB2 })));
  assert.equal(res.status, 503);
  assert.equal(res.headers.get('retry-after'), '5');
  const body = await res.json();
  assert.equal(body.authenticated, false);
  assert.equal(body.user, null);
  assert.equal(body.error, 'auth_unavailable');
  assert.match(body.loginUrl, /^https:\/\/hub\.example\.com\/api\/auth\/google\?returnTo=/);
  assert.deepEqual(res.headers.getSetCookie(), [], 'no cookie touched');
});

test('GET /me keeps the cookie and answers 503 while the Hub key set cannot be loaded', async () => {
  const res = await routesApp(verifier({ keySet: deadKeySet() })).request('/api/auth/me', authCookie(signEs()));
  assert.equal(res.status, 503);
  assert.deepEqual(res.headers.getSetCookie(), []);
});

test('GET /me clears an unverifiable cookie once its exp has passed', async () => {
  const res = await routesApp(verifier()).request('/api/auth/me', authCookie(signEs({}, { key: HUB2, expiresIn: -10 })));
  assert.equal(res.status, 200);
  assert.ok(cleared(res));
});

test('GET /me: legacy HS256 after the window closed here is unauthenticated, cookie kept (the Hub may still accept it)', async () => {
  const app = routesApp(noLegacy());
  const res = await app.request('/api/auth/me', authCookie(signHs()));
  assert.equal(res.status, 200);
  assert.equal((await res.json()).authenticated, false);
  assert.deepEqual(res.headers.getSetCookie(), []);
  // ...unless it has expired, which makes it dead everywhere.
  assert.ok(cleared(await app.request('/api/auth/me', authCookie(signHs({}, LEGACY, { expiresIn: -10 })))));
});

test('GET /callback never touches the cookie, and says auth_unavailable for a token it cannot verify now', async () => {
  const app = routesApp(verifier());
  const unknown = await app.request('/api/auth/callback', authCookie(signEs({}, { key: HUB2 })));
  assert.equal(unknown.headers.get('location'), 'https://app.example.com?error=auth_unavailable');
  assert.deepEqual(unknown.headers.getSetCookie(), []);
  const bad = await app.request('/api/auth/callback', authCookie(signEs({ aud: 'another-audience' })));
  assert.equal(bad.headers.get('location'), 'https://app.example.com?error=invalid_token');
  assert.deepEqual(bad.headers.getSetCookie(), []);
  const legacy = await routesApp(noLegacy()).request('/api/auth/callback', authCookie(signHs()));
  assert.equal(legacy.headers.get('location'), 'https://app.example.com?error=invalid_token');
  assert.deepEqual(legacy.headers.getSetCookie(), []);
});

// ------------------------------------------------- /me with the Hub refresh flow

const hubResponse = (status, body) => async () => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
function refreshApp(v, fetchFn) {
  return routesApp(v, { hubInternalUrl: 'http://hub.internal:1234', hubSecret: 'internal-test-secret', fetchFn });
}
const ROTATED = 'r'.repeat(43);

test('GET /me with an unknown kid: a Hub refresh that verifies signs the owner in', async () => {
  const fresh = signEs();
  const res = await refreshApp(verifier(), hubResponse(200, { accessToken: fresh, refreshToken: ROTATED, expiresIn: 3600 }))
    .request('/api/auth/me', cookieHeader({ auth_token: signEs({}, { key: HUB2 }), ddk_refresh: 'old' }));
  assert.equal(res.status, 200);
  assert.equal((await res.json()).authenticated, true);
  assert.ok(res.headers.getSetCookie().some((c) => c.startsWith(`auth_token=${fresh}`)));
});

test('GET /me with an unknown kid and the Hub down: 503, both cookies kept', async () => {
  const res = await refreshApp(verifier({ keySet: deadKeySet() }), async () => { throw new TypeError('fetch failed'); })
    .request('/api/auth/me', cookieHeader({ auth_token: signEs(), ddk_refresh: 'old' }));
  assert.equal(res.status, 503);
  assert.deepEqual(res.headers.getSetCookie(), []);
});

test('GET /me with an unknown kid and the Hub saying the session ended: signed out, not 503', async () => {
  const res = await refreshApp(verifier(), hubResponse(401, { error: 'Session expired' }))
    .request('/api/auth/me', cookieHeader({ auth_token: signEs({}, { key: HUB2 }), ddk_refresh: 'old' }));
  assert.equal(res.status, 200);
  assert.equal((await res.json()).authenticated, false);
  assert.ok(cleared(res, 'auth_token'));
  assert.ok(cleared(res, 'ddk_refresh'));
});

test('Hub refresh mints a token under a key not loaded yet: both fresh cookies stored, 503', async () => {
  const minted = signEs({}, { key: HUB2 });
  const app = refreshApp(verifier(), hubResponse(200, { accessToken: minted, refreshToken: ROTATED, expiresIn: 3600 }));
  for (const [path, init] of [['/api/auth/me', {}], ['/api/auth/refresh', { method: 'POST' }]]) {
    const res = await app.request(path, { ...init, ...cookieHeader({ ddk_refresh: 'old' }) });
    assert.equal(res.status, 503, path);
    const set = res.headers.getSetCookie();
    assert.ok(set.some((c) => c.startsWith(`ddk_refresh=${ROTATED}`)), `${path}: rotated refresh token stored`);
    assert.ok(set.some((c) => c.startsWith(`auth_token=${minted}`)), `${path}: the Hub's token stored for the suite`);
  }
});

test('Hub refresh mints a token this service rejects: the rotated refresh token is still stored, no access cookie', async () => {
  const app = refreshApp(verifier(), hubResponse(200, { accessToken: signEs({ aud: 'another-audience' }), refreshToken: ROTATED, expiresIn: 3600 }));
  const res = await app.request('/api/auth/refresh', { method: 'POST', ...cookieHeader({ ddk_refresh: 'old' }) });
  assert.equal(res.status, 503);
  const set = res.headers.getSetCookie();
  assert.ok(set.some((c) => c.startsWith(`ddk_refresh=${ROTATED}`)), 'the spent token is never left in place');
  assert.ok(!set.some((c) => c.startsWith('auth_token=')));
});

test('GET /me with a bad cookie and the Hub refresh failing still clears the bad cookie (unchanged)', async () => {
  const res = await refreshApp(verifier(), hubResponse(503, 'down'))
    .request('/api/auth/me', cookieHeader({ auth_token: 'garbage', ddk_refresh: 'old' }));
  assert.equal(res.status, 200);
  assert.ok(cleared(res, 'auth_token'));
  assert.ok(!cleared(res, 'ddk_refresh'));
});

// ------------------------------------------------------------- middleware

test('requireAuth: 503 with Retry-After for a token it cannot verify now; 401 / redirect for a bad one', async () => {
  const { requireAuth } = createAuthMiddleware({
    jwtSecret: '',
    verifyToken: hubSessionTokenVerifier(verifier(), SESSION_AUD),
    hubPublicUrl: 'https://hub.example.com',
    frontendUrl: 'https://app.example.com',
    ownerUserId: OWNER.id,
  });
  const app = new Hono();
  app.get('/api/x', requireAuth, (c) => c.text('ok'));
  app.get('/page', requireAuth, (c) => c.text('ok'));
  const unknown = signEs({}, { key: HUB2 });

  const api = await app.request('/api/x', authCookie(unknown));
  assert.equal(api.status, 503);
  assert.equal(api.headers.get('retry-after'), '5');
  assert.deepEqual(await api.json(), { error: 'Auth unavailable' });
  const page = await app.request('/page', authCookie(unknown));
  assert.equal(page.status, 503, 'no redirect to the Hub, which would bounce straight back');

  assert.equal((await app.request('/api/x', authCookie('garbage'))).status, 401);
  assert.equal((await app.request('/page', authCookie('garbage'))).status, 302);
  assert.equal((await app.request('/api/x', authCookie(signEs()))).status, 200);
});

test('requireAgentAuth: 503 for a token it cannot verify now, 401 for a bad one', async () => {
  const { requireAgentAuth } = createAgentAuthMiddleware({
    jwtSecret: '',
    ownerUserId: OWNER.id,
    audience: 'notes-service',
    requiredScope: 'notes:write',
    verifyToken: hubAgentTokenVerifier(verifier()),
  });
  const app = new Hono();
  app.post('/api/agent/x', requireAgentAuth, (c) => c.text('ok'));
  const call = (token) => app.request('/api/agent/x', { method: 'POST', headers: { authorization: `Bearer ${token}` } });
  const agent = (o = {}) => signEs({ aud: 'notes-service', token_use: 'agent', scope: 'notes:write' }, { expiresIn: 600, ...o });
  assert.equal((await call(agent())).status, 200);
  const res = await call(agent({ key: HUB2 }));
  assert.equal(res.status, 503);
  assert.equal(res.headers.get('retry-after'), '5');
  assert.equal((await call(agent({ key: HUB2, kid: HUB.kid }))).status, 401);
});
