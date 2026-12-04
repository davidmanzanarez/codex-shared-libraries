/**
 * A service's OWN signing key, for tokens only that service mints and only
 * that service accepts (for example the access tokens a service issues to its
 * native app after a PKCE handoff).
 *
 * The key pair is ES384, generated on first start and kept in the service's
 * own storage (a tiny get/set-by-name interface the service backs with its
 * database). The private key never leaves the service and is never published.
 * Tokens carry `iss` = `aud` = the service name and a `kid` header, and
 * verification pins ES384, that kid, that issuer and that audience, so a token
 * minted by one service is refused by every other one, and by the Hub path.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from 'node:crypto';
import jwt from 'jsonwebtoken';
import { peekJwtHeader } from './header.js';
import { es384PublicJwk, type Es384PublicJwk, type JwkSet } from './jwk.js';
import { HubTokenError } from './hubTokenVerifier.js';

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
  sign(claims: Record<string, unknown>, options: { expiresInSeconds: number }): string;
  /** Claims of a token this service minted; throws HubTokenError otherwise. */
  verify(token: string): ServiceTokenClaims;
  /** The public key as a JWKS (only if the service chooses to publish it; nothing requires that). */
  jwks(): JwkSet;
}

export const DEFAULT_SERVICE_KEY_NAME = 'service_token_signing_key';
const RESERVED = new Set(['iss', 'aud', 'iat', 'exp', 'nbf']);

function importPrivateKey(pem: string): KeyObject {
  const key = createPrivateKey({ key: pem, format: 'pem' });
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'secp384r1') {
    throw new Error('stored key is not an EC P-384 private key');
  }
  return key;
}

/**
 * Load the service's signing key from `store`, creating and storing a new one
 * on first start. A stored value that is not a usable key throws (it is never
 * silently replaced: that would sign every native client out and hide the
 * corruption).
 */
export async function loadServiceTokenKey(options: ServiceTokenKeyOptions): Promise<ServiceTokenKey> {
  const { service, store } = options;
  if (!service) throw new Error('ServiceTokenKey: service is required');
  const keyName = options.keyName ?? DEFAULT_SERVICE_KEY_NAME;
  const clockTolerance = options.clockToleranceSeconds ?? 0;
  const clock = options.now ?? Date.now;

  let pem = await store.get(keyName);
  if (!pem) {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const fresh = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
    await store.set(keyName, fresh);
    pem = (await store.get(keyName)) || fresh;
  }
  let privateKey: KeyObject;
  try {
    privateKey = importPrivateKey(pem);
  } catch (err) {
    throw new Error(`ServiceTokenKey: the key stored as '${keyName}' is unusable (${err instanceof Error ? err.message : String(err)})`);
  }
  const publicJwk = es384PublicJwk(privateKey);
  const kid = publicJwk.kid;
  const publicKey = createPublicKey(privateKey);

  function sign(claims: Record<string, unknown>, { expiresInSeconds }: { expiresInSeconds: number }): string {
    if (!Number.isFinite(expiresInSeconds) || expiresInSeconds <= 0) {
      throw new Error('ServiceTokenKey.sign: expiresInSeconds must be a positive number');
    }
    const body: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(claims)) if (!RESERVED.has(k)) body[k] = v;
    const iat = Math.floor(clock() / 1000);
    return jwt.sign(
      { ...body, iss: service, aud: service, iat, exp: iat + Math.floor(expiresInSeconds) },
      privateKey,
      { algorithm: 'ES384', keyid: kid },
    );
  }

  function verify(token: string): ServiceTokenClaims {
    const header = peekJwtHeader(token);
    if (!header) throw new HubTokenError('malformed', 'not a JWT');
    if (header.alg !== 'ES384') throw new HubTokenError('unsupported_alg', 'unsupported algorithm');
    if (header.kid !== kid) throw new HubTokenError('unknown_kid', 'not this service\'s key');
    let payload: unknown;
    try {
      payload = jwt.verify(token, publicKey, {
        algorithms: ['ES384'],
        issuer: service,
        audience: service,
        clockTolerance,
        clockTimestamp: Math.floor(clock() / 1000),
      });
    } catch (err) {
      if (err instanceof jwt.TokenExpiredError) throw new HubTokenError('expired', 'token expired');
      throw new HubTokenError('invalid', err instanceof Error ? err.message : 'invalid token');
    }
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new HubTokenError('malformed', 'payload is not a claims object');
    }
    return payload as ServiceTokenClaims;
  }

  return {
    service,
    kid,
    publicJwk,
    sign,
    verify,
    jwks: () => ({ keys: [publicJwk] }),
  };
}
