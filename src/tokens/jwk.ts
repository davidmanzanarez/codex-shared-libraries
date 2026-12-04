/**
 * Minimal EC P-384 JWK helpers on node:crypto (no extra dependency).
 *
 * Only the shapes this package uses are supported: public signing keys of
 * type EC on curve P-384, for the ES384 algorithm. Anything else is
 * skipped when reading a key set, so a key set can never smuggle in an RSA
 * or symmetric key, or a private component.
 */
import { createHash, createPublicKey, type KeyObject } from 'node:crypto';

/** A public EC P-384 signing key as published in a JWKS. */
export interface Es384PublicJwk {
  kty: 'EC';
  crv: 'P-384';
  x: string;
  y: string;
  kid: string;
  alg: 'ES384';
  use: 'sig';
}

/** A JSON Web Key Set as served at `/.well-known/jwks.json`. */
export interface JwkSet {
  keys: Es384PublicJwk[];
}

const B64URL = /^[A-Za-z0-9_-]+$/;

/**
 * RFC 7638 JWK thumbprint (SHA-256, base64url) of an EC public key: the
 * hash of the required members `crv`, `kty`, `x`, `y` in lexicographic
 * order with no whitespace.
 */
export function jwkThumbprint(jwk: { kty: string; crv: string; x: string; y: string }): string {
  const canonical = `{"crv":${JSON.stringify(jwk.crv)},"kty":${JSON.stringify(jwk.kty)},"x":${JSON.stringify(jwk.x)},"y":${JSON.stringify(jwk.y)}}`;
  return createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

/**
 * Public JWK for an ES384 key (a private key is reduced to its public half).
 * `kid` defaults to the RFC 7638 thumbprint. Throws unless the key is EC P-384.
 */
export function es384PublicJwk(key: KeyObject, kid?: string): Es384PublicJwk {
  const pub = key.type === 'private' ? createPublicKey(key) : key;
  if (pub.asymmetricKeyType !== 'ec' || pub.asymmetricKeyDetails?.namedCurve !== 'secp384r1') {
    throw new Error('es384PublicJwk: key must be an EC P-384 key');
  }
  const jwk = pub.export({ format: 'jwk' }) as { kty: string; crv: string; x: string; y: string };
  return {
    kty: 'EC',
    crv: 'P-384',
    x: jwk.x,
    y: jwk.y,
    kid: kid ?? jwkThumbprint(jwk),
    alg: 'ES384',
    use: 'sig',
  };
}

/**
 * Import one key from a JWKS entry. Returns null (never throws) for anything
 * that is not a usable public ES384 key with a `kid`: wrong type or curve,
 * a private member present, an `alg` other than ES384, a `use` other than sig.
 */
export function publicKeyFromJwk(entry: unknown): { kid: string; key: KeyObject } | null {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null;
  const k = entry as Record<string, unknown>;
  if (k.kty !== 'EC' || k.crv !== 'P-384') return null;
  if ('d' in k) return null; // a private key has no business in a public key set
  if (k.alg !== undefined && k.alg !== 'ES384') return null;
  if (k.use !== undefined && k.use !== 'sig') return null;
  if (typeof k.kid !== 'string' || k.kid.length === 0 || k.kid.length > 128) return null;
  if (typeof k.x !== 'string' || typeof k.y !== 'string' || !B64URL.test(k.x) || !B64URL.test(k.y)) return null;
  try {
    const key = createPublicKey({ key: { kty: 'EC', crv: 'P-384', x: k.x, y: k.y }, format: 'jwk' });
    if (key.asymmetricKeyDetails?.namedCurve !== 'secp384r1') return null;
    return { kid: k.kid, key };
  } catch {
    return null;
  }
}

/**
 * Parse a JWKS (object or JSON string) into a kid -> public key map.
 * Unusable entries are skipped; a value that is not a key set at all throws.
 */
export function parseJwkSet(input: unknown): Map<string, KeyObject> {
  const value = typeof input === 'string' ? JSON.parse(input) as unknown : input;
  if (!value || typeof value !== 'object' || !Array.isArray((value as { keys?: unknown }).keys)) {
    throw new Error('parseJwkSet: not a JWK set ({"keys": [...]})');
  }
  const out = new Map<string, KeyObject>();
  for (const entry of (value as { keys: unknown[] }).keys) {
    const parsed = publicKeyFromJwk(entry);
    if (parsed && !out.has(parsed.kid)) out.set(parsed.kid, parsed.key);
  }
  return out;
}
