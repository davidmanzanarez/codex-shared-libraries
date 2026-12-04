/**
 * Minimal EC P-384 JWK helpers on node:crypto (no extra dependency).
 *
 * Only the shapes this package uses are supported: public signing keys of
 * type EC on curve P-384, for the ES384 algorithm. Anything else is
 * skipped when reading a key set, so a key set can never smuggle in an RSA
 * or symmetric key, or a private component.
 */
import { type KeyObject } from 'node:crypto';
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
/**
 * RFC 7638 JWK thumbprint (SHA-256, base64url) of an EC public key: the
 * hash of the required members `crv`, `kty`, `x`, `y` in lexicographic
 * order with no whitespace.
 */
export declare function jwkThumbprint(jwk: {
    kty: string;
    crv: string;
    x: string;
    y: string;
}): string;
/**
 * Public JWK for an ES384 key (a private key is reduced to its public half).
 * `kid` defaults to the RFC 7638 thumbprint. Throws unless the key is EC P-384.
 */
export declare function es384PublicJwk(key: KeyObject, kid?: string): Es384PublicJwk;
/**
 * Import one key from a JWKS entry. Returns null (never throws) for anything
 * that is not a usable public ES384 key with a `kid`: wrong type or curve,
 * a private member present, an `alg` other than ES384, a `use` other than sig.
 */
export declare function publicKeyFromJwk(entry: unknown): {
    kid: string;
    key: KeyObject;
} | null;
/**
 * Parse a JWKS (object or JSON string) into a kid -> public key map.
 * Unusable entries are skipped; a value that is not a key set at all throws.
 */
export declare function parseJwkSet(input: unknown): Map<string, KeyObject>;
//# sourceMappingURL=jwk.d.ts.map