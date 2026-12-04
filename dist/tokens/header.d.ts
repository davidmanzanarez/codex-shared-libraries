/**
 * Read a JWT's protected header WITHOUT verifying anything.
 *
 * The result is attacker-controlled. It is used only to route a token to the
 * one verification path its `alg` names (each path pins its own algorithm
 * list) and to pick a key by `kid`; it is never a reason to trust a token.
 */
/** Upper bound on a token we are willing to parse at all. */
export declare const MAX_TOKEN_LENGTH: number;
/** The decoded header object, or null when the token is not a well-formed compact JWS. */
export declare function peekJwtHeader(token: unknown): Record<string, unknown> | null;
//# sourceMappingURL=header.d.ts.map