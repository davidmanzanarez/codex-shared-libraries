/**
 * Read a JWT's protected header WITHOUT verifying anything.
 *
 * The result is attacker-controlled. It is used only to route a token to the
 * one verification path its `alg` names (each path pins its own algorithm
 * list) and to pick a key by `kid`; it is never a reason to trust a token.
 */

/** Upper bound on a token we are willing to parse at all. */
export const MAX_TOKEN_LENGTH = 8 * 1024;

const SEGMENT = /^[A-Za-z0-9_-]*$/;

/** The decoded header object, or null when the token is not a well-formed compact JWS. */
export function peekJwtHeader(token: unknown): Record<string, unknown> | null {
  if (typeof token !== 'string' || token.length === 0 || token.length > MAX_TOKEN_LENGTH) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [head, payload, signature] = parts as [string, string, string];
  if (!head || !payload || !SEGMENT.test(head) || !SEGMENT.test(payload) || !SEGMENT.test(signature)) return null;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(head, 'base64url').toString('utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}
