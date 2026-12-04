/**
 * Auth Middleware Factory
 *
 * Creates JWT authentication middleware for Dodekatloi services.
 *
 * SECURITY NOTES:
 * - JWT is read ONLY from 'auth_token' HttpOnly cookie (never headers/query)
 * - Algorithm is hardcoded to HS256 (prevents algorithm confusion attacks)
 * - JWT secret is passed at runtime, never logged or stored
 * - Error messages are generic to prevent information leakage
 * - Login redirects use hubPublicUrl (never internal Docker URLs)
 */
import type { Context, Next, MiddlewareHandler } from 'hono';
import { getCookie } from 'hono/cookie';
import jwt from 'jsonwebtoken';
import type { AuthUser } from '../types/auth.js';
import { classifyHubTokenFailure } from '../tokens/hubTokenVerifier.js';

/**
 * Configuration for auth middleware factory
 */
export interface AuthMiddlewareConfig {
  /**
   * JWT secret for verifying tokens
   * MUST match the secret used by Hub to sign tokens
   * May be '' when `verifyToken` is set (it is then not used here).
   */
  jwtSecret: string;

  /**
   * Opt-in: verify the cookie with this function instead of HS256 + jwtSecret.
   * Resolve (or return) the claims of a valid token; throw/reject otherwise.
   * Claims without a string `id` are treated as invalid.
   * Typically `hubSessionTokenVerifier(createHubTokenVerifier({...}), audience)`
   * (ES384 from the Hub's key set, legacy HS256 during the migration), or a
   * service function that also accepts its own native-app tokens.
   * The agent-token and owner checks below still apply to its result.
   * A failure with `transient: true` (the token cannot be verified right now,
   * see `classifyHubTokenFailure`) answers 503 with Retry-After instead of
   * 401 or a login redirect, which would loop while the Hub is down.
   */
  verifyToken?: (token: string) => Promise<Record<string, unknown>> | Record<string, unknown>;

  /**
   * Public-facing Hub URL for login redirects
   * e.g., 'https://hub.example.com' or 'http://localhost:6100'
   * NEVER use internal Docker URLs here (like 'http://hub:6100')
   */
  hubPublicUrl: string;

  /**
   * This service's public frontend URL for returnTo parameter
   * e.g., 'https://myapp.example.com' or 'http://localhost:3000'
   */
  frontendUrl: string;

  /**
   * If set, only this user id is admitted — any other valid JWT gets 403.
   * Single-user services MUST set this: the Hub signs JWTs for every
   * whitelisted account, and without an owner check a service trusts any
   * suite JWT (defense in depth against Hub admission bugs).
   */
  ownerUserId?: string;
}

/**
 * Return type from createAuthMiddleware factory
 */
export interface AuthMiddleware {
  /**
   * Middleware that requires authentication.
   * - API requests: Returns 401 with { error, loginUrl }
   * - Page requests: Redirects to Hub login with returnTo
   */
  requireAuth: MiddlewareHandler;

  /**
   * Middleware that optionally authenticates.
   * Sets user in context if valid token present, but doesn't block.
   */
  optionalAuth: MiddlewareHandler;

  /**
   * Get the current user from context (set by auth middleware)
   * Returns null if no user is authenticated
   */
  getUser: (c: Context) => AuthUser | null;
}

/**
 * Creates auth middleware for a Dodekatloi service
 *
 * @example
 * ```typescript
 * const { requireAuth, optionalAuth, getUser } = createAuthMiddleware({
 *   jwtSecret: env.jwtSecret,
 *   hubPublicUrl: env.hubPublicUrl,
 *   frontendUrl: env.frontendUrl,
 * });
 *
 * app.use('/api/*', requireAuth);
 * ```
 */
export function createAuthMiddleware(config: AuthMiddlewareConfig): AuthMiddleware {
  const { jwtSecret, hubPublicUrl, frontendUrl, ownerUserId, verifyToken } = config;

  // Validate config at creation time (fail fast)
  if (!jwtSecret && !verifyToken) {
    throw new Error('AuthMiddleware: jwtSecret is required');
  }
  if (!hubPublicUrl) {
    throw new Error('AuthMiddleware: hubPublicUrl is required');
  }
  if (!frontendUrl) {
    throw new Error('AuthMiddleware: frontendUrl is required');
  }

  // Login URL uses public Hub URL (never internal Docker URLs)
  const loginUrl = `${hubPublicUrl}/api/auth/google`;

  // Default (no verifyToken): exactly the pre-0.3.0 behavior, HS256 + jwtSecret.
  // SECURITY: Algorithm is hardcoded to prevent algorithm confusion attacks
  const verify = async (token: string): Promise<AuthUser & { token_use?: string }> => {
    if (verifyToken) {
      const claims = await verifyToken(token);
      if (!claims || typeof claims !== 'object' || typeof claims.id !== 'string') throw new Error('invalid claims');
      return claims as unknown as AuthUser & { token_use?: string };
    }
    return jwt.verify(token, jwtSecret, {
      algorithms: ['HS256'],
    }) as AuthUser & { token_use?: string };
  };

  /**
   * Middleware that requires authentication
   */
  const requireAuth: MiddlewareHandler = async (c: Context, next: Next) => {
    const token = getCookie(c, 'auth_token');

    if (!token) {
      // For API requests, return 401 JSON
      if (c.req.path.startsWith('/api/')) {
        return c.json({ error: 'Unauthorized', loginUrl }, 401);
      }
      // For page requests, redirect to Hub login
      const returnTo = encodeURIComponent(frontendUrl + c.req.path);
      return c.redirect(`${loginUrl}?returnTo=${returnTo}`);
    }

    try {
      const user = await verify(token);
      // SECURITY: agent tokens (token_use: 'agent') are never valid as a user
      // session — they authenticate only via createAgentAuthMiddleware on the
      // routes scoped to them. Each token type opens exactly one kind of door.
      if (user.token_use === 'agent') {
        return c.json({ error: 'Forbidden' }, 403);
      }
      // SECURITY: owner admission — a valid suite JWT is not enough for a
      // single-user service; the token must belong to the configured owner.
      if (ownerUserId && user.id !== ownerUserId) {
        return c.json({ error: 'Forbidden' }, 403);
      }
      c.set('user', user);
      await next();
    } catch (err) {
      // Cannot verify right now (Hub key set unreachable, a kid this service
      // has not fetched yet): neither "sign in again" nor a redirect to the Hub,
      // which would bounce straight back here while the outage lasts.
      if (classifyHubTokenFailure(err) === 'unavailable') {
        c.header('Retry-After', '5');
        if (c.req.path.startsWith('/api/')) {
          return c.json({ error: 'Auth unavailable' }, 503);
        }
        return c.text('Sign-in check unavailable, try again shortly.', 503);
      }
      // SECURITY: Generic error message, no token details leaked
      if (c.req.path.startsWith('/api/')) {
        return c.json({ error: 'Invalid token', loginUrl }, 401);
      }
      const returnTo = encodeURIComponent(frontendUrl + c.req.path);
      return c.redirect(`${loginUrl}?returnTo=${returnTo}`);
    }
  };

  /**
   * Middleware that optionally authenticates
   */
  const optionalAuth: MiddlewareHandler = async (c: Context, next: Next) => {
    const token = getCookie(c, 'auth_token');

    if (token) {
      try {
        // SECURITY: Same verification as requireAuth
        const user = await verify(token);
        // Same rules as requireAuth: agent tokens and non-owner tokens are
        // treated as anonymous rather than authenticated.
        if (user.token_use !== 'agent' && (!ownerUserId || user.id === ownerUserId)) {
          c.set('user', user);
        }
      } catch {
        // Invalid token, continue without user (don't block)
      }
    }

    await next();
  };

  /**
   * Get the current user from context
   */
  const getUser = (c: Context): AuthUser | null => {
    return c.get('user') || null;
  };

  return { requireAuth, optionalAuth, getUser };
}

// Re-export AuthUser type for convenience
export type { AuthUser } from '../types/auth.js';
