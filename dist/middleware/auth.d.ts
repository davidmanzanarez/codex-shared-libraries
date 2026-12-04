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
import type { Context, MiddlewareHandler } from 'hono';
import type { AuthUser } from '../types/auth.js';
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
export declare function createAuthMiddleware(config: AuthMiddlewareConfig): AuthMiddleware;
export type { AuthUser } from '../types/auth.js';
//# sourceMappingURL=auth.d.ts.map