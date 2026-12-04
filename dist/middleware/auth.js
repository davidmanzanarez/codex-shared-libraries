import { getCookie } from 'hono/cookie';
import jwt from 'jsonwebtoken';
import { classifyHubTokenFailure } from '../tokens/hubTokenVerifier.js';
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
export function createAuthMiddleware(config) {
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
    const verify = async (token) => {
        if (verifyToken) {
            const claims = await verifyToken(token);
            if (!claims || typeof claims !== 'object' || typeof claims.id !== 'string')
                throw new Error('invalid claims');
            return claims;
        }
        return jwt.verify(token, jwtSecret, {
            algorithms: ['HS256'],
        });
    };
    /**
     * Middleware that requires authentication
     */
    const requireAuth = async (c, next) => {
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
        }
        catch (err) {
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
    const optionalAuth = async (c, next) => {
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
            }
            catch {
                // Invalid token, continue without user (don't block)
            }
        }
        await next();
    };
    /**
     * Get the current user from context
     */
    const getUser = (c) => {
        return c.get('user') || null;
    };
    return { requireAuth, optionalAuth, getUser };
}
//# sourceMappingURL=auth.js.map