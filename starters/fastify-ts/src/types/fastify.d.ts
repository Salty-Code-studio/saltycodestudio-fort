/**
 * Type augmentation for request-scoped auth state and JWT payloads.
 */
import '@fastify/jwt';

/** The minimal, trusted identity we attach to a request after auth. */
export interface AuthPrincipal {
  userId: string;
  role: 'user' | 'admin';
  /** How the principal authenticated, for audit/logging. */
  via: 'jwt' | 'session';
}

declare module 'fastify' {
  interface FastifyRequest {
    /** Present only after a successful auth guard. Never trust if undefined. */
    principal?: AuthPrincipal;
  }
}

declare module '@fastify/jwt' {
  interface FastifyJWT {
    // Payload we sign; `type` separates access vs refresh use.
    payload: {
      sub: string;
      role: 'user' | 'admin';
      type: 'access' | 'refresh';
    };
    user: {
      sub: string;
      role: 'user' | 'admin';
      type: 'access' | 'refresh';
    };
  }
}
