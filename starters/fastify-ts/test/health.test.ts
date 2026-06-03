/**
 * Smoke test: the app builds and /health responds with secure headers.
 * Run with: npm test  (requires a reachable DATABASE_URL only for /ready).
 *
 * Uses Fastify's `inject` so no port is bound and no real network is used.
 */
import assert from 'node:assert/strict';
import test from 'node:test';

// Provide a minimal valid environment BEFORE importing the app, since env.ts
// validates at import time and fails closed.
process.env.NODE_ENV = 'test';
process.env.DATABASE_URL = process.env.DATABASE_URL ?? 'postgres://u:p@localhost:5432/test';
process.env.JWT_ACCESS_SECRET = 'a'.repeat(40);
process.env.JWT_REFRESH_SECRET = 'b'.repeat(40);
process.env.COOKIE_SECRET = 'c'.repeat(40);

const { buildApp } = await import('../src/app.js');

test('GET /health returns ok with hardened headers', async () => {
  const app = await buildApp();
  try {
    const res = await app.inject({ method: 'GET', url: '/health' });
    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.json(), { status: 'ok' });

    // Helmet defaults present.
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.ok(res.headers['content-security-policy']);
    // Our CSP locks default-src to 'none'.
    assert.match(
      String(res.headers['content-security-policy']),
      /default-src 'none'/,
    );
  } finally {
    await app.close();
  }
});

test('unknown route returns the safe error envelope', async () => {
  const app = await buildApp();
  try {
    const res = await app.inject({ method: 'GET', url: '/does-not-exist' });
    assert.equal(res.statusCode, 404);
    const body = res.json() as { error: { code: string; requestId: string } };
    assert.equal(body.error.code, 'NOT_FOUND');
    assert.ok(body.error.requestId);
  } finally {
    await app.close();
  }
});

test('protected route denies anonymous access', async () => {
  const app = await buildApp();
  try {
    const res = await app.inject({ method: 'GET', url: '/notes' });
    assert.equal(res.statusCode, 401);
    const body = res.json() as { error: { code: string } };
    assert.equal(body.error.code, 'UNAUTHORIZED');
  } finally {
    await app.close();
  }
});
