process.env.JWT_SECRET = process.env.JWT_SECRET || 'test-only-secret-that-is-long-enough-for-examease';
process.env.NODE_ENV = 'test';
const test = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { app } = require('../server');

test('health endpoint reports API status', async () => {
  const response = await request(app).get('/api/health');
  assert.equal(response.status, 200);
  assert.equal(response.body.status, 'ok');
});

test('CSRF endpoint issues a token and cookie', async () => {
  const response = await request(app).get('/api/csrf');
  assert.equal(response.status, 200);
  assert.match(response.body.csrfToken, /^[a-f0-9]{64}$/);
  assert.ok(response.headers['set-cookie'].some(cookie => cookie.startsWith('examease_csrf=')));
});

test('state-changing API calls without CSRF token are rejected before business logic', async () => {
  const response = await request(app).post('/api/auth/login').send({ identifier: 'nobody@example.com', password: 'incorrect' });
  assert.equal(response.status, 403);
  assert.match(response.body.message, /Security token/i);
});

test('verification and password recovery pages are served', async () => {
  for (const page of ['/verify-email.html', '/reset-request.html', '/reset-password.html']) {
    const response = await request(app).get(page);
    assert.equal(response.status, 200, `${page} should be served`);
  }
});
