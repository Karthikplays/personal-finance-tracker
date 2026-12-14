import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import worker from './index.js';

const origin = 'https://karthikplays.github.io';
const env = {
  FRONTEND_ORIGIN: origin,
  FRONTEND_URL: `${origin}/personal-finance-tracker/`,
  GITHUB_OWNER: 'Karthikplays',
  GITHUB_REPO: 'personal-finance-tracker',
  GITHUB_BRANCH: 'main',
  GITHUB_APP_CLIENT_ID: 'test-client',
  GITHUB_APP_CLIENT_SECRET: 'test-secret',
  SESSION_ENCRYPTION_KEY: randomBytes(32).toString('base64')
};

test('restricts browser requests to the configured site origin', async () => {
  const denied = await worker.fetch(new Request('https://worker.example/api/session', {
    headers: { Origin: 'https://untrusted.example' }
  }), env);
  assert.equal(denied.status, 403);

  const preflight = await worker.fetch(new Request('https://worker.example/api/data', {
    method: 'OPTIONS',
    headers: { Origin: origin }
  }), env);
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get('Access-Control-Allow-Credentials'), 'true');
});

test('requires a GitHub session before reading repository data', async () => {
  const response = await worker.fetch(new Request('https://worker.example/api/session', {
    headers: { Origin: origin }
  }), env);
  assert.equal(response.status, 401);
});

test('rejects impossible dates and saves valid dates with an update timestamp', async () => {
  const keyBytes = Buffer.from(env.SESSION_ENCRYPTION_KEY, 'base64');
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(JSON.stringify({ accessToken: 'test-token', expiresAt: Date.now() + 60_000 }))
  );
  const cookiePayload = new Uint8Array(iv.length + encrypted.byteLength);
  cookiePayload.set(iv);
  cookiePayload.set(new Uint8Array(encrypted), iv.length);
  const sessionCookie = Buffer.from(cookiePayload).toString('base64url');
  const baseline = Buffer.from(JSON.stringify({
    schemaVersion: 1,
    updatedAt: null,
    state: {
      settings: { currency: '$', theme: 'light', monthlyBudget: 0 },
      transactions: [],
      goals: [],
      subscriptions: []
    }
  })).toString('base64');
  let savedFile;
  const originalFetch = globalThis.fetch;

  globalThis.fetch = async (input, init = {}) => {
    const url = new URL(String(input));
    if (url.pathname === '/repos/Karthikplays/personal-finance-tracker') {
      return Response.json({ private: true, permissions: { push: true } });
    }
    if (url.pathname.endsWith('/contents/data/finance.json') && init.method === 'PUT') {
      savedFile = JSON.parse(init.body);
      return Response.json({ content: { sha: 'saved-sha' } }, { status: 201 });
    }
    if (url.pathname.endsWith('/contents/data/finance.json')) {
      return Response.json({ content: baseline, sha: 'template-sha' });
    }
    throw new Error(`Unexpected GitHub request: ${url}`);
  };

  async function save(date) {
    return worker.fetch(new Request('https://worker.example/api/data', {
      method: 'PUT',
      headers: {
        Origin: origin,
        Cookie: `pulsebudget_session=${sessionCookie}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        settings: { currency: '$' },
        transactions: [{ date }],
        goals: [],
        subscriptions: []
      })
    }), env);
  }

  try {
    const initialData = await worker.fetch(new Request('https://worker.example/api/data', {
      headers: { Origin: origin, Cookie: `pulsebudget_session=${sessionCookie}` }
    }), env);
    const initialPayload = await initialData.json();
    assert.equal(initialPayload.initialized, false);

    const invalid = await save('2025-02-31');
    assert.equal(invalid.status, 400);
    assert.equal(savedFile, undefined);

    const valid = await save('2025-02-28');
    assert.equal(valid.status, 200);
    const stored = JSON.parse(Buffer.from(savedFile.content, 'base64').toString('utf8'));
    assert.equal(stored.state.transactions[0].date, '2025-02-28');
    assert.ok(stored.updatedAt);
    assert.match(savedFile.message, /Save finance data \(\d{4}-\d{2}-\d{2}\)/);
    assert.equal(savedFile.sha, 'template-sha');
  } finally {
    globalThis.fetch = originalFetch;
  }
});
