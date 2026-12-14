const SESSION_COOKIE = 'pulsebudget_session';
const STATE_COOKIE = 'pulsebudget_oauth_state';
const DATA_PATH = 'data/finance.json';
const MAX_DATA_BYTES = 500_000;
const DEFAULT_STATE = {
  settings: { currency: '$', theme: 'light', monthlyBudget: 0 },
  transactions: [],
  goals: [],
  subscriptions: []
};

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (request.method === 'OPTIONS') return preflight(request, env);
      if (url.pathname === '/auth/login' && request.method === 'GET') return await beginLogin(request, env);
      if (url.pathname === '/auth/callback' && request.method === 'GET') return await finishLogin(request, env);
      if (url.pathname === '/auth/logout' && request.method === 'POST') {
        requireOrigin(request, env);
        return json(request, env, { ok: true }, 200, [clearSessionCookie()]);
      }
      if (url.pathname === '/api/session' && request.method === 'GET') {
        requireOrigin(request, env);
        const session = await getSession(request, env);
        if (!session) return json(request, env, { error: 'Sign in with GitHub to sync.' }, 401);
        const user = await githubApi('/user', session.accessToken);
        await requirePrivateWritableRepository(session.accessToken, env);
        return json(request, env, { login: user.login });
      }
      if (url.pathname === '/api/data' && request.method === 'GET') {
        requireOrigin(request, env);
        const session = await requireSession(request, env);
        await requirePrivateWritableRepository(session.accessToken, env);
        const file = await readFinanceFile(session.accessToken, env);
        return json(request, env, {
          state: file.state,
          exists: file.exists,
          updatedAt: file.updatedAt
        });
      }
      if (url.pathname === '/api/data' && request.method === 'PUT') {
        requireOrigin(request, env);
        const session = await requireSession(request, env);
        await requirePrivateWritableRepository(session.accessToken, env);
        const state = await readAndValidateState(request);
        const updatedAt = new Date().toISOString();
        const saved = await writeFinanceFile(session.accessToken, env, state, updatedAt);
        return json(request, env, { ok: true, updatedAt: saved.updatedAt });
      }
      return json(request, env, { error: 'Not found.' }, 404);
    } catch (error) {
      console.error('PulseBudget sync request failed:', error.message);
      const status = Number.isInteger(error.status) ? error.status : 500;
      return json(request, env, { error: error.message || 'Sync request failed.' }, status);
    }
  }
};

function requireConfiguration(env) {
  for (const name of ['GITHUB_APP_CLIENT_ID', 'GITHUB_APP_CLIENT_SECRET', 'SESSION_ENCRYPTION_KEY', 'GITHUB_OWNER', 'GITHUB_REPO', 'GITHUB_BRANCH', 'FRONTEND_ORIGIN', 'FRONTEND_URL']) {
    if (!env[name]) throw httpError(500, `Worker configuration is missing ${name}.`);
  }
}

function requireOrigin(request, env) {
  if (!env.FRONTEND_ORIGIN || request.headers.get('Origin') !== env.FRONTEND_ORIGIN) {
    throw httpError(403, 'Request origin is not allowed.');
  }
}

function preflight(request, env) {
  requireOrigin(request, env);
  return new Response(null, {
    status: 204,
    headers: corsHeaders(request, env, {
      'Access-Control-Allow-Methods': 'GET, PUT, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Access-Control-Max-Age': '600'
    })
  });
}

function corsHeaders(request, env, extra = {}) {
  const headers = new Headers(extra);
  if (request.headers.get('Origin') === env.FRONTEND_ORIGIN) {
    headers.set('Access-Control-Allow-Origin', env.FRONTEND_ORIGIN);
    headers.set('Access-Control-Allow-Credentials', 'true');
    headers.set('Vary', 'Origin');
  }
  return headers;
}

function json(request, env, value, status = 200, cookies = []) {
  const headers = corsHeaders(request, env, { 'Content-Type': 'application/json; charset=utf-8' });
  for (const cookie of cookies) headers.append('Set-Cookie', cookie);
  return new Response(JSON.stringify(value), { status, headers });
}

async function beginLogin(request, env) {
  requireConfiguration(env);
  const state = randomToken();
  const callbackUrl = `${new URL(request.url).origin}/auth/callback`;
  const authorizeUrl = new URL('https://github.com/login/oauth/authorize');
  authorizeUrl.searchParams.set('client_id', env.GITHUB_APP_CLIENT_ID);
  authorizeUrl.searchParams.set('redirect_uri', callbackUrl);
  authorizeUrl.searchParams.set('state', state);
  authorizeUrl.searchParams.set('allow_signup', 'false');
  return new Response(null, {
    status: 302,
    headers: {
      Location: authorizeUrl.toString(),
      'Set-Cookie': `${STATE_COOKIE}=${state}; Path=/auth/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=600`
    }
  });
}

async function finishLogin(request, env) {
  requireConfiguration(env);
  const url = new URL(request.url);
  const state = url.searchParams.get('state');
  const savedState = readCookie(request, STATE_COOKIE);
  const callbackUrl = `${url.origin}/auth/callback`;
  if (!state || !savedState || state !== savedState) {
    return redirectWithError(env, 'GitHub sign-in state did not match.');
  }
  if (url.searchParams.get('error')) {
    return redirectWithError(env, 'GitHub sign-in was cancelled.');
  }

  const code = url.searchParams.get('code');
  if (!code) return redirectWithError(env, 'GitHub did not return an authorization code.');

  const tokenResponse = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_id: env.GITHUB_APP_CLIENT_ID,
      client_secret: env.GITHUB_APP_CLIENT_SECRET,
      code,
      redirect_uri: callbackUrl
    })
  });
  const tokenResult = await tokenResponse.json();
  if (!tokenResponse.ok || tokenResult.error || !tokenResult.access_token) {
    console.error('GitHub OAuth exchange failed:', tokenResult.error || tokenResponse.status);
    return redirectWithError(env, 'GitHub sign-in could not be completed.');
  }

  const accessToken = tokenResult.access_token;
  try {
    await requirePrivateWritableRepository(accessToken, env);
  } catch (error) {
    console.error('GitHub account is not permitted to sync finance data:', error.message);
    return redirectWithError(env, error.message);
  }
  const expiresIn = Number(tokenResult.expires_in) || 28_800;
  const cookie = await encryptSession(env.SESSION_ENCRYPTION_KEY, {
    accessToken,
    expiresAt: Date.now() + expiresIn * 1000
  });
  const headers = new Headers({ Location: `${env.FRONTEND_URL}?sync=connected` });
  headers.append('Set-Cookie', `${SESSION_COOKIE}=${cookie}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${expiresIn}`);
  headers.append('Set-Cookie', clearStateCookie());
  return new Response(null, {
    status: 302,
    headers
  });
}

function redirectWithError(env, message) {
  const destination = new URL(env.FRONTEND_URL);
  destination.searchParams.set('sync_error', message);
  return new Response(null, { status: 302, headers: { Location: destination.toString(), 'Set-Cookie': clearStateCookie() } });
}

async function requireSession(request, env) {
  const session = await getSession(request, env);
  if (!session) throw httpError(401, 'Your GitHub session expired. Connect again to continue syncing.');
  return session;
}

async function getSession(request, env) {
  requireConfiguration(env);
  const value = readCookie(request, SESSION_COOKIE);
  if (!value) return null;
  try {
    const session = await decryptSession(env.SESSION_ENCRYPTION_KEY, value);
    if (!session.accessToken || session.expiresAt <= Date.now()) return null;
    return session;
  } catch {
    return null;
  }
}

async function requirePrivateWritableRepository(accessToken, env) {
  const repo = await githubApi(`/repos/${encodeURIComponent(env.GITHUB_OWNER)}/${encodeURIComponent(env.GITHUB_REPO)}`, accessToken);
  if (!repo.private) throw httpError(403, 'Finance sync requires a private GitHub repository.');
  if (!repo.permissions?.push) throw httpError(403, 'The connected GitHub account needs write access to this repository.');
}

async function readFinanceFile(accessToken, env) {
  const path = encodeURIComponent(DATA_PATH).replace(/%2F/g, '/');
  const response = await fetch(
    `https://api.github.com/repos/${encodeURIComponent(env.GITHUB_OWNER)}/${encodeURIComponent(env.GITHUB_REPO)}/contents/${path}?ref=${encodeURIComponent(env.GITHUB_BRANCH)}`,
    { headers: githubHeaders(accessToken) }
  );
  if (response.status === 404) return { state: structuredClone(DEFAULT_STATE), exists: false, initialized: false, updatedAt: null };
  if (!response.ok) throw httpError(response.status, 'Could not read the finance data from GitHub.');
  const file = await response.json();
  const binary = atob(String(file.content || '').replace(/\s/g, ''));
  const bytes = Uint8Array.from(binary, char => char.charCodeAt(0));
  const parsed = JSON.parse(new TextDecoder().decode(bytes));
  if (!parsed.state || typeof parsed.state !== 'object') {
    throw httpError(500, 'The saved finance data file has an invalid format.');
  }
  return {
    state: parsed.state,
    exists: true,
    initialized: parsed.initialized === true || Boolean(parsed.updatedAt),
    updatedAt: parsed.updatedAt || null,
    sha: file.sha
  };
}

async function readAndValidateState(request) {
  const contentLength = Number(request.headers.get('Content-Length') || 0);
  if (contentLength > MAX_DATA_BYTES) throw httpError(413, 'Finance data is larger than the allowed 500 KB.');
  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > MAX_DATA_BYTES) {
    throw httpError(413, 'Finance data is larger than the allowed 500 KB.');
  }
  let state;
  try {
    state = JSON.parse(text);
  } catch {
    throw httpError(400, 'Request body must be valid JSON.');
  }
  if (!state || typeof state !== 'object' || !Array.isArray(state.transactions) || !Array.isArray(state.goals) || !Array.isArray(state.subscriptions) || !state.settings || typeof state.settings !== 'object') {
    throw httpError(400, 'Finance data must include settings, transactions, goals, and subscriptions.');
  }
  for (const transaction of state.transactions) {
    if (!transaction || typeof transaction !== 'object' || typeof transaction.date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(transaction.date)) {
      throw httpError(400, 'Every transaction must include a valid YYYY-MM-DD date.');
    }
    const parsedDate = new Date(`${transaction.date}T00:00:00Z`);
    if (Number.isNaN(parsedDate.getTime()) || parsedDate.toISOString().slice(0, 10) !== transaction.date) {
      throw httpError(400, 'Every transaction must include a valid YYYY-MM-DD date.');
    }
  }
  return state;
}

async function writeFinanceFile(accessToken, env, state, updatedAt) {
  const current = await readFinanceFile(accessToken, env);
  const filePath = encodeURIComponent(DATA_PATH).replace(/%2F/g, '/');
  const content = JSON.stringify({ schemaVersion: 1, initialized: true, updatedAt, state }, null, 2);
  const bytes = new TextEncoder().encode(content);
  const body = {
    message: `Save finance data (${updatedAt.slice(0, 10)})`,
    content: toBase64(bytes),
    branch: env.GITHUB_BRANCH
  };
  if (current.sha) body.sha = current.sha;
  const response = await fetch(
    `https://api.github.com/repos/${encodeURIComponent(env.GITHUB_OWNER)}/${encodeURIComponent(env.GITHUB_REPO)}/contents/${filePath}`,
    {
      method: 'PUT',
      headers: { ...githubHeaders(accessToken), 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }
  );
  if (response.status === 409 || response.status === 422) {
    throw httpError(409, 'The repository data changed at the same time. Reload the page and try again.');
  }
  if (!response.ok) throw httpError(response.status, 'GitHub could not save the finance data.');
  return { updatedAt };
}

async function githubApi(path, accessToken) {
  const response = await fetch(`https://api.github.com${path}`, { headers: githubHeaders(accessToken) });
  if (!response.ok) throw httpError(response.status, `GitHub request failed (${response.status}).`);
  return response.json();
}

function githubHeaders(accessToken) {
  return {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${accessToken}`,
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'PulseBudget-Private-Sync'
  };
}

async function encryptSession(secret, session) {
  const key = await importEncryptionKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(JSON.stringify(session))
  ));
  const payload = new Uint8Array(iv.length + encrypted.length);
  payload.set(iv);
  payload.set(encrypted, iv.length);
  return toBase64Url(payload);
}

async function decryptSession(secret, value) {
  const payload = fromBase64Url(value);
  const iv = payload.slice(0, 12);
  const encrypted = payload.slice(12);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    await importEncryptionKey(secret),
    encrypted
  );
  return JSON.parse(new TextDecoder().decode(decrypted));
}

async function importEncryptionKey(secret) {
  const bytes = Uint8Array.from(atob(secret), char => char.charCodeAt(0));
  if (bytes.length !== 32) throw httpError(500, 'SESSION_ENCRYPTION_KEY must be a base64-encoded 32-byte key.');
  return crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

function readCookie(request, name) {
  const cookies = request.headers.get('Cookie') || '';
  const part = cookies.split(';').map(value => value.trim()).find(value => value.startsWith(`${name}=`));
  return part ? part.slice(name.length + 1) : '';
}

function randomToken() {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}

function toBase64(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function toBase64Url(bytes) {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, '='));
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function clearSessionCookie() {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0`;
}

function clearStateCookie() {
  return `${STATE_COOKIE}=; Path=/auth/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}

function httpError(status, message) {
  return Object.assign(new Error(message), { status });
}
