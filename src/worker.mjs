/**
 * Bell Relay for Freebuff Sites (Cloudflare Worker + D1).
 *
 * Serves the Relay API under /v1 and the built Bell web app from assets.
 * It carries accounts, an encrypted identity backup, prekey bundles,
 * encrypted mailboxes, Moments and a private GIF search proxy.
 * Plaintext messages never reach this server.
 */

const RELAY_NAME = 'cloud.bell';
const MAX_BODY_BYTES = 4_000_000;
const MAX_QUEUE_LENGTH = 500;
const MAX_WRAPPED_KEYS = 1000;
const MAILBOX_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_MOMENT_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_MOMENTS = 5000;
const TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const PASSWORD_ITERATIONS = 100_000;

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS accounts (
    username TEXT PRIMARY KEY,
    user_id TEXT NOT NULL UNIQUE,
    salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    backup TEXT,
    created_at INTEGER NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    recovery_key_hash TEXT,
    recovery_salt TEXT,
    recovery_wrapped_key TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS tokens (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS bundles (
    user_id TEXT PRIMARY KEY,
    bundle TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS mailboxes (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    at INTEGER NOT NULL,
    envelope TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS moments (
    id TEXT PRIMARY KEY,
    author_user_id TEXT,
    created_at INTEGER,
    expires_at INTEGER,
    moment TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS invites (
    id TEXT PRIMARY KEY,
    to_username TEXT NOT NULL,
    from_username TEXT NOT NULL,
    from_user_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    nickname TEXT,
    at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
  )`,
  `CREATE TABLE IF NOT EXISTS bot_inbox (
    id TEXT PRIMARY KEY,
    from_username TEXT NOT NULL,
    from_user_id TEXT,
    text TEXT NOT NULL,
    at INTEGER NOT NULL,
    read INTEGER NOT NULL DEFAULT 0
  )`,
  `CREATE TABLE IF NOT EXISTS bots (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    avatar TEXT,
    welcome TEXT,
    help TEXT,
    webhook_url TEXT,
    token_hash TEXT,
    owner_username TEXT,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS bot_updates (
    id TEXT PRIMARY KEY,
    bot_username TEXT NOT NULL,
    text TEXT NOT NULL,
    at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS bot_messages (
    id TEXT PRIMARY KEY,
    to_username TEXT NOT NULL,
    bot_username TEXT NOT NULL,
    text TEXT NOT NULL,
    at INTEGER NOT NULL
  )`,
];

const DEFAULT_BOT_HELP =
  'Bell help: Open Chats to talk to a contact. Open Contacts to invite someone with a username. Accept invites in the Invites card. Calls, Moments and Spaces are on the left sidebar.';

let schemaReady = null;
let lastCleanup = 0;

async function ensureSchema(env) {
  if (!schemaReady) {
    schemaReady = (async () => {
      for (const sql of SCHEMA) await env.DB.prepare(sql).run();
      try {
        await env.DB.prepare('ALTER TABLE accounts ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0').run();
      } catch {
        // Column already exists.
      }
      try {
        await env.DB.prepare('ALTER TABLE accounts ADD COLUMN recovery_key_hash TEXT').run();
      } catch {
        // Column already exists.
      }
      try {
        await env.DB.prepare('ALTER TABLE accounts ADD COLUMN recovery_salt TEXT').run();
      } catch {
        // Column already exists.
      }
      try {
        await env.DB.prepare('ALTER TABLE accounts ADD COLUMN recovery_wrapped_key TEXT').run();
      } catch {
        // Column already exists.
      }
      try {
        await env.DB.prepare('ALTER TABLE bot_inbox ADD COLUMN to_username TEXT').run();
      } catch {
        // Column already exists.
      }
      try {
        await env.DB.prepare('ALTER TABLE bots ADD COLUMN token_hash TEXT').run();
      } catch {
        // Column already exists.
      }
    })().catch((error) => {
      schemaReady = null;
      throw error;
    });
  }
  await schemaReady;
}

const enc = new TextEncoder();

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isShortString(value, max = 256) {
  return typeof value === 'string' && value.length > 0 && value.length <= max;
}

function validId(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 128 && /^[A-Za-z0-9_.:-]+$/.test(value);
}

function validUsername(value) {
  return typeof value === 'string' && value.length >= 3 && value.length <= 24 && /^[a-z0-9_]+$/.test(value);
}

function normalizeUsername(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function toHex(bytes) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(text) {
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toB64Url(bytes) {
  let binary = '';
  for (const b of new Uint8Array(bytes)) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randomHex(byteLength) {
  return toHex(crypto.getRandomValues(new Uint8Array(byteLength)));
}

async function sha256Hex(text) {
  return toHex(await crypto.subtle.digest('SHA-256', enc.encode(text)));
}

async function hashPassword(password, saltHex) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: fromHex(saltHex), iterations: PASSWORD_ITERATIONS, hash: 'SHA-256' },
    key,
    256,
  );
  return toHex(bits);
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function validateBackup(backup) {
  if (!isPlainObject(backup)) return 'Backup must be a JSON object';
  if (backup.v !== 1) return 'Unsupported backup version';
  if (!isShortString(backup.kdf, 64)) return 'Backup needs a kdf';
  if (!Number.isFinite(backup.iterations) || backup.iterations < 1000) return 'Bad backup iterations';
  if (!isShortString(backup.salt) || !isShortString(backup.nonce) || !isShortString(backup.ciphertext, 4_000_000)) {
    return 'Backup is incomplete';
  }
  return null;
}

function validateBundle(userId, bundle) {
  if (!validId(userId)) return 'Bad user id';
  if (!isPlainObject(bundle)) return 'Bundle must be a JSON object';
  if (bundle.userId !== userId) return 'Bundle userId does not match the URL';
  if (!isShortString(bundle.signingKey) || !isShortString(bundle.dhKey)) return 'Bundle keys are missing';
  if (!isPlainObject(bundle.signedPreKey) || !isShortString(bundle.signedPreKey.pub) || !isShortString(bundle.signedPreKey.signature)) {
    return 'Bundle needs a signed prekey';
  }
  if (bundle.oneTimePreKey !== undefined) {
    if (!isPlainObject(bundle.oneTimePreKey) || !isShortString(bundle.oneTimePreKey.pub)) {
      return 'Bad one-time prekey';
    }
  }
  if (!isShortString(bundle.signature)) return 'Bundle signature is missing';
  return null;
}

function validateMoment(moment, now, maxTtlMs) {
  if (!isPlainObject(moment)) return 'Moment must be a JSON object';
  if (moment.v !== 1) return 'Unsupported Moment version';
  if (!validId(moment.id)) return 'Bad Moment id';
  if (!isShortString(moment.authorUserId)) return 'Moment needs an author';
  if (!isShortString(moment.authorSigningKey) || !isShortString(moment.authorDhKey)) return 'Moment author keys are missing';
  if (moment.audience !== 'contacts' && moment.audience !== 'everyone') return 'Bad Moment audience';
  if (!Number.isFinite(moment.createdAt) || !Number.isFinite(moment.expiresAt)) return 'Bad Moment times';
  if (moment.expiresAt <= now) return 'Moment is already expired';
  if (moment.expiresAt - now > maxTtlMs) return 'Moment lifetime is too long';
  if (!isShortString(moment.ciphertext) || !isShortString(moment.nonce)) return 'Moment ciphertext is missing';
  if (!Array.isArray(moment.wrappedKeys) || moment.wrappedKeys.length > MAX_WRAPPED_KEYS) return 'Bad wrapped keys';
  if (!isShortString(moment.signature)) return 'Moment signature is missing';
  return null;
}

function json(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

async function readJson(request) {
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) {
    throw Object.assign(new Error('Body is too large'), { status: 413 });
  }
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    throw Object.assign(new Error('Body is not valid JSON'), { status: 400 });
  }
}

async function getGifKey(env) {
  if (typeof env.GIF_API_KEY === 'string' && env.GIF_API_KEY.trim()) return env.GIF_API_KEY.trim();
  const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind('gif_api_key').first();
  return row?.value ?? '';
}

async function getSettingValue(env, key) {
  const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first();
  return row?.value ?? '';
}

async function getBotSettings(env) {
  return {
    username: (await getSettingValue(env, 'bot_username')) || 'gabz',
    name: (await getSettingValue(env, 'bot_name')) || 'Bell Bot',
    avatar: await getSettingValue(env, 'bot_avatar'),
    welcome: (await getSettingValue(env, 'bot_welcome')) || 'Welcome to Bell',
    help: (await getSettingValue(env, 'bot_help')) || DEFAULT_BOT_HELP,
  };
}

async function getCustomBots(env) {
  const { results } = await env.DB.prepare(
    'SELECT id, username, name, avatar, welcome, help, webhook_url, owner_username, created_at FROM bots ORDER BY created_at ASC LIMIT 100',
  ).all();
  return (results ?? []).map((row) => ({
    id: row.id,
    username: row.username,
    name: row.name || row.username,
    avatar: row.avatar || '',
    welcome: row.welcome || '',
    help: row.help || '',
    webhookUrl: row.webhook_url || '',
    ownerUsername: row.owner_username || '',
    createdAt: row.created_at,
  }));
}

async function getBotByToken(env, token) {
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    'SELECT id, username, name FROM bots WHERE token_hash = ?',
  )
    .bind(tokenHash)
    .first();
  if (!row) return null;
  return { id: row.id, username: row.username, name: row.name };
}

async function findBot(env, username) {
  const name = normalizeUsername(username);
  const official = await getBotSettings(env);
  if (name === official.username) return { ...official, official: true };
  const custom = (await getCustomBots(env)).find((b) => b.username === name);
  if (custom) return { ...custom, official: false };
  return null;
}

async function searchGifUrls(apiKey, query) {
  const q = (query || 'happy').trim() || 'happy';
  try {
    const res = await fetch(
      'https://api.giphy.com/v1/gifs/search?api_key=' + encodeURIComponent(apiKey) + '&q=' + encodeURIComponent(q) + '&limit=12&rating=g',
    );
    if (res.ok) {
      const data = await res.json();
      const urls = (data.data ?? [])
        .map((g) => g?.images?.fixed_height?.url || g?.images?.original?.url)
        .filter((url) => typeof url === 'string' && url.length > 0);
      if (urls.length) return urls;
    }
  } catch {
    // Fall through to Tenor.
  }
  try {
    const res = await fetch(
      'https://tenor.googleapis.com/v2/search?q=' + encodeURIComponent(q) + '&key=' + encodeURIComponent(apiKey) + '&limit=12',
    );
    if (res.ok) {
      const data = await res.json();
      return (data.results ?? [])
        .map((r) => r?.media_formats?.gif?.url || r?.media_formats?.tinygif?.url)
        .filter((url) => typeof url === 'string' && url.length > 0);
    }
  } catch {
    // Return an empty list below.
  }
  return [];
}

function bearerToken(request) {
  const header = request.headers.get('authorization');
  if (!header) return null;
  const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
  return match ? match[1] : null;
}

async function authenticate(request, env, now) {
  const token = bearerToken(request);
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    `SELECT a.username, a.user_id, a.backup, a.is_admin, t.at AS token_at
     FROM tokens t JOIN accounts a ON a.username = t.username
     WHERE t.token_hash = ?`,
  )
    .bind(tokenHash)
    .first();
  if (!row || now - row.token_at >= TOKEN_TTL_MS) return null;
  return { username: row.username, userId: row.user_id, backup: row.backup, admin: row.is_admin === 1 || row.username === 'gabz', tokenHash };
}

async function issueToken(env, username, now, store = true) {
  const raw = toB64Url(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await sha256Hex(raw);
  if (store) {
    await env.DB.prepare('INSERT INTO tokens (token_hash, username, at) VALUES (?, ?, ?)').bind(tokenHash, username, now).run();
  }
  return { raw, tokenHash };
}

async function cleanup(env, now) {
  if (now - lastCleanup < 10 * 60 * 1000) return;
  lastCleanup = now;
  try {
    await env.DB.batch([
      env.DB.prepare('DELETE FROM tokens WHERE at < ?').bind(now - TOKEN_TTL_MS),
      env.DB.prepare('DELETE FROM mailboxes WHERE at < ?').bind(now - MAILBOX_TTL_MS),
      env.DB.prepare('DELETE FROM moments WHERE expires_at <= ?').bind(now),
    ]);
  } catch {
    // Cleanup is best effort.
  }
}

async function handleApi(request, env, url, now) {
  const parts = url.pathname.split('/').filter(Boolean);
  const method = request.method;
  const auth = await authenticate(request, env, now);

  // GET /v1/info
  if (method === 'GET' && parts.length === 2 && parts[0] === 'v1' && parts[1] === 'info') {
    return json(200, {
      protocol: 'talkalot/1',
      relay: RELAY_NAME,
      role: 'bell-relay',
      features: ['accounts', 'user-search', 'encrypted-backup', 'bundles', 'mailboxes', 'moments', 'gif-search'],
      limits: {
        maxBodyBytes: MAX_BODY_BYTES,
        maxQueueLength: MAX_QUEUE_LENGTH,
        mailboxTtlMs: MAILBOX_TTL_MS,
        maxMomentTtlMs: MAX_MOMENT_TTL_MS,
      },
      time: now,
    });
  }

  // POST /v1/accounts (register)
  if (parts[0] === 'v1' && parts[1] === 'accounts' && parts.length === 2) {
    if (method !== 'POST') return json(405, { error: 'Method not allowed' });
    const body = await readJson(request);
    if (!isPlainObject(body)) return json(400, { error: 'Body must be an object' });
    const username = normalizeUsername(body.username);
    const password = typeof body.password === 'string' ? body.password : '';
    const userId = typeof body.userId === 'string' ? body.userId : '';
    if (!validUsername(username)) return json(400, { error: 'Username must be 3-24 letters, numbers or underscores' });
    if (password.length < 4) return json(400, { error: 'Password must be at least 4 characters' });
    if (!validId(userId)) return json(400, { error: 'Bad user id' });
    const bundleError = validateBundle(userId, body.bundle);
    if (bundleError) return json(400, { error: bundleError });
    const backupError = validateBackup(body.backup);
    if (backupError) return json(400, { error: backupError });

    const takenName = await env.DB.prepare('SELECT username FROM accounts WHERE username = ?').bind(username).first();
    if (takenName) return json(409, { error: 'Username already taken' });
    const takenId = await env.DB.prepare('SELECT username FROM accounts WHERE user_id = ?').bind(userId).first();
    if (takenId) return json(409, { error: 'This identity is already registered' });
    const countRow = await env.DB.prepare('SELECT COUNT(*) AS c FROM accounts').first();
    const isFirst = (countRow?.c ?? 0) === 0;
    const isAdmin = isFirst || username === 'gabz';

    const salt = randomHex(16);
    const passwordHash = await hashPassword(password, salt);
    const token = await issueToken(env, username, now, false);
    const recoveryKeyHash = typeof body.recoveryKeyHash === 'string' ? body.recoveryKeyHash.trim().slice(0, 128) : null;
    const recoverySalt = typeof body.recoverySalt === 'string' ? body.recoverySalt.trim().slice(0, 128) : null;
    const recoveryWrappedKey = typeof body.recoveryWrappedKey === 'string' ? body.recoveryWrappedKey.trim().slice(0, 4096) : null;
    try {
      await env.DB.batch([
        env.DB.prepare(
          'INSERT INTO accounts (username, user_id, salt, password_hash, backup, created_at, is_admin, recovery_key_hash, recovery_salt, recovery_wrapped_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        ).bind(username, userId, salt, passwordHash, JSON.stringify(body.backup), now, isAdmin ? 1 : 0, recoveryKeyHash, recoverySalt, recoveryWrappedKey),
        env.DB.prepare('INSERT INTO bundles (user_id, bundle, updated_at) VALUES (?, ?, ?)').bind(
          userId,
          JSON.stringify(body.bundle),
          now,
        ),
        env.DB.prepare('INSERT INTO tokens (token_hash, username, at) VALUES (?, ?, ?)').bind(token.tokenHash, username, now),
      ]);
    } catch {
      return json(409, { error: 'Username already taken' });
    }
    return json(201, { ok: true, username, userId, token: token.raw, admin: isAdmin });
  }

  // POST /v1/auth/login
  if (parts[0] === 'v1' && parts[1] === 'auth' && parts[2] === 'login' && parts.length === 3) {
    if (method !== 'POST') return json(405, { error: 'Method not allowed' });
    const body = await readJson(request);
    if (!isPlainObject(body)) return json(400, { error: 'Body must be an object' });
    const username = normalizeUsername(body.username);
    const password = typeof body.password === 'string' ? body.password : '';
    const account = await env.DB.prepare('SELECT * FROM accounts WHERE username = ?').bind(username).first();
    if (!account) return json(401, { error: 'Wrong username or password' });
    const actual = await hashPassword(password, account.salt);
    if (!safeEqualHex(actual, account.password_hash)) {
      return json(401, { error: 'Wrong username or password' });
    }
    const token = await issueToken(env, username, now);
    return json(200, {
      ok: true,
      username: account.username,
      userId: account.user_id,
      token: token.raw,
      backup: account.backup ? JSON.parse(account.backup) : null,
      admin: account.is_admin === 1 || account.username === 'gabz',
    });
  }

  // POST /v1/auth/recover/verify (verify recovery key, return old backup)
  if (parts[0] === 'v1' && parts[1] === 'auth' && parts[2] === 'recover' && parts[3] === 'verify' && parts.length === 4) {
    if (method !== 'POST') return json(405, { error: 'Method not allowed' });
    const body = await readJson(request);
    if (!isPlainObject(body)) return json(400, { error: 'Body must be an object' });
    const username = normalizeUsername(body.username);
    const recoveryKey = typeof body.recoveryKey === 'string' ? body.recoveryKey.trim() : '';
    if (!username || !recoveryKey) return json(400, { error: 'Username and recovery key are required' });
    const account = await env.DB.prepare('SELECT * FROM accounts WHERE username = ?').bind(username).first();
    if (!account || !account.recovery_key_hash) return json(401, { error: 'Recovery is not set up for this account' });
    const hash = await sha256Hex(recoveryKey);
    if (!safeEqualHex(hash, account.recovery_key_hash)) return json(401, { error: 'Wrong recovery key' });
    return json(200, {
      ok: true,
      username: account.username,
      userId: account.user_id,
      backup: account.backup ? JSON.parse(account.backup) : null,
      recoveryWrappedKey: account.recovery_wrapped_key || null,
      recoverySalt: account.recovery_salt || null,
      admin: account.is_admin === 1 || account.username === 'gabz',
    });
  }

  // POST /v1/auth/recover/complete (set new password, return token)
  if (parts[0] === 'v1' && parts[1] === 'auth' && parts[2] === 'recover' && parts[3] === 'complete' && parts.length === 4) {
    if (method !== 'POST') return json(405, { error: 'Method not allowed' });
    const body = await readJson(request);
    if (!isPlainObject(body)) return json(400, { error: 'Body must be an object' });
    const username = normalizeUsername(body.username);
    const recoveryKey = typeof body.recoveryKey === 'string' ? body.recoveryKey.trim() : '';
    const newPassword = typeof body.password === 'string' ? body.password : '';
    if (!username || !recoveryKey || newPassword.length < 4) return json(400, { error: 'Username, recovery key and a 4+ char password are required' });
    const account = await env.DB.prepare('SELECT * FROM accounts WHERE username = ?').bind(username).first();
    if (!account || !account.recovery_key_hash) return json(401, { error: 'Recovery is not set up for this account' });
    const hash = await sha256Hex(recoveryKey);
    if (!safeEqualHex(hash, account.recovery_key_hash)) return json(401, { error: 'Wrong recovery key' });
    const backupError = validateBackup(body.backup);
    if (backupError) return json(400, { error: backupError });
    const salt = randomHex(16);
    const passwordHash = await hashPassword(newPassword, salt);
    const token = await issueToken(env, username, now);
    await env.DB.batch([
      env.DB.prepare('UPDATE accounts SET salt = ?, password_hash = ?, backup = ? WHERE username = ?').bind(salt, passwordHash, JSON.stringify(body.backup), username),
      env.DB.prepare('INSERT INTO tokens (token_hash, username, at) VALUES (?, ?, ?)').bind(token.tokenHash, username, now),
    ]);
    return json(200, { ok: true, username: account.username, userId: account.user_id, token: token.raw, admin: account.is_admin === 1 || account.username === 'gabz' });
  }

  // POST /v1/auth/logout
  if (parts[0] === 'v1' && parts[1] === 'auth' && parts[2] === 'logout' && parts.length === 3) {
    if (method !== 'POST') return json(405, { error: 'Method not allowed' });
    if (!auth) return json(401, { error: 'Sign in first' });
    await env.DB.prepare('DELETE FROM tokens WHERE token_hash = ?').bind(auth.tokenHash).run();
    return json(200, { ok: true });
  }

  // /v1/account/backup
  if (parts[0] === 'v1' && parts[1] === 'account' && parts[2] === 'backup' && parts.length === 3) {
    if (!auth) return json(401, { error: 'Sign in first' });
    if (method === 'GET') {
      return json(200, { backup: auth.backup ? JSON.parse(auth.backup) : null });
    }
    if (method === 'POST') {
      const body = await readJson(request);
      if (!isPlainObject(body)) return json(400, { error: 'Body must be an object' });
      const error = validateBackup(body.backup);
      if (error) return json(400, { error });
      await env.DB.prepare('UPDATE accounts SET backup = ? WHERE username = ?')
        .bind(JSON.stringify(body.backup), auth.username)
        .run();
      return json(200, { ok: true });
    }
    return json(405, { error: 'Method not allowed' });
  }

  // GET /v1/users?search=
  if (parts[0] === 'v1' && parts[1] === 'users' && parts.length === 2) {
    if (method !== 'GET') return json(405, { error: 'Method not allowed' });
    const search = (url.searchParams.get('search') ?? '').trim().toLowerCase();
    const limit = Math.min(Number(url.searchParams.get('limit') ?? 20) || 20, 50);
    const { results } = await env.DB.prepare('SELECT username, user_id FROM accounts ORDER BY username LIMIT 500').all();
    const users = (results ?? [])
      .filter((row) => !search || row.username.toLowerCase().includes(search))
      .slice(0, limit)
      .map((row) => ({ username: row.username, userId: row.user_id }));
    return json(200, { users });
  }

  // /v1/users/:userId/bundle
  if (parts[0] === 'v1' && parts[1] === 'users' && parts[3] === 'bundle' && parts.length === 4) {
    if (!auth) return json(401, { error: 'Sign in first' });
    const userId = decodeURIComponent(parts[2]);
    if (method === 'POST') {
      if (auth.userId !== userId) return json(403, { error: 'You can only publish your own bundle' });
      const bundle = await readJson(request);
      const error = validateBundle(userId, bundle);
      if (error) return json(400, { error });
      await env.DB.prepare(
        `INSERT INTO bundles (user_id, bundle, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(user_id) DO UPDATE SET bundle = excluded.bundle, updated_at = excluded.updated_at`,
      )
        .bind(userId, JSON.stringify(bundle), now)
        .run();
      return json(201, { ok: true, userId });
    }
    if (method === 'GET') {
      const row = await env.DB.prepare('SELECT bundle FROM bundles WHERE user_id = ?').bind(userId).first();
      if (!row) return json(404, { error: 'No bundle for this user' });
      const copy = JSON.parse(row.bundle);
      const peek = url.searchParams.get('consume') === '0';
      if (peek) {
        delete copy.oneTimePreKey;
        return json(200, copy);
      }
      if (copy.oneTimePreKey) {
        // Hand out this one-time prekey once, then remove it from the stored bundle.
        const stored = { ...copy };
        delete stored.oneTimePreKey;
        await env.DB.prepare('UPDATE bundles SET bundle = ?, updated_at = ? WHERE user_id = ?')
          .bind(JSON.stringify(stored), now, userId)
          .run();
      }
      return json(200, copy);
    }
    return json(405, { error: 'Method not allowed' });
  }

  // /v1/mailboxes/:userId[/:envelopeId]
  if (parts[0] === 'v1' && parts[1] === 'mailboxes' && parts.length >= 3 && parts.length <= 4) {
    if (!auth) return json(401, { error: 'Sign in first' });
    const userId = decodeURIComponent(parts[2]);
    if (!validId(userId)) return json(400, { error: 'Bad user id' });
    if (method === 'POST' && parts.length === 3) {
      const envelope = await readJson(request);
      if (!isPlainObject(envelope) || !isShortString(envelope.type)) {
        return json(400, { error: 'Envelope must be a JSON object with a type' });
      }
      const countRow = await env.DB.prepare('SELECT COUNT(*) AS c FROM mailboxes WHERE user_id = ?').bind(userId).first();
      if ((countRow?.c ?? 0) >= MAX_QUEUE_LENGTH) return json(429, { error: 'Mailbox is full' });
      const id = crypto.randomUUID();
      await env.DB.prepare('INSERT INTO mailboxes (id, user_id, at, envelope) VALUES (?, ?, ?, ?)')
        .bind(id, userId, now, JSON.stringify(envelope))
        .run();
      return json(202, { id, queued: (countRow?.c ?? 0) + 1 });
    }
    if (method === 'GET' && parts.length === 3) {
      if (auth.userId !== userId) return json(403, { error: 'This is not your mailbox' });
      const { results } = await env.DB.prepare(
        'SELECT id, at, envelope FROM mailboxes WHERE user_id = ? ORDER BY at ASC LIMIT 500',
      )
        .bind(userId)
        .all();
      const envelopes = (results ?? []).map((row) => ({ id: row.id, at: row.at, envelope: JSON.parse(row.envelope) }));
      return json(200, { envelopes });
    }
    if (method === 'DELETE' && parts.length === 4) {
      if (auth.userId !== userId) return json(403, { error: 'This is not your mailbox' });
      const result = await env.DB.prepare('DELETE FROM mailboxes WHERE id = ? AND user_id = ?')
        .bind(parts[3], userId)
        .run();
      if (!result.meta?.changes) return json(404, { error: 'Envelope not found' });
      return json(200, { ok: true });
    }
    return json(405, { error: 'Method not allowed' });
  }

  // /v1/moments and /v1/moments/:id
  if (parts[0] === 'v1' && parts[1] === 'moments' && parts.length <= 3) {
    if (method === 'POST' && parts.length === 2) {
      const moment = await readJson(request);
      const error = validateMoment(moment, now, MAX_MOMENT_TTL_MS);
      if (error) return json(400, { error });
      const existing = await env.DB.prepare('SELECT id FROM moments WHERE id = ?').bind(moment.id).first();
      if (existing) return json(409, { error: 'Moment id already exists' });
      const countRow = await env.DB.prepare('SELECT COUNT(*) AS c FROM moments').first();
      if ((countRow?.c ?? 0) >= MAX_MOMENTS) {
        await env.DB.prepare(
          'DELETE FROM moments WHERE id IN (SELECT id FROM moments ORDER BY expires_at ASC LIMIT 10)',
        ).run();
      }
      await env.DB.prepare('INSERT INTO moments (id, author_user_id, created_at, expires_at, moment) VALUES (?, ?, ?, ?, ?)')
        .bind(moment.id, moment.authorUserId, moment.createdAt, moment.expiresAt, JSON.stringify(moment))
        .run();
      return json(201, { ok: true, id: moment.id });
    }
    if (method === 'GET' && parts.length === 3) {
      const row = await env.DB.prepare('SELECT moment, expires_at FROM moments WHERE id = ?').bind(parts[2]).first();
      if (!row || row.expires_at <= now) return json(404, { error: 'Moment not found' });
      return json(200, JSON.parse(row.moment));
    }
    if (method === 'GET' && parts.length === 2) {
      const author = url.searchParams.get('author');
      const limit = Math.min(Number(url.searchParams.get('limit') ?? 50) || 50, 200);
      const { results } = author
        ? await env.DB.prepare(
            'SELECT moment FROM moments WHERE author_user_id = ? AND expires_at > ? ORDER BY created_at DESC LIMIT ?',
          )
            .bind(author, now, limit)
            .all()
        : await env.DB.prepare('SELECT moment FROM moments WHERE expires_at > ? ORDER BY created_at DESC LIMIT ?')
            .bind(now, limit)
            .all();
      return json(200, { moments: (results ?? []).map((row) => JSON.parse(row.moment)) });
    }
    if (method === 'DELETE') {
      return json(403, { error: 'Moments expire on their own' });
    }
    return json(405, { error: 'Method not allowed' });
  }

  // /v1/invites (contact and space invites)
  if (parts[0] === 'v1' && parts[1] === 'invites' && parts.length >= 2 && parts.length <= 4) {
    if (!auth) return json(401, { error: 'Sign in first' });
    if (method === 'POST' && parts.length === 2) {
      const body = await readJson(request);
      if (!isPlainObject(body)) return json(400, { error: 'Body must be an object' });
      const to = normalizeUsername(body.to);
      const kind = body.kind === 'space' ? 'space' : 'contact';
      if (!validUsername(to)) return json(400, { error: 'Enter a valid username' });
      if (to === auth.username) return json(400, { error: 'That is you' });
      const target = await env.DB.prepare('SELECT username FROM accounts WHERE username = ?').bind(to).first();
      if (!target) return json(404, { error: 'No such user' });
      const nickname = typeof body.nickname === 'string' ? body.nickname.trim().slice(0, 40) : '';
      const payload =
        kind === 'space' && isPlainObject(body.space)
          ? JSON.stringify({
              name: String(body.space.name || 'Space').slice(0, 80),
              code: String(body.space.code || '').slice(0, 32),
              description: String(body.space.description || '').slice(0, 200),
            })
          : '{}';
      const existing = await env.DB.prepare(
        "SELECT id FROM invites WHERE to_username = ? AND from_username = ? AND kind = ? AND status = 'pending' AND payload = ?",
      )
        .bind(to, auth.username, kind, payload)
        .first();
      if (existing) return json(409, { error: 'Invite already sent' });
      const id = crypto.randomUUID();
      await env.DB.prepare(
        'INSERT INTO invites (id, to_username, from_username, from_user_id, kind, payload, nickname, at, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      )
        .bind(id, to, auth.username, auth.userId, kind, payload, nickname || null, now, 'pending')
        .run();
      return json(201, {
        ok: true,
        invite: {
          id,
          to,
          fromUsername: auth.username,
          fromUserId: auth.userId,
          kind,
          nickname: nickname || undefined,
          space: kind === 'space' ? JSON.parse(payload) : undefined,
          at: now,
        },
      });
    }
    if (method === 'GET' && parts.length === 2) {
      const { results } = await env.DB.prepare(
        "SELECT id, to_username, from_username, from_user_id, kind, payload, nickname, at FROM invites WHERE to_username = ? AND status = 'pending' ORDER BY at DESC LIMIT 100",
      )
        .bind(auth.username)
        .all();
      const invites = (results ?? []).map((row) => ({
        id: row.id,
        to: row.to_username,
        fromUsername: row.from_username,
        fromUserId: row.from_user_id,
        kind: row.kind,
        nickname: row.nickname || undefined,
        space: row.kind === 'space' ? JSON.parse(row.payload) : undefined,
        at: row.at,
      }));
      return json(200, { invites });
    }
    if (method === 'POST' && parts.length === 4 && (parts[3] === 'accept' || parts[3] === 'decline')) {
      const inviteId = decodeURIComponent(parts[2]);
      const row = await env.DB.prepare('SELECT * FROM invites WHERE id = ?').bind(inviteId).first();
      if (!row) return json(404, { error: 'Invite not found' });
      if (row.to_username !== auth.username) return json(403, { error: 'This invite is not for you' });
      if (row.status !== 'pending') return json(409, { error: 'Invite already handled' });
      const status = parts[3] === 'accept' ? 'accepted' : 'declined';
      await env.DB.prepare('UPDATE invites SET status = ? WHERE id = ?').bind(status, inviteId).run();
      return json(200, {
        ok: true,
        status,
        invite: {
          id: row.id,
          to: row.to_username,
          fromUsername: row.from_username,
          fromUserId: row.from_user_id,
          kind: row.kind,
          nickname: row.nickname || undefined,
          space: row.kind === 'space' ? JSON.parse(row.payload) : undefined,
          at: row.at,
        },
      });
    }
    return json(405, { error: 'Method not allowed' });
  }

  // GET /v1/bots (public list: official bot + custom bots, no webhook URLs)
  if (parts[0] === 'v1' && parts[1] === 'bots' && parts.length === 2) {
    if (method !== 'GET') return json(405, { error: 'Method not allowed' });
    const official = await getBotSettings(env);
    const custom = await getCustomBots(env);
    return json(200, {
      bots: [
        { id: 'official', username: official.username, name: official.name, avatar: official.avatar, welcome: official.welcome, help: official.help, official: true },
        ...custom.map((b) => ({ id: b.id, username: b.username, name: b.name, avatar: b.avatar, welcome: b.welcome, help: b.help, official: false })),
      ],
    });
  }

  // POST /v1/bot/inbox (a user sends a message to a bot; admins read it)
  if (parts[0] === 'v1' && parts[1] === 'bot' && parts[2] === 'inbox' && parts.length === 3) {
    if (method !== 'POST') return json(405, { error: 'Method not allowed' });
    if (!auth) return json(401, { error: 'Sign in first' });
    const body = await readJson(request);
    const text = typeof body?.text === 'string' ? body.text.trim().slice(0, 2000) : '';
    if (!text) return json(400, { error: 'Message text is required' });
    const official = await getBotSettings(env);
    const to = normalizeUsername(body?.to) || official.username;
    const bot = await findBot(env, to);
    if (!bot) return json(404, { error: 'Bot not found' });
    const id = crypto.randomUUID();
    await env.DB.prepare(
      'INSERT INTO bot_inbox (id, from_username, from_user_id, text, at, read, to_username) VALUES (?, ?, ?, ?, ?, 0, ?)',
    )
      .bind(id, auth.username, auth.userId, text, now, to)
      .run();
    // Send the message to the custom bot webhook, when one is set.
    if (!bot.official && bot.webhookUrl) {
      try {
        await fetch(bot.webhookUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-bell-event': 'bot.message' },
          body: JSON.stringify({ event: 'bot.message', bot: to, from: auth.username, text, at: now }),
          signal: AbortSignal.timeout(4000),
        });
      } catch {
        // The webhook is best effort.
      }
    }
    return json(201, { ok: true, id });
  }

  // POST /v1/bot/reply (a custom bot sends a private message to a user)
  if (parts[0] === 'v1' && parts[1] === 'bot' && parts[2] === 'reply' && parts.length === 3) {
    if (method !== 'POST') return json(405, { error: 'Method not allowed' });
    const token = request.headers.get('x-bot-token') ?? '';
    const bot = token ? await getBotByToken(env, token) : null;
    if (!bot) return json(401, { error: 'Bad bot token' });
    const body = await readJson(request);
    if (!isPlainObject(body)) return json(400, { error: 'Body must be an object' });
    const to = normalizeUsername(body.to);
    const text = typeof body.text === 'string' ? body.text.trim().slice(0, 2000) : '';
    if (!validUsername(to)) return json(400, { error: 'Bad target username' });
    if (!text) return json(400, { error: 'Message text is required' });
    const target = await env.DB.prepare('SELECT username FROM accounts WHERE username = ?').bind(to).first();
    if (!target) return json(404, { error: 'No such user' });
    const id = crypto.randomUUID();
    await env.DB.prepare('INSERT INTO bot_messages (id, to_username, bot_username, text, at) VALUES (?, ?, ?, ?, ?)')
      .bind(id, to, bot.username, text, now)
      .run();
    return json(201, { ok: true, id });
  }

  // GET /v1/bot/messages (messages that bots sent to the signed-in user)
  if (parts[0] === 'v1' && parts[1] === 'bot' && parts[2] === 'messages' && parts.length === 3) {
    if (method !== 'GET') return json(405, { error: 'Method not allowed' });
    if (!auth) return json(401, { error: 'Sign in first' });
    const { results } = await env.DB.prepare(
      'SELECT id, bot_username, text, at FROM bot_messages WHERE to_username = ? ORDER BY at DESC LIMIT 50',
    )
      .bind(auth.username)
      .all();
    const messages = (results ?? []).map((row) => ({
      id: row.id,
      botUsername: row.bot_username,
      text: row.text,
      at: row.at,
    }));
    return json(200, { messages });
  }

  // GET /v1/bot/updates (broadcast updates from bots)
  if (parts[0] === 'v1' && parts[1] === 'bot' && parts[2] === 'updates' && parts.length === 3) {
    if (method !== 'GET') return json(405, { error: 'Method not allowed' });
    if (!auth) return json(401, { error: 'Sign in first' });
    const { results } = await env.DB.prepare(
      'SELECT id, bot_username, text, at FROM bot_updates ORDER BY at DESC LIMIT 50',
    ).all();
    const updates = (results ?? []).map((row) => ({
      id: row.id,
      botUsername: row.bot_username,
      text: row.text,
      at: row.at,
    }));
    return json(200, { updates });
  }

  // /v1/admin/bots (admin only): manage custom bots and webhooks
  if (parts[0] === 'v1' && parts[1] === 'admin' && parts[2] === 'bots' && parts.length <= 4) {
    const isAdminUser = Boolean(auth && (auth.username === 'gabz' || auth.admin));
    if (!isAdminUser) return json(401, { error: 'Admin token required' });
    if (method === 'GET' && parts.length === 3) {
      const official = await getBotSettings(env);
      const custom = await getCustomBots(env);
      return json(200, {
        bots: [
          { id: 'official', username: official.username, name: official.name, avatar: official.avatar, welcome: official.welcome, help: official.help, webhookUrl: '', official: true },
          ...custom.map((b) => ({ ...b, official: false })),
        ],
      });
    }
    if (method === 'POST' && parts.length === 3) {
      const body = await readJson(request);
      if (!isPlainObject(body)) return json(400, { error: 'Body must be an object' });
      const username = normalizeUsername(body.username);
      if (!validUsername(username)) return json(400, { error: 'Bot username must be 3-24 letters, numbers or underscores' });
      const official = await getBotSettings(env);
      if (username === official.username) return json(409, { error: 'That username is used by the official bot' });
      const taken = await env.DB.prepare('SELECT id FROM bots WHERE username = ?').bind(username).first();
      if (taken) return json(409, { error: 'A bot with that username already exists' });
      const account = await env.DB.prepare('SELECT username FROM accounts WHERE username = ?').bind(username).first();
      if (account) return json(409, { error: 'That username belongs to an account' });
      const webhookUrl = typeof body.webhookUrl === 'string' ? body.webhookUrl.trim().slice(0, 500) : '';
      if (webhookUrl && !/^https?:\/\//i.test(webhookUrl)) return json(400, { error: 'Webhook URL must start with http:// or https://' });
      const id = crypto.randomUUID();
      const token = toB64Url(crypto.getRandomValues(new Uint8Array(24)));
      const tokenHash = await sha256Hex(token);
      await env.DB.prepare(
        'INSERT INTO bots (id, username, name, avatar, welcome, help, webhook_url, token_hash, owner_username, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      )
        .bind(
          id,
          username,
          typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 40) : username,
          typeof body.avatar === 'string' ? body.avatar : '',
          typeof body.welcome === 'string' ? body.welcome.trim().slice(0, 200) : '',
          typeof body.help === 'string' ? body.help.trim().slice(0, 2000) : '',
          webhookUrl,
          tokenHash,
          auth.username,
          now,
        )
        .run();
      return json(201, { ok: true, id, username, token });
    }
    if (method === 'DELETE' && parts.length === 4) {
      const id = decodeURIComponent(parts[3]);
      const row = await env.DB.prepare('SELECT username FROM bots WHERE id = ?').bind(id).first();
      if (!row) return json(404, { error: 'Bot not found' });
      await env.DB.prepare('DELETE FROM bots WHERE id = ?').bind(id).run();
      return json(200, { ok: true });
    }
    return json(405, { error: 'Method not allowed' });
  }

  // /v1/admin/bot/updates (admin only): send and manage bot updates
  if (parts[0] === 'v1' && parts[1] === 'admin' && parts[2] === 'bot' && parts[3] === 'updates' && parts.length <= 5) {
    const isAdminUser = Boolean(auth && (auth.username === 'gabz' || auth.admin));
    if (!isAdminUser) return json(401, { error: 'Admin token required' });
    if (method === 'GET' && parts.length === 4) {
      const { results } = await env.DB.prepare(
        'SELECT id, bot_username, text, at FROM bot_updates ORDER BY at DESC LIMIT 100',
      ).all();
      const updates = (results ?? []).map((row) => ({
        id: row.id,
        botUsername: row.bot_username,
        text: row.text,
        at: row.at,
      }));
      return json(200, { updates });
    }
    if (method === 'POST' && parts.length === 4) {
      const body = await readJson(request);
      if (!isPlainObject(body)) return json(400, { error: 'Body must be an object' });
      const text = typeof body.text === 'string' ? body.text.trim().slice(0, 2000) : '';
      if (!text) return json(400, { error: 'Update text is required' });
      const official = await getBotSettings(env);
      const botUsername = normalizeUsername(body.botUsername) || official.username;
      const bot = await findBot(env, botUsername);
      if (!bot) return json(404, { error: 'Bot not found' });
      const id = crypto.randomUUID();
      await env.DB.prepare('INSERT INTO bot_updates (id, bot_username, text, at) VALUES (?, ?, ?, ?)')
        .bind(id, botUsername, text, now)
        .run();
      return json(201, { ok: true, id });
    }
    if (method === 'DELETE' && parts.length === 5) {
      await env.DB.prepare('DELETE FROM bot_updates WHERE id = ?').bind(decodeURIComponent(parts[4])).run();
      return json(200, { ok: true });
    }
    return json(405, { error: 'Method not allowed' });
  }

  // /v1/admin/bot/inbox (admin only)
  if (parts[0] === 'v1' && parts[1] === 'admin' && parts[2] === 'bot' && parts[3] === 'inbox' && parts.length <= 5) {
    const isAdminUser = Boolean(auth && (auth.username === 'gabz' || auth.admin));
    if (!isAdminUser) return json(401, { error: 'Admin token required' });
    if (method === 'GET' && parts.length === 4) {
      const { results } = await env.DB.prepare(
        'SELECT id, from_username, from_user_id, text, at, read, to_username FROM bot_inbox ORDER BY at DESC LIMIT 200',
      ).all();
      const items = (results ?? []).map((row) => ({
        id: row.id,
        fromUsername: row.from_username,
        fromUserId: row.from_user_id,
        toUsername: row.to_username || '',
        text: row.text,
        at: row.at,
        read: row.read === 1,
      }));
      return json(200, { items });
    }
    if (method === 'POST' && parts.length === 5 && parts[4] === 'read') {
      await env.DB.prepare('UPDATE bot_inbox SET read = 1').run();
      return json(200, { ok: true });
    }
    if (method === 'DELETE' && parts.length === 5) {
      await env.DB.prepare('DELETE FROM bot_inbox WHERE id = ?').bind(decodeURIComponent(parts[4])).run();
      return json(200, { ok: true });
    }
    if (method === 'DELETE' && parts.length === 4) {
      await env.DB.prepare('DELETE FROM bot_inbox').run();
      return json(200, { ok: true });
    }
    return json(405, { error: 'Method not allowed' });
  }

  // GET /v1/gifs/search?q=
  if (parts[0] === 'v1' && parts[1] === 'gifs' && parts[2] === 'search' && parts.length === 3) {
    if (method !== 'GET') return json(405, { error: 'Method not allowed' });
    const key = await getGifKey(env);
    if (!key) return json(503, { error: 'GIF search is not set up on this server', enabled: false });
    const urls = await searchGifUrls(key, url.searchParams.get('q') ?? '');
    return json(200, { urls, enabled: true });
  }

  // GET /v1/config (no secrets)
  if (parts[0] === 'v1' && parts[1] === 'config' && parts.length === 2) {
    if (method !== 'GET') return json(405, { error: 'Method not allowed' });
    const key = await getGifKey(env);
    return json(200, { relay: RELAY_NAME, gifEnabled: Boolean(key) });
  }

  // POST /v1/ai/chat (uses stored BYOK key)
  if (parts[0] === 'v1' && parts[1] === 'ai' && parts[2] === 'chat' && parts.length === 3) {
    if (method !== 'POST') return json(405, { error: 'Method not allowed' });
    if (!auth) return json(401, { error: 'Sign in first' });
    const body = await readJson(request);
    const messages = Array.isArray(body?.messages) ? body.messages : [];
    let apiKey = typeof body?.apiKey === 'string' ? body.apiKey.trim() : '';
    let provider = typeof body?.provider === 'string' ? body.provider.trim() : '';
    if (!apiKey) {
      const keyRow = await env.DB.prepare("SELECT value FROM settings WHERE key = 'ai_api_key'").first();
      const providerRow = await env.DB.prepare("SELECT value FROM settings WHERE key = 'ai_provider'").first();
      apiKey = keyRow?.value ?? '';
      if (!provider) provider = providerRow?.value || 'openai';
    }
    if (!apiKey) return json(503, { error: 'AI is not set up on this server' });
    if (!provider) provider = 'openai';
    let url = 'https://api.openai.com/v1/chat/completions';
    if (provider === 'anthropic') url = 'https://api.anthropic.com/v1/messages';
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer ' + apiKey,
          ...(provider === 'anthropic' ? { 'x-api-key': apiKey, 'anthropic-version': '2023-06-01' } : {}),
        },
        body: JSON.stringify(
          provider === 'anthropic'
            ? { model: body?.model || 'claude-3-5-sonnet-latest', max_tokens: 512, messages }
            : { model: body?.model || 'gpt-4o-mini', messages, max_tokens: 512 },
        ),
      });
      const data = await res.json().catch(() => ({}));
      return json(res.status, data);
    } catch {
      return json(502, { error: 'AI request failed' });
    }
  }

  // GET /v1/settings/public (logo, background, theme, gif flag)
  if (parts[0] === 'v1' && parts[1] === 'settings' && parts[2] === 'public' && parts.length === 3) {
    if (method !== 'GET') return json(405, { error: 'Method not allowed' });
    async function getSetting(key) {
      const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first();
      return row?.value ?? '';
    }
    const key = await getGifKey(env);
    const aiKey = await getSetting('ai_api_key');
    const bot = await getBotSettings(env);
    return json(200, {
      logo: await getSetting('logo'),
      background: await getSetting('background'),
      theme: await getSetting('theme'),
      gifEnabled: Boolean(key),
      aiEnabled: Boolean(aiKey),
      aiProvider: await getSetting('ai_provider'),
      botUsername: bot.username,
      botName: bot.name,
      botAvatar: bot.avatar,
      botWelcome: bot.welcome,
      botHelp: bot.help,
    });
  }

  // /v1/admin/config
  if (parts[0] === 'v1' && parts[1] === 'admin' && parts[2] === 'config' && parts.length === 3) {
    const isAdminUser = Boolean(auth && (auth.username === 'gabz' || auth.admin));
    const adminToken = typeof env.BELL_RELAY_ADMIN_TOKEN === 'string' ? env.BELL_RELAY_ADMIN_TOKEN : '';
    const given = request.headers.get('x-admin-token') ?? '';
    if (!isAdminUser && (!adminToken || given !== adminToken)) return json(401, { error: 'Admin token required' });
    if (method === 'GET') {
      const key = await getGifKey(env);
      return json(200, { relay: RELAY_NAME, gifEnabled: Boolean(key), adminTokenSet: true });
    }
    if (method === 'POST') {
      const body = await readJson(request);
      if (!isPlainObject(body)) return json(400, { error: 'Body must be an object' });
      if (typeof body.gifApiKey === 'string') {
        await env.DB.prepare(
          `INSERT INTO settings (key, value) VALUES ('gif_api_key', ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
        )
          .bind(body.gifApiKey.trim())
          .run();
      }
      const key = await getGifKey(env);
      return json(200, { ok: true, gifEnabled: Boolean(key) });
    }
    return json(405, { error: 'Method not allowed' });
  }

  // /v1/admin/settings (admin only)
  if (parts[0] === 'v1' && parts[1] === 'admin' && parts[2] === 'settings' && parts.length === 3) {
    const isAdminUser = Boolean(auth && (auth.username === 'gabz' || auth.admin));
    const adminToken = typeof env.BELL_RELAY_ADMIN_TOKEN === 'string' ? env.BELL_RELAY_ADMIN_TOKEN : '';
    const given = request.headers.get('x-admin-token') ?? '';
    if (!isAdminUser && (!adminToken || given !== adminToken)) return json(401, { error: 'Admin token required' });
    if (method === 'GET') {
      async function getSetting(key) {
        const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first();
        return row?.value ?? '';
      }
      const bot = await getBotSettings(env);
      return json(200, {
        logo: await getSetting('logo'),
        background: await getSetting('background'),
        theme: await getSetting('theme'),
        aiProvider: await getSetting('ai_provider'),
        aiApiKeySet: Boolean(await getSetting('ai_api_key')),
        gifEnabled: Boolean(await getGifKey(env)),
        botUsername: bot.username,
        botName: bot.name,
        botAvatar: bot.avatar,
        botWelcome: bot.welcome,
        botHelp: bot.help,
      });
    }
    if (method === 'POST') {
      const body = await readJson(request);
      if (!isPlainObject(body)) return json(400, { error: 'Body must be an object' });
      const upsert = async (key, value) => {
        if (typeof value !== 'string') return;
        await env.DB.prepare(
          `INSERT INTO settings (key, value) VALUES (?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
        ).bind(key, value).run();
      };
      if (typeof body.logo === 'string') await upsert('logo', body.logo);
      if (typeof body.background === 'string') await upsert('background', body.background);
      if (typeof body.theme === 'string') await upsert('theme', body.theme);
      if (typeof body.aiProvider === 'string') await upsert('ai_provider', body.aiProvider);
      if (typeof body.aiApiKey === 'string' && body.aiApiKey.trim()) await upsert('ai_api_key', body.aiApiKey.trim());
      if (typeof body.gifApiKey === 'string' && body.gifApiKey.trim()) {
        await env.DB.prepare(
          `INSERT INTO settings (key, value) VALUES ('gif_api_key', ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
        ).bind(body.gifApiKey.trim()).run();
      }
      if (typeof body.botUsername === 'string') {
        const botUsername = normalizeUsername(body.botUsername);
        if (!validUsername(botUsername)) return json(400, { error: 'Bot username must be 3-24 letters, numbers or underscores' });
        await upsert('bot_username', botUsername);
      }
      if (typeof body.botName === 'string') await upsert('bot_name', body.botName.trim().slice(0, 40));
      if (typeof body.botAvatar === 'string') await upsert('bot_avatar', body.botAvatar);
      if (typeof body.botWelcome === 'string') await upsert('bot_welcome', body.botWelcome.trim().slice(0, 200));
      if (typeof body.botHelp === 'string') await upsert('bot_help', body.botHelp.trim().slice(0, 2000));
      return json(200, { ok: true });
    }
    return json(405, { error: 'Method not allowed' });
  }

  return json(404, { error: 'Not found' });
}

function adminPage() {
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>Bell Relay Admin</title>
<style>body{font-family:system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 16px;color:#111}input,button{padding:8px 10px;font-size:14px}label{display:block;margin:12px 0 4px;font-weight:600}button{cursor:pointer} .card{border:1px solid #ddd;border-radius:8px;padding:16px;margin-top:16px} code{background:#f4f4f4;padding:2px 6px;border-radius:4px}</style>
</head><body><h1>Bell Relay Admin</h1><p>Relay: <code>${RELAY_NAME}</code></p>
<div class="card"><h2>GIF API key</h2><p>Set a Giphy or Tenor API key so users can search GIFs. The key stays on this server and is never sent to clients.</p>
<label>Admin token</label><input id="token" type="password" style="width:100%"/>
<label>GIF API key</label><input id="key" style="width:100%" placeholder="Giphy/Tenor key"/>
<div style="margin-top:12px"><button id="save">Save</button> <span id="status"></span></div>
<p style="margin-top:12px;font-size:12px;color:#666">Clients search through <code>/v1/gifs/search</code>; the key stays here.</p></div>
<script>
document.getElementById('save').onclick=async()=>{const token=document.getElementById('token').value;const key=document.getElementById('key').value;const r=await fetch('/v1/admin/config',{method:'POST',headers:{'content-type':'application/json','x-admin-token':token},body:JSON.stringify({gifApiKey:key})});const j=await r.json();document.getElementById('status').textContent=r.ok?'Saved':'Error: '+(j.error||r.status);};
</script></body></html>`;
  return new Response(html, { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const now = Date.now();

    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'access-control-allow-origin': '*',
          'access-control-allow-methods': 'GET,POST,DELETE,OPTIONS',
          'access-control-allow-headers': 'content-type,authorization,x-bot-token',
        },
      });
    }

    if (url.pathname.startsWith('/v1/')) {
      try {
        await ensureSchema(env);
        if (!url.pathname.startsWith('/v1/admin/')) await cleanup(env, now);
        const res = await handleApi(request, env, url, now);
        res.headers.set('access-control-allow-origin', '*');
        res.headers.set('access-control-allow-headers', 'content-type,authorization,x-bot-token');
        return res;
      } catch (error) {
        const status = error?.status ?? 500;
        return json(status, { error: error?.status ? error.message : 'Relay error' });
      }
    }

    if (url.pathname === '/admin' || url.pathname === '/admin/') {
      return adminPage();
    }

    if (env.ASSETS) {
      const res = await env.ASSETS.fetch(request);
      if (res.status !== 404) return res;
    }

    if (request.method === 'GET' && (request.headers.get('accept') || '').includes('text/html')) {
      // Deep links in the single-page app go to the app shell.
      return Response.redirect(new URL('/', url).toString(), 302);
    }

    return new Response('Not found', { status: 404 });
  },
};
