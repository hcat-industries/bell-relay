import { createServer } from 'node:http';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import { pathToFileURL } from 'node:url';

/**
 * Bell Relay.
 *
 * A small zero-dependency server. It carries five things and never sees
 * plaintext messages:
 *   1. Accounts: username + slow salted password verifier + bearer tokens.
 *   2. An encrypted identity backup, returned only after a correct login.
 *   3. Prekey bundles (signed by the owner on the device).
 *   4. Mailboxes: opaque encrypted envelopes for offline users.
 *   5. GIF search through a private server-side API key.
 *
 * Default name: Main.bell.
 */

const DAY = 24 * 60 * 60 * 1000;
const TOKEN_TTL_MS = 30 * DAY;
const SCRYPT_KEYLEN = 32;

export const DEFAULT_CONFIG = {
  name: 'cloud.bell',
  host: '127.0.0.1',
  port: 8787,
  dataDir: null,
  maxBodyBytes: 4_000_000,
  maxQueueLength: 500,
  maxWrappedKeys: 1000,
  mailboxTtlMs: 30 * DAY,
  maxMomentTtlMs: 7 * DAY,
  maxMoments: 5000,
  gifApiKey: '',
  adminToken: process.env.BELL_RELAY_ADMIN_TOKEN ?? '',
};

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

function hashToken(token) {
  return createHash('sha256').update(token).digest('hex');
}

function makePasswordVerifier(password, salt) {
  return scryptSync(password, salt, SCRYPT_KEYLEN).toString('hex');
}

function verifyPassword(password, salt, expectedHex) {
  try {
    const actual = scryptSync(password, salt, SCRYPT_KEYLEN);
    const expected = Buffer.from(expectedHex, 'hex');
    if (actual.length !== expected.length) return false;
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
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
  if (!Array.isArray(moment.wrappedKeys) || moment.wrappedKeys.length > DEFAULT_CONFIG.maxWrappedKeys) return 'Bad wrapped keys';
  if (!isShortString(moment.signature)) return 'Moment signature is missing';
  return null;
}

async function searchGifUrls(apiKey, query) {
  const q = (query || 'happy').trim() || 'happy';
  const signal = () => AbortSignal.timeout(8000);

  // Try Giphy first.
  try {
    const res = await fetch(
      'https://api.giphy.com/v1/gifs/search?api_key=' + encodeURIComponent(apiKey) + '&q=' + encodeURIComponent(q) + '&limit=12&rating=g',
      { signal: signal() },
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

  // Then Tenor.
  try {
    const res = await fetch(
      'https://tenor.googleapis.com/v2/search?q=' + encodeURIComponent(q) + '&key=' + encodeURIComponent(apiKey) + '&limit=12',
      { signal: signal() },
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

export function createRelay(options = {}) {
  const config = { ...DEFAULT_CONFIG, ...options };
  const stateFile = config.dataDir ? join(config.dataDir, 'relay-state.json') : null;

  /** @type {{bundles: Record<string, any>, mailboxes: Record<string, Array<{id: string, at: number, envelope: any}>>, moments: Record<string, any>, accounts: Record<string, any>, tokens: Record<string, {username: string, at: number}>, gifApiKey: string, settings: Record<string, string>, invites: Array<any>, botInbox: Array<any>}} */
  const state = { bundles: {}, mailboxes: {}, moments: {}, accounts: {}, tokens: {}, gifApiKey: config.gifApiKey ?? '', settings: {}, invites: [], botInbox: [], bots: [], botUpdates: [], botMessages: [] };

  if (config.dataDir) {
    mkdirSync(config.dataDir, { recursive: true });
  }
  if (stateFile && existsSync(stateFile)) {
    try {
      const loaded = JSON.parse(readFileSync(stateFile, 'utf8'));
      Object.assign(state.bundles, loaded.bundles ?? {});
      Object.assign(state.mailboxes, loaded.mailboxes ?? {});
      Object.assign(state.moments, loaded.moments ?? {});
      Object.assign(state.accounts, loaded.accounts ?? {});
      Object.assign(state.tokens, loaded.tokens ?? {});
      if (typeof loaded.gifApiKey === 'string') state.gifApiKey = loaded.gifApiKey;
      if (isPlainObject(loaded.settings)) Object.assign(state.settings, loaded.settings);
      if (Array.isArray(loaded.invites)) state.invites = loaded.invites;
      if (Array.isArray(loaded.botInbox)) state.botInbox = loaded.botInbox;
      if (Array.isArray(loaded.bots)) state.bots = loaded.bots;
      if (Array.isArray(loaded.botUpdates)) state.botUpdates = loaded.botUpdates;
      if (Array.isArray(loaded.botMessages)) state.botMessages = loaded.botMessages;
    } catch {
      // A damaged state file starts as an empty Relay, not a crash.
    }
  }

  function persist() {
    if (!stateFile) return;
    writeFileSync(stateFile, JSON.stringify(state));
  }

  function purge(now = Date.now()) {
    let changed = false;
    for (const [userId, queue] of Object.entries(state.mailboxes)) {
      const fresh = queue.filter((item) => now - item.at < config.mailboxTtlMs);
      if (fresh.length !== queue.length) changed = true;
      if (fresh.length === 0) delete state.mailboxes[userId];
      else state.mailboxes[userId] = fresh;
    }
    for (const [id, moment] of Object.entries(state.moments)) {
      if (moment.expiresAt <= now) {
        delete state.moments[id];
        changed = true;
      }
    }
    for (const [hash, token] of Object.entries(state.tokens)) {
      if (now - token.at >= TOKEN_TTL_MS) {
        delete state.tokens[hash];
        changed = true;
      }
    }
    if (changed) persist();
  }

  function issueToken(username, now) {
    const raw = randomBytes(32).toString('base64url');
    state.tokens[hashToken(raw)] = { username, at: now };
    return raw;
  }

  function bearerToken(req) {
    const header = req.headers.authorization;
    if (typeof header !== 'string') return null;
    const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
    return match ? match[1] : null;
  }

  function authenticate(req, now) {
    const token = bearerToken(req);
    if (!token) return null;
    const entry = state.tokens[hashToken(token)];
    if (!entry || now - entry.at >= TOKEN_TTL_MS) return null;
    const account = state.accounts[entry.username];
    if (!account) return null;
    return { account, tokenHash: hashToken(token) };
  }

  function userIdTaken(userId) {
    return Object.values(state.accounts).some((account) => account.userId === userId);
  }

  function send(res, status, body) {
    const payload = body === undefined ? '' : JSON.stringify(body);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(payload),
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET,POST,DELETE,OPTIONS',
      'access-control-allow-headers': 'content-type,authorization,x-bot-token',
      'cache-control': 'no-store',
    });
    res.end(payload);
  }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      req.on('data', (chunk) => {
        size += chunk.length;
        if (size > config.maxBodyBytes) {
          reject(Object.assign(new Error('Body is too large'), { status: 413 }));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        try {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve(JSON.parse(text || 'null'));
        } catch {
          reject(Object.assign(new Error('Body is not valid JSON'), { status: 400 }));
        }
      });
      req.on('error', reject);
    });
  }

  async function handle(req, res) {
    if (req.method === 'OPTIONS') {
      send(res, 204, undefined);
      return;
    }
    const url = new URL(req.url ?? '/', 'http://relay.local');
    const parts = url.pathname.split('/').filter(Boolean);
    const now = Date.now();
    purge(now);

    const method = req.method ?? 'GET';
    const auth = authenticate(req, now);

    // GET / or /v1/info
    if (method === 'GET' && (parts.length === 0 || (parts.length === 2 && parts[0] === 'v1' && parts[1] === 'info'))) {
      send(res, 200, {
        protocol: 'talkalot/1',
        relay: config.name,
        role: 'bell-relay',
        features: ['accounts', 'user-search', 'encrypted-backup', 'bundles', 'mailboxes', 'moments', 'gif-search'],
        limits: {
          maxBodyBytes: config.maxBodyBytes,
          maxQueueLength: config.maxQueueLength,
          mailboxTtlMs: config.mailboxTtlMs,
          maxMomentTtlMs: config.maxMomentTtlMs,
        },
        time: now,
      });
      return;
    }

    // POST /v1/accounts (register)
    if (parts[0] === 'v1' && parts[1] === 'accounts' && parts.length === 2) {
      if (method !== 'POST') return send(res, 405, { error: 'Method not allowed' });
      const body = await readBody(req);
      if (!isPlainObject(body)) return send(res, 400, { error: 'Body must be an object' });
      const username = normalizeUsername(body.username);
      const password = typeof body.password === 'string' ? body.password : '';
      const userId = typeof body.userId === 'string' ? body.userId : '';
      if (!validUsername(username)) return send(res, 400, { error: 'Username must be 3-24 letters, numbers or underscores' });
      if (password.length < 4) return send(res, 400, { error: 'Password must be at least 4 characters' });
      if (!validId(userId)) return send(res, 400, { error: 'Bad user id' });
      const bundleError = validateBundle(userId, body.bundle);
      if (bundleError) return send(res, 400, { error: bundleError });
      const backupError = validateBackup(body.backup);
      if (backupError) return send(res, 400, { error: backupError });
      if (state.accounts[username]) return send(res, 409, { error: 'Username already taken' });
      if (userIdTaken(userId)) return send(res, 409, { error: 'This identity is already registered' });

      const salt = randomBytes(16).toString('hex');
      state.accounts[username] = {
        username,
        userId,
        salt,
        passwordHash: makePasswordVerifier(password, salt),
        backup: body.backup,
        recoveryKeyHash: typeof body.recoveryKeyHash === 'string' ? body.recoveryKeyHash.trim().slice(0, 128) : null,
        recoverySalt: typeof body.recoverySalt === 'string' ? body.recoverySalt.trim().slice(0, 128) : null,
        recoveryWrappedKey: typeof body.recoveryWrappedKey === 'string' ? body.recoveryWrappedKey.trim().slice(0, 4096) : null,
        createdAt: now,
        admin: Object.keys(state.accounts).length === 0 || username === 'gabz',
      };
      state.bundles[userId] = body.bundle;
      const token = issueToken(username, now);
      persist();
      return send(res, 201, { ok: true, username, userId, token, admin: state.accounts[username].admin === true });
    }

    // POST /v1/auth/login
    if (parts[0] === 'v1' && parts[1] === 'auth' && parts[2] === 'login' && parts.length === 3) {
      if (method !== 'POST') return send(res, 405, { error: 'Method not allowed' });
      const body = await readBody(req);
      if (!isPlainObject(body)) return send(res, 400, { error: 'Body must be an object' });
      const username = normalizeUsername(body.username);
      const password = typeof body.password === 'string' ? body.password : '';
      const account = state.accounts[username];
      if (!account || !verifyPassword(password, account.salt, account.passwordHash)) {
        return send(res, 401, { error: 'Wrong username or password' });
      }
      const token = issueToken(username, now);
      persist();
      return send(res, 200, {
        ok: true,
        username: account.username,
        userId: account.userId,
        token,
        backup: account.backup ?? null,
        admin: account.admin === true || account.username === 'gabz',
      });
    }

    // POST /v1/auth/recover/verify
    if (parts[0] === 'v1' && parts[1] === 'auth' && parts[2] === 'recover' && parts[3] === 'verify' && parts.length === 4) {
      if (method !== 'POST') return send(res, 405, { error: 'Method not allowed' });
      const body = await readBody(req);
      if (!isPlainObject(body)) return send(res, 400, { error: 'Body must be an object' });
      const username = normalizeUsername(body.username);
      const recoveryKey = typeof body.recoveryKey === 'string' ? body.recoveryKey.trim() : '';
      const account = state.accounts[username];
      if (!account || !account.recoveryKeyHash) return send(res, 401, { error: 'Recovery is not set up for this account' });
      const hash = createHash('sha256').update(recoveryKey).digest('hex');
      if (hash !== account.recoveryKeyHash) return send(res, 401, { error: 'Wrong recovery key' });
      return send(res, 200, {
        ok: true,
        username: account.username,
        userId: account.userId,
        backup: account.backup ?? null,
        recoveryWrappedKey: account.recoveryWrappedKey ?? null,
        recoverySalt: account.recoverySalt ?? null,
        admin: account.admin === true || account.username === 'gabz',
      });
    }

    // POST /v1/auth/recover/complete
    if (parts[0] === 'v1' && parts[1] === 'auth' && parts[2] === 'recover' && parts[3] === 'complete' && parts.length === 4) {
      if (method !== 'POST') return send(res, 405, { error: 'Method not allowed' });
      const body = await readBody(req);
      if (!isPlainObject(body)) return send(res, 400, { error: 'Body must be an object' });
      const username = normalizeUsername(body.username);
      const recoveryKey = typeof body.recoveryKey === 'string' ? body.recoveryKey.trim() : '';
      const password = typeof body.password === 'string' ? body.password : '';
      const account = state.accounts[username];
      if (!account || !account.recoveryKeyHash) return send(res, 401, { error: 'Recovery is not set up for this account' });
      const hash = createHash('sha256').update(recoveryKey).digest('hex');
      if (hash !== account.recoveryKeyHash) return send(res, 401, { error: 'Wrong recovery key' });
      if (password.length < 4) return send(res, 400, { error: 'Password must be at least 4 characters' });
      const backupError = validateBackup(body.backup);
      if (backupError) return send(res, 400, { error: backupError });
      const salt = randomBytes(16).toString('hex');
      account.salt = salt;
      account.passwordHash = makePasswordVerifier(password, salt);
      account.backup = body.backup;
      const token = issueToken(username, now);
      persist();
      return send(res, 200, { ok: true, username: account.username, userId: account.userId, token, admin: account.admin === true || account.username === 'gabz' });
    }

    // POST /v1/auth/logout
    if (parts[0] === 'v1' && parts[1] === 'auth' && parts[2] === 'logout' && parts.length === 3) {
      if (method !== 'POST') return send(res, 405, { error: 'Method not allowed' });
      if (!auth) return send(res, 401, { error: 'Sign in first' });
      delete state.tokens[auth.tokenHash];
      persist();
      return send(res, 200, { ok: true });
    }

    // /v1/account/backup (GET and POST)
    if (parts[0] === 'v1' && parts[1] === 'account' && parts[2] === 'backup' && parts.length === 3) {
      if (!auth) return send(res, 401, { error: 'Sign in first' });
      if (method === 'GET') {
        return send(res, 200, { backup: auth.account.backup ?? null });
      }
      if (method === 'POST') {
        const body = await readBody(req);
        if (!isPlainObject(body)) return send(res, 400, { error: 'Body must be an object' });
        const error = validateBackup(body.backup);
        if (error) return send(res, 400, { error });
        auth.account.backup = body.backup;
        persist();
        return send(res, 200, { ok: true });
      }
      return send(res, 405, { error: 'Method not allowed' });
    }

    // GET /v1/users?search= (public directory on this Relay)
    if (parts[0] === 'v1' && parts[1] === 'users' && parts.length === 2) {
      if (method !== 'GET') return send(res, 405, { error: 'Method not allowed' });
      const search = (url.searchParams.get('search') ?? '').trim().toLowerCase();
      const limit = Math.min(Number(url.searchParams.get('limit') ?? 20) || 20, 50);
      const users = Object.values(state.accounts)
        .filter((account) => !search || account.username.toLowerCase().includes(search))
        .sort((a, b) => a.username.localeCompare(b.username))
        .slice(0, limit)
        .map((account) => ({ username: account.username, userId: account.userId }));
      return send(res, 200, { users });
    }

    // /v1/users/:userId/bundle
    if (parts[0] === 'v1' && parts[1] === 'users' && parts[3] === 'bundle' && parts.length === 4) {
      if (!auth) return send(res, 401, { error: 'Sign in first' });
      const userId = decodeURIComponent(parts[2]);
      if (method === 'POST') {
        if (auth.account.userId !== userId) return send(res, 403, { error: 'You can only publish your own bundle' });
        const bundle = await readBody(req);
        const error = validateBundle(userId, bundle);
        if (error) return send(res, 400, { error });
        state.bundles[userId] = bundle;
        persist();
        return send(res, 201, { ok: true, userId });
      }
      if (method === 'GET') {
        const stored = state.bundles[userId];
        if (!stored) return send(res, 404, { error: 'No bundle for this user' });
        const copy = structuredClone(stored);
        const peek = url.searchParams.get('consume') === '0';
        if (peek) {
          // Look at the public keys without using up a one-time prekey.
          delete copy.oneTimePreKey;
          return send(res, 200, copy);
        }
        if (copy.oneTimePreKey) {
          // Hand out this one-time prekey once, then remove it from the bundle.
          delete stored.oneTimePreKey;
          persist();
        }
        return send(res, 200, copy);
      }
      return send(res, 405, { error: 'Method not allowed' });
    }

    // /v1/mailboxes/:userId[/:envelopeId]
    if (parts[0] === 'v1' && parts[1] === 'mailboxes' && parts.length >= 3 && parts.length <= 4) {
      if (!auth) return send(res, 401, { error: 'Sign in first' });
      const userId = decodeURIComponent(parts[2]);
      if (!validId(userId)) return send(res, 400, { error: 'Bad user id' });
      const queue = state.mailboxes[userId] ?? [];
      if (method === 'POST' && parts.length === 3) {
        const envelope = await readBody(req);
        if (!isPlainObject(envelope) || !isShortString(envelope.type)) {
          return send(res, 400, { error: 'Envelope must be a JSON object with a type' });
        }
        if (queue.length >= config.maxQueueLength) {
          return send(res, 429, { error: 'Mailbox is full' });
        }
        const item = { id: randomUUID(), at: now, envelope };
        queue.push(item);
        state.mailboxes[userId] = queue;
        persist();
        return send(res, 202, { id: item.id, queued: queue.length });
      }
      if (method === 'GET' && parts.length === 3) {
        if (auth.account.userId !== userId) return send(res, 403, { error: 'This is not your mailbox' });
        return send(res, 200, { envelopes: queue });
      }
      if (method === 'DELETE' && parts.length === 4) {
        if (auth.account.userId !== userId) return send(res, 403, { error: 'This is not your mailbox' });
        const index = queue.findIndex((item) => item.id === parts[3]);
        if (index === -1) return send(res, 404, { error: 'Envelope not found' });
        queue.splice(index, 1);
        if (queue.length === 0) delete state.mailboxes[userId];
        else state.mailboxes[userId] = queue;
        persist();
        return send(res, 200, { ok: true });
      }
      return send(res, 405, { error: 'Method not allowed' });
    }

    // /v1/moments and /v1/moments/:id
    if (parts[0] === 'v1' && parts[1] === 'moments' && parts.length <= 3) {
      if (method === 'POST' && parts.length === 2) {
        const moment = await readBody(req);
        const error = validateMoment(moment, now, config.maxMomentTtlMs);
        if (error) return send(res, 400, { error });
        if (state.moments[moment.id]) return send(res, 409, { error: 'Moment id already exists' });
        if (Object.keys(state.moments).length >= config.maxMoments) {
          const oldest = Object.entries(state.moments).sort((a, b) => a[1].expiresAt - b[1].expiresAt)[0];
          if (oldest) delete state.moments[oldest[0]];
        }
        state.moments[moment.id] = moment;
        persist();
        return send(res, 201, { ok: true, id: moment.id });
      }
      if (method === 'GET' && parts.length === 3) {
        const moment = state.moments[parts[2]];
        if (!moment) return send(res, 404, { error: 'Moment not found' });
        return send(res, 200, moment);
      }
      if (method === 'GET' && parts.length === 2) {
        const author = url.searchParams.get('author');
        const limit = Math.min(Number(url.searchParams.get('limit') ?? 50) || 50, 200);
        const moments = Object.values(state.moments)
          .filter((moment) => !author || moment.authorUserId === author)
          .sort((a, b) => b.createdAt - a.createdAt)
          .slice(0, limit);
        return send(res, 200, { moments });
      }
      if (method === 'DELETE') {
        return send(res, 403, { error: 'Moments expire on their own' });
      }
      return send(res, 405, { error: 'Method not allowed' });
    }

    // GET /v1/gifs/search?q= (the API key stays on the server)
    if (parts[0] === 'v1' && parts[1] === 'gifs' && parts[2] === 'search' && parts.length === 3) {
      if (method !== 'GET') return send(res, 405, { error: 'Method not allowed' });
      if (!state.gifApiKey) {
        return send(res, 503, { error: 'GIF search is not set up on this server', enabled: false });
      }
      const query = url.searchParams.get('q') ?? '';
      const urls = await searchGifUrls(state.gifApiKey, query);
      return send(res, 200, { urls, enabled: true });
    }

    // Public settings (bot profile and branding)
    if (parts[0] === 'v1' && parts[1] === 'settings' && parts[2] === 'public' && parts.length === 3) {
      const bot = {
        username: state.settings.bot_username || 'gabz',
        name: state.settings.bot_name || 'Bell Bot',
        avatar: state.settings.bot_avatar || '',
        welcome: state.settings.bot_welcome || 'Welcome to Bell',
        help: state.settings.bot_help || 'Bell help: Open Chats to talk to a contact. Send invites from Contacts.',
      };
      return send(res, 200, {
        logo: state.settings.logo || '',
        background: state.settings.background || '',
        theme: state.settings.theme || '',
        gifEnabled: Boolean(state.gifApiKey),
        aiEnabled: Boolean(state.settings.ai_api_key),
        aiProvider: state.settings.ai_provider || '',
        botUsername: bot.username,
        botName: bot.name,
        botAvatar: bot.avatar,
        botWelcome: bot.welcome,
        botHelp: bot.help,
      });
    }

    // /v1/invites
    if (parts[0] === 'v1' && parts[1] === 'invites' && parts.length >= 2 && parts.length <= 4) {
      if (!auth) return send(res, 401, { error: 'Sign in first' });
      const me = auth.account.username;
      if (method === 'POST' && parts.length === 2) {
        const body = await readBody(req);
        if (!isPlainObject(body)) return send(res, 400, { error: 'Body must be an object' });
        const to = normalizeUsername(body.to);
        const kind = body.kind === 'space' ? 'space' : 'contact';
        if (!validUsername(to)) return send(res, 400, { error: 'Enter a valid username' });
        if (to === me) return send(res, 400, { error: 'That is you' });
        if (!state.accounts[to]) return send(res, 404, { error: 'No such user' });
        const nickname = typeof body.nickname === 'string' ? body.nickname.trim().slice(0, 40) : '';
        const space =
          kind === 'space' && isPlainObject(body.space)
            ? { name: String(body.space.name || 'Space').slice(0, 80), code: String(body.space.code || '').slice(0, 32), description: String(body.space.description || '').slice(0, 200) }
            : undefined;
        const duplicate = state.invites.find((i) => i.to === to && i.fromUsername === me && i.kind === kind && i.status === 'pending' && (i.space?.code ?? '') === (space?.code ?? ''));
        if (duplicate) return send(res, 409, { error: 'Invite already sent' });
        const invite = { id: randomUUID(), to, fromUsername: me, fromUserId: auth.account.userId, kind, nickname: nickname || undefined, space, at: now, status: 'pending' };
        state.invites.push(invite);
        persist();
        return send(res, 201, { ok: true, invite });
      }
      if (method === 'GET' && parts.length === 2) {
        const invites = state.invites.filter((i) => i.to === me && i.status === 'pending');
        return send(res, 200, { invites });
      }
      if (method === 'POST' && parts.length === 4 && (parts[3] === 'accept' || parts[3] === 'decline')) {
        const invite = state.invites.find((i) => i.id === parts[2]);
        if (!invite) return send(res, 404, { error: 'Invite not found' });
        if (invite.to !== me) return send(res, 403, { error: 'This invite is not for you' });
        if (invite.status !== 'pending') return send(res, 409, { error: 'Invite already handled' });
        invite.status = parts[3] === 'accept' ? 'accepted' : 'declined';
        persist();
        return send(res, 200, { ok: true, status: invite.status, invite });
      }
      return send(res, 405, { error: 'Method not allowed' });
    }

    // GET /v1/bots (public list)
    if (parts[0] === 'v1' && parts[1] === 'bots' && parts.length === 2) {
      if (method !== 'GET') return send(res, 405, { error: 'Method not allowed' });
      const official = {
        id: 'official',
        username: state.settings.bot_username || 'gabz',
        name: state.settings.bot_name || 'Bell Bot',
        avatar: state.settings.bot_avatar || '',
        welcome: state.settings.bot_welcome || 'Welcome to Bell',
        help: state.settings.bot_help || '',
        official: true,
      };
      const custom = state.bots.map((b) => ({ id: b.id, username: b.username, name: b.name, avatar: b.avatar, welcome: b.welcome, help: b.help, official: false }));
      return send(res, 200, { bots: [official, ...custom] });
    }

    // POST /v1/bot/reply (custom bot sends a private message to a user)
    if (parts[0] === 'v1' && parts[1] === 'bot' && parts[2] === 'reply' && parts.length === 3) {
      if (method !== 'POST') return send(res, 405, { error: 'Method not allowed' });
      const token = req.headers['x-bot-token'];
      const bot = typeof token === 'string' ? state.bots.find((b) => b.tokenHash === hashToken(token)) : null;
      if (!bot) return send(res, 401, { error: 'Bad bot token' });
      const body = await readBody(req);
      if (!isPlainObject(body)) return send(res, 400, { error: 'Body must be an object' });
      const to = normalizeUsername(body.to);
      const text = typeof body.text === 'string' ? body.text.trim().slice(0, 2000) : '';
      if (!validUsername(to)) return send(res, 400, { error: 'Bad target username' });
      if (!text) return send(res, 400, { error: 'Message text is required' });
      if (!state.accounts[to]) return send(res, 404, { error: 'No such user' });
      const item = { id: randomUUID(), toUsername: to, botUsername: bot.username, text, at: now };
      state.botMessages.unshift(item);
      persist();
      return send(res, 201, { ok: true, id: item.id });
    }

    // GET /v1/bot/messages (messages that bots sent to the signed-in user)
    if (parts[0] === 'v1' && parts[1] === 'bot' && parts[2] === 'messages' && parts.length === 3) {
      if (method !== 'GET') return send(res, 405, { error: 'Method not allowed' });
      if (!auth) return send(res, 401, { error: 'Sign in first' });
      const me = auth.account.username;
      const messages = state.botMessages
        .filter((m) => m.toUsername === me)
        .slice(0, 50)
        .map((m) => ({ id: m.id, botUsername: m.botUsername, text: m.text, at: m.at }));
      return send(res, 200, { messages });
    }

    // GET /v1/bot/updates
    if (parts[0] === 'v1' && parts[1] === 'bot' && parts[2] === 'updates' && parts.length === 3) {
      if (method !== 'GET') return send(res, 405, { error: 'Method not allowed' });
      if (!auth) return send(res, 401, { error: 'Sign in first' });
      return send(res, 200, { updates: state.botUpdates.slice(0, 50) });
    }

    // /v1/admin/bots
    if (parts[0] === 'v1' && parts[1] === 'admin' && parts[2] === 'bots' && parts.length <= 4) {
      const isAdminUser = Boolean(auth && (auth.account.username === 'gabz' || auth.account.admin));
      if (!isAdminUser) return send(res, 401, { error: 'Admin token required' });
      const official = {
        id: 'official',
        username: state.settings.bot_username || 'gabz',
        name: state.settings.bot_name || 'Bell Bot',
        avatar: state.settings.bot_avatar || '',
        welcome: state.settings.bot_welcome || 'Welcome to Bell',
        help: state.settings.bot_help || '',
        webhookUrl: '',
        official: true,
      };
      if (method === 'GET' && parts.length === 3) {
        return send(res, 200, { bots: [official, ...state.bots.map((b) => ({ ...b, official: false }))] });
      }
      if (method === 'POST' && parts.length === 3) {
        const body = await readBody(req);
        if (!isPlainObject(body)) return send(res, 400, { error: 'Body must be an object' });
        const username = normalizeUsername(body.username);
        if (!validUsername(username)) return send(res, 400, { error: 'Bot username must be 3-24 letters, numbers or underscores' });
        if (username === official.username) return send(res, 409, { error: 'That username is used by the official bot' });
        if (state.bots.some((b) => b.username === username)) return send(res, 409, { error: 'A bot with that username already exists' });
        if (state.accounts[username]) return send(res, 409, { error: 'That username belongs to an account' });
        const webhookUrl = typeof body.webhookUrl === 'string' ? body.webhookUrl.trim().slice(0, 500) : '';
        if (webhookUrl && !/^https?:\/\//i.test(webhookUrl)) return send(res, 400, { error: 'Webhook URL must start with http:// or https://' });
        const token = randomBytes(24).toString('base64url');
        const bot = {
          id: randomUUID(),
          username,
          name: typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 40) : username,
          avatar: typeof body.avatar === 'string' ? body.avatar : '',
          welcome: typeof body.welcome === 'string' ? body.welcome.trim().slice(0, 200) : '',
          help: typeof body.help === 'string' ? body.help.trim().slice(0, 2000) : '',
          webhookUrl,
          tokenHash: hashToken(token),
          ownerUsername: auth.account.username,
          createdAt: now,
        };
        state.bots.push(bot);
        persist();
        return send(res, 201, { ok: true, id: bot.id, username, token });
      }
      if (method === 'DELETE' && parts.length === 4) {
        const before = state.bots.length;
        state.bots = state.bots.filter((b) => b.id !== parts[3]);
        if (state.bots.length === before) return send(res, 404, { error: 'Bot not found' });
        persist();
        return send(res, 200, { ok: true });
      }
      return send(res, 405, { error: 'Method not allowed' });
    }

    // /v1/admin/bot/updates
    if (parts[0] === 'v1' && parts[1] === 'admin' && parts[2] === 'bot' && parts[3] === 'updates' && parts.length <= 5) {
      const isAdminUser = Boolean(auth && (auth.account.username === 'gabz' || auth.account.admin));
      if (!isAdminUser) return send(res, 401, { error: 'Admin token required' });
      if (method === 'GET' && parts.length === 4) return send(res, 200, { updates: state.botUpdates });
      if (method === 'POST' && parts.length === 4) {
        const body = await readBody(req);
        const text = typeof body?.text === 'string' ? body.text.trim().slice(0, 2000) : '';
        if (!text) return send(res, 400, { error: 'Update text is required' });
        const botUsername = normalizeUsername(body.botUsername) || state.settings.bot_username || 'gabz';
        if (botUsername !== (state.settings.bot_username || 'gabz') && !state.bots.some((b) => b.username === botUsername)) {
          return send(res, 404, { error: 'Bot not found' });
        }
        const update = { id: randomUUID(), botUsername, text, at: now };
        state.botUpdates.unshift(update);
        persist();
        return send(res, 201, { ok: true, id: update.id });
      }
      if (method === 'DELETE' && parts.length === 5) {
        state.botUpdates = state.botUpdates.filter((u) => u.id !== parts[4]);
        persist();
        return send(res, 200, { ok: true });
      }
      return send(res, 405, { error: 'Method not allowed' });
    }

    // POST /v1/bot/inbox
    if (parts[0] === 'v1' && parts[1] === 'bot' && parts[2] === 'inbox' && parts.length === 3) {
      if (method !== 'POST') return send(res, 405, { error: 'Method not allowed' });
      if (!auth) return send(res, 401, { error: 'Sign in first' });
      const body = await readBody(req);
      const text = typeof body?.text === 'string' ? body.text.trim().slice(0, 2000) : '';
      if (!text) return send(res, 400, { error: 'Message text is required' });
      const officialUsername = state.settings.bot_username || 'gabz';
      const to = normalizeUsername(body?.to) || officialUsername;
      const custom = state.bots.find((b) => b.username === to);
      if (to !== officialUsername && !custom) return send(res, 404, { error: 'Bot not found' });
      const item = { id: randomUUID(), fromUsername: auth.account.username, fromUserId: auth.account.userId, toUsername: to, text, at: now, read: false };
      state.botInbox.unshift(item);
      persist();
      if (custom && custom.webhookUrl) {
        try {
          await fetch(custom.webhookUrl, {
            method: 'POST',
            headers: { 'content-type': 'application/json', 'x-bell-event': 'bot.message' },
            body: JSON.stringify({ event: 'bot.message', bot: to, from: auth.account.username, text, at: now }),
            signal: AbortSignal.timeout(4000),
          });
        } catch {
          // The webhook is best effort.
        }
      }
      return send(res, 201, { ok: true, id: item.id });
    }

    // /v1/admin/bot/inbox
    if (parts[0] === 'v1' && parts[1] === 'admin' && parts[2] === 'bot' && parts[3] === 'inbox' && parts.length <= 5) {
      const isAdminUser = Boolean(auth && (auth.account.username === 'gabz' || auth.account.admin));
      if (!isAdminUser) return send(res, 401, { error: 'Admin token required' });
      if (method === 'GET' && parts.length === 4) return send(res, 200, { items: state.botInbox });
      if (method === 'POST' && parts.length === 5 && parts[4] === 'read') {
        state.botInbox.forEach((i) => (i.read = true));
        persist();
        return send(res, 200, { ok: true });
      }
      if (method === 'DELETE' && parts.length === 5) {
        state.botInbox = state.botInbox.filter((i) => i.id !== parts[4]);
        persist();
        return send(res, 200, { ok: true });
      }
      if (method === 'DELETE' && parts.length === 4) {
        state.botInbox = [];
        persist();
        return send(res, 200, { ok: true });
      }
      return send(res, 405, { error: 'Method not allowed' });
    }

    // /v1/admin/settings (admin only)
    if (parts[0] === 'v1' && parts[1] === 'admin' && parts[2] === 'settings' && parts.length === 3) {
      const isAdminUser = Boolean(auth && (auth.account.username === 'gabz' || auth.account.admin));
      if (!isAdminUser) return send(res, 401, { error: 'Admin token required' });
      if (method === 'GET') {
        const botUsername = state.settings.bot_username || 'gabz';
        return send(res, 200, {
          logo: state.settings.logo || '',
          background: state.settings.background || '',
          theme: state.settings.theme || '',
          aiProvider: state.settings.ai_provider || '',
          aiApiKeySet: Boolean(state.settings.ai_api_key),
          gifEnabled: Boolean(state.gifApiKey),
          botUsername,
          botName: state.settings.bot_name || 'Bell Bot',
          botAvatar: state.settings.bot_avatar || '',
          botWelcome: state.settings.bot_welcome || 'Welcome to Bell',
          botHelp: state.settings.bot_help || '',
        });
      }
      if (method === 'POST') {
        const body = await readBody(req);
        if (!isPlainObject(body)) return send(res, 400, { error: 'Body must be an object' });
        if (typeof body.logo === 'string') state.settings.logo = body.logo;
        if (typeof body.background === 'string') state.settings.background = body.background;
        if (typeof body.theme === 'string') state.settings.theme = body.theme;
        if (typeof body.aiProvider === 'string') state.settings.ai_provider = body.aiProvider;
        if (typeof body.aiApiKey === 'string' && body.aiApiKey.trim()) state.settings.ai_api_key = body.aiApiKey.trim();
        if (typeof body.gifApiKey === 'string' && body.gifApiKey.trim()) state.gifApiKey = body.gifApiKey.trim();
        if (typeof body.botUsername === 'string') {
          const botUsername = normalizeUsername(body.botUsername);
          if (!validUsername(botUsername)) return send(res, 400, { error: 'Bot username must be 3-24 letters, numbers or underscores' });
          state.settings.bot_username = botUsername;
        }
        if (typeof body.botName === 'string') state.settings.bot_name = body.botName.trim().slice(0, 40);
        if (typeof body.botAvatar === 'string') state.settings.bot_avatar = body.botAvatar;
        if (typeof body.botWelcome === 'string') state.settings.bot_welcome = body.botWelcome.trim().slice(0, 200);
        if (typeof body.botHelp === 'string') state.settings.bot_help = body.botHelp.trim().slice(0, 2000);
        persist();
        return send(res, 200, { ok: true });
      }
      return send(res, 405, { error: 'Method not allowed' });
    }

    // Public config (no secrets)
    if (parts[0] === 'v1' && parts[1] === 'config' && parts.length === 2) {
      if (method === 'GET') {
        return send(res, 200, { relay: config.name, gifEnabled: Boolean(state.gifApiKey) });
      }
      return send(res, 405, { error: 'Method not allowed' });
    }

    // Admin config (protected)
    if (parts[0] === 'v1' && parts[1] === 'admin' && parts[2] === 'config' && parts.length === 3) {
      const token = req.headers['x-admin-token'];
      if (!config.adminToken || token !== config.adminToken) {
        return send(res, 401, { error: 'Admin token required' });
      }
      if (method === 'GET') {
        return send(res, 200, { relay: config.name, gifEnabled: Boolean(state.gifApiKey), adminTokenSet: Boolean(config.adminToken) });
      }
      if (method === 'POST') {
        const body = await readBody(req);
        if (!isPlainObject(body)) return send(res, 400, { error: 'Body must be an object' });
        if (typeof body.gifApiKey === 'string') state.gifApiKey = body.gifApiKey.trim();
        persist();
        return send(res, 200, { ok: true, gifEnabled: Boolean(state.gifApiKey) });
      }
      return send(res, 405, { error: 'Method not allowed' });
    }

    // Admin dashboard (HTML)
    if (method === 'GET' && (parts.length === 1 && parts[0] === 'admin')) {
      const html = `<!doctype html><html><head><meta charset="utf-8"><title>Bell Relay Admin</title>
<style>body{font-family:system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 16px;color:#111}input,button{padding:8px 10px;font-size:14px}label{display:block;margin:12px 0 4px;font-weight:600}button{cursor:pointer} .card{border:1px solid #ddd;border-radius:8px;padding:16px;margin-top:16px} code{background:#f4f4f4;padding:2px 6px;border-radius:4px}</style>
</head><body><h1>Bell Relay Admin</h1><p>Relay: <code>${config.name}</code></p>
<div class="card"><h2>GIF API key</h2><p>Set a Giphy or Tenor API key so users can search GIFs. The key stays on this server and is never sent to clients.</p>
<label>Admin token</label><input id="token" type="password" style="width:100%"/>
<label>GIF API key</label><input id="key" style="width:100%" placeholder="Giphy/Tenor key"/>
<div style="margin-top:12px"><button id="save">Save</button> <span id="status"></span></div>
<p style="margin-top:12px;font-size:12px;color:#666">Clients search through <code>/v1/gifs/search</code>; the key stays here.</p></div>
<script>
document.getElementById('save').onclick=async()=>{const token=document.getElementById('token').value;const key=document.getElementById('key').value;const r=await fetch('/v1/admin/config',{method:'POST',headers:{'content-type':'application/json','x-admin-token':token},body:JSON.stringify({gifApiKey:key})});const j=await r.json();document.getElementById('status').textContent=r.ok?'Saved':'Error: '+(j.error||r.status);};
</script></body></html>`;
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      res.end(html);
      return;
    }

    send(res, 404, { error: 'Not found' });
  }

  const server = createServer((req, res) => {
    handle(req, res).catch((error) => {
      const status = error?.status ?? 500;
      if (!res.headersSent) send(res, status, { error: error?.status ? error.message : 'Relay error' });
      else res.end();
    });
  });

  return { server, state, config, persist, purge };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const relay = createRelay({
    name: process.env.BELL_RELAY_NAME ?? 'Main.bell',
    host: process.env.BELL_RELAY_HOST ?? '127.0.0.1',
    port: Number(process.env.BELL_RELAY_PORT ?? 8787),
    dataDir: process.env.BELL_RELAY_DATA_DIR ?? './data',
  });
  relay.server.listen(relay.config.port, relay.config.host, () => {
    console.log(`Bell Relay "${relay.config.name}" is up at http://${relay.config.host}:${relay.config.port}`);
  });
}
