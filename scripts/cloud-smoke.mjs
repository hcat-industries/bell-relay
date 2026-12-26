const base = process.argv[2] ?? 'http://127.0.0.1:8788';

function assert(cond, msg) {
  if (!cond) throw new Error('FAIL: ' + msg);
  console.log('ok - ' + msg);
}

async function post(path, body, token) {
  return fetch(base + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: 'Bearer ' + token } : {}) },
    body: JSON.stringify(body),
  });
}

const bundle = (userId) => ({
  userId,
  signingKey: 'c2lnbmluZw',
  dhKey: 'ZGhrZXk',
  signedPreKey: { id: 1, pub: 'c3Br', signature: 'c2ln' },
  oneTimePreKey: { id: 100, pub: 'b3Br' },
  signature: 'YnVuZGxlLXNpZw',
});
const backup = { v: 1, kdf: 'PBKDF2-SHA256', iterations: 100000, salt: 'c2FsdA', nonce: 'bm9uY2U', ciphertext: 'c2VhbGVk' };

// App shell
const home = await fetch(base + '/');
const homeText = await home.text();
assert(home.status === 200 && homeText.includes('<div id="root">'), 'app shell is served');
const spa = await fetch(base + '/some/client/route', { headers: { accept: 'text/html' } });
assert(spa.status === 200 && (await spa.text()).includes('<div id="root">'), 'SPA route falls back to index.html');

// Info and config
const info = await (await fetch(base + '/v1/info')).json();
assert(info.relay === 'cloud.bell' && info.features.includes('accounts'), 'relay info is cloud.bell');
const cfg = await (await fetch(base + '/v1/config')).json();
assert(cfg.relay === 'cloud.bell' && cfg.gifEnabled === false && !('gifApiKey' in cfg), 'config hides GIF key');
assert((await fetch(base + '/v1/gifs/search?q=cat')).status === 503, 'GIF search is off without a key');
assert((await fetch(base + '/admin')).status === 200, 'admin page loads');

// Accounts (unique per run, so the script can run again on the same local DB)
const tag = Date.now().toString(36).slice(-5);
const aliceName = 'ali' + tag;
const bobName = 'bob' + tag;
const aliceId = 'userA' + tag;
const bobId = 'userB' + tag;

const reg = await post('/v1/accounts', { username: 'Ali' + tag, password: 'secret1', userId: aliceId, bundle: bundle(aliceId), backup });
const alice = await reg.json();
assert(reg.status === 201, 'register alice');
assert(typeof alice.token === 'string' && alice.username === aliceName, 'register returns token');
assert((await post('/v1/accounts', { username: aliceName, password: 'secret1', userId: 'userC' + tag, bundle: bundle('userC' + tag), backup })).status === 409, 'duplicate username rejected');
const bobReg = await post('/v1/accounts', { username: 'Bob' + tag, password: 'secret2', userId: bobId, bundle: bundle(bobId), backup: { ...backup, ciphertext: 'Ym9i' } });
const bob = await bobReg.json();
assert(bobReg.status === 201, 'register bob');

// Login + backup
assert((await post('/v1/auth/login', { username: aliceName, password: 'nope' })).status === 401, 'wrong password rejected');
const login = await post('/v1/auth/login', { username: aliceName, password: 'secret1' });
const loginData = await login.json();
assert(login.status === 200 && loginData.backup.ciphertext === 'c2VhbGVk' && loginData.userId === aliceId, 'login returns backup');

// Backup update
const upd = await post('/v1/account/backup', { backup: { ...backup, ciphertext: 'bmV3' } }, alice.token);
assert(upd.status === 200, 'backup update ok');
const gotBackup = await (await fetch(base + '/v1/account/backup', { headers: { authorization: 'Bearer ' + alice.token } })).json();
assert(gotBackup.backup.ciphertext === 'bmV3', 'backup read back');
assert((await fetch(base + '/v1/account/backup')).status === 401, 'backup needs auth');

// Search
const users = await (await fetch(base + '/v1/users?search=' + bobName)).json();
assert(users.users.length === 1 && users.users[0].username === bobName && users.users[0].userId === bobId, 'username search works');

// Bundles
assert((await fetch(base + '/v1/users/' + aliceId + '/bundle')).status === 401, 'bundle needs auth');
const peek = await (await fetch(base + '/v1/users/' + aliceId + '/bundle?consume=0', { headers: { authorization: 'Bearer ' + bob.token } })).json();
assert(peek.dhKey === 'ZGhrZXk' && peek.oneTimePreKey === undefined, 'peek hides one-time prekey');
const first = await (await fetch(base + '/v1/users/' + aliceId + '/bundle', { headers: { authorization: 'Bearer ' + bob.token } })).json();
assert(first.oneTimePreKey && first.oneTimePreKey.id === 100, 'first bundle has one-time prekey');
const second = await (await fetch(base + '/v1/users/' + aliceId + '/bundle', { headers: { authorization: 'Bearer ' + bob.token } })).json();
assert(second.oneTimePreKey === undefined, 'one-time prekey is single use');
assert((await post('/v1/users/' + aliceId + '/bundle', bundle(aliceId), bob.token)).status === 403, 'cannot publish another user bundle');
assert((await post('/v1/users/' + aliceId + '/bundle', bundle(aliceId), alice.token)).status === 201, 'owner can republish bundle');

// Mailbox
const envelope = { type: 'bell/msg', from: bobId, fromUsername: bobName, envelope: { type: 'talkalot/1:msg', header: { dh: 'x', pn: 0, n: 0 }, ciphertext: 'c2VhbGVk' } };
assert((await post('/v1/mailboxes/' + aliceId, envelope)).status === 401, 'mailbox post needs auth');
const sent = await post('/v1/mailboxes/' + aliceId, envelope, bob.token);
assert(sent.status === 202, 'send to mailbox');
const sentId = (await sent.json()).id;
assert((await fetch(base + '/v1/mailboxes/' + aliceId, { headers: { authorization: 'Bearer ' + bob.token } })).status === 403, 'other user cannot read mailbox');
const list = await (await fetch(base + '/v1/mailboxes/' + aliceId, { headers: { authorization: 'Bearer ' + alice.token } })).json();
assert(list.envelopes.length === 1 && list.envelopes[0].envelope.fromUsername === bobName, 'owner reads mailbox');
const del = await fetch(base + '/v1/mailboxes/' + aliceId + '/' + sentId, { method: 'DELETE', headers: { authorization: 'Bearer ' + alice.token } });
assert(del.status === 200, 'delete envelope');
const empty = await (await fetch(base + '/v1/mailboxes/' + aliceId, { headers: { authorization: 'Bearer ' + alice.token } })).json();
assert(empty.envelopes.length === 0, 'mailbox empty after delete');

// Moments + logout
const now = Date.now();
const moment = { v: 1, id: 'moment-' + tag, authorUserId: aliceId, authorSigningKey: 'c2ln', authorDhKey: 'ZGg', audience: 'everyone', createdAt: now, expiresAt: now + 60000, ciphertext: 'c2VhbGVk', nonce: 'bm9uY2U', wrappedKeys: [], signature: 'c2ln' };
assert((await post('/v1/moments', moment)).status === 201, 'post moment');
assert((await (await fetch(base + '/v1/moments/moment-' + tag)).json()).id === 'moment-' + tag, 'get moment');
assert((await post('/v1/auth/logout', {}, alice.token)).status === 200, 'logout');
assert((await fetch(base + '/v1/account/backup', { headers: { authorization: 'Bearer ' + alice.token } })).status === 401, 'token revoked after logout');

console.log('ALL OK');
