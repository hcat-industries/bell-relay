import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRelay } from '../src/server.mjs';

async function startRelay(options = {}) {
  const relay = createRelay(options);
  await new Promise((resolve) => relay.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${relay.server.address().port}`;
  return { relay, base };
}

async function stopRelay(relay) {
  await new Promise((resolve) => relay.server.close(resolve));
}

function makeBundle(userId) {
  return {
    userId,
    signingKey: 'c2lnbmluZw',
    dhKey: 'ZGhrZXk',
    signedPreKey: { id: 1, pub: 'c3Br', signature: 'c2ln' },
    oneTimePreKey: { id: 100, pub: 'b3Br' },
    signature: 'YnVuZGxlLXNpZw',
  };
}

function makeBackup(ciphertext = 'c2VhbGVk') {
  return { v: 1, kdf: 'PBKDF2-SHA256', iterations: 100000, salt: 'c2FsdA', nonce: 'bm9uY2U', ciphertext };
}

async function postJson(base, path, body, token) {
  return fetch(base + path, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: 'Bearer ' + token } : {}),
    },
    body: JSON.stringify(body),
  });
}

describe('Bell Relay', () => {
  let base;
  let relay;
  let aliceToken;
  let bobToken;
  let aliceId = 'userAAAA';
  let bobId = 'userBBBB';

  before(async () => {
    ({ base, relay } = await startRelay({ name: 'cloud.bell' }));
  });
  after(async () => {
    await stopRelay(relay);
  });

  it('announces itself as cloud.bell without secrets', async () => {
    const res = await fetch(base + '/');
    assert.equal(res.status, 200);
    const info = await res.json();
    assert.equal(info.relay, 'cloud.bell');
    assert.equal(info.protocol, 'talkalot/1');
    assert.ok(info.features.includes('bundles'));
    assert.ok(info.features.includes('mailboxes'));
    assert.ok(info.features.includes('accounts'));
    assert.ok(info.features.includes('gif-search'));
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
  });

  it('registers an account with a salted scrypt verifier and bearer token', async () => {
    const res = await postJson(base, '/v1/accounts', {
      username: 'Alice',
      password: 'secret1',
      userId: aliceId,
      bundle: makeBundle(aliceId),
      backup: makeBackup(),
    });
    assert.equal(res.status, 201);
    const data = await res.json();
    assert.equal(data.username, 'alice');
    assert.equal(data.userId, aliceId);
    assert.ok(data.token);
    aliceToken = data.token;

    const account = relay.state.accounts.alice;
    assert.ok(account.salt);
    assert.notEqual(account.passwordHash, 'secret1');
    assert.equal(account.passwordHash.length, 64);
    assert.ok(!JSON.stringify(relay.state).includes('"secret1"'));

    const dup = await postJson(base, '/v1/accounts', {
      username: 'alice',
      password: 'secret1',
      userId: 'userCCCC',
      bundle: makeBundle('userCCCC'),
      backup: makeBackup(),
    });
    assert.equal(dup.status, 409);

    const bob = await postJson(base, '/v1/accounts', {
      username: 'bob',
      password: 'secret2',
      userId: bobId,
      bundle: makeBundle(bobId),
      backup: makeBackup('Ym9i'),
    });
    assert.equal(bob.status, 201);
    bobToken = (await bob.json()).token;
  });

  it('logs in and returns the encrypted backup only with the right password', async () => {
    const wrong = await postJson(base, '/v1/auth/login', { username: 'alice', password: 'wrong' });
    assert.equal(wrong.status, 401);
    assert.equal((await wrong.json()).backup, undefined);

    const res = await postJson(base, '/v1/auth/login', { username: 'alice', password: 'secret1' });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.userId, aliceId);
    assert.ok(data.token);
    assert.notEqual(data.token, aliceToken);
    assert.deepEqual(data.backup, makeBackup());
  });

  it('updates and reads the backup only for its owner', async () => {
    const noAuth = await fetch(base + '/v1/account/backup');
    assert.equal(noAuth.status, 401);

    const update = await postJson(base, '/v1/account/backup', { backup: makeBackup('bmV3') }, aliceToken);
    assert.equal(update.status, 200);

    const got = await fetch(base + '/v1/account/backup', { headers: { authorization: 'Bearer ' + aliceToken } });
    assert.equal(got.status, 200);
    assert.equal((await got.json()).backup.ciphertext, 'bmV3');

    const bad = await postJson(base, '/v1/account/backup', { nope: true }, aliceToken);
    assert.equal(bad.status, 400);

    // Bob reads his own backup, not Alice's.
    const bobBackup = await fetch(base + '/v1/account/backup', { headers: { authorization: 'Bearer ' + bobToken } });
    assert.equal((await bobBackup.json()).backup.ciphertext, 'Ym9i');
  });

  it('searches usernames on this server and lists only public fields', async () => {
    const all = await (await fetch(base + '/v1/users')).json();
    assert.deepEqual(all.users.map((u) => u.username), ['alice', 'bob']);
    assert.deepEqual(Object.keys(all.users[0]).sort(), ['userId', 'username']);

    const one = await (await fetch(base + '/v1/users?search=ali')).json();
    assert.equal(one.users.length, 1);
    assert.equal(one.users[0].username, 'alice');
  });

  it('hands out bundles only to signed-in users and keeps the one-time prekey single-use', async () => {
    const noAuth = await fetch(base + `/v1/users/${aliceId}/bundle`);
    assert.equal(noAuth.status, 401);

    const peek = await (await fetch(base + `/v1/users/${aliceId}/bundle?consume=0`, {
      headers: { authorization: 'Bearer ' + bobToken },
    })).json();
    assert.equal(peek.dhKey, 'ZGhrZXk');
    assert.equal(peek.oneTimePreKey, undefined);

    const first = await fetch(base + `/v1/users/${aliceId}/bundle`, { headers: { authorization: 'Bearer ' + bobToken } });
    assert.equal(first.status, 200);
    const firstBundle = await first.json();
    assert.deepEqual(firstBundle, makeBundle(aliceId));

    // The one-time prekey is handed out only once.
    const second = await (await fetch(base + `/v1/users/${aliceId}/bundle`, {
      headers: { authorization: 'Bearer ' + bobToken },
    })).json();
    assert.equal(second.oneTimePreKey, undefined);

    const wrongOwner = await postJson(base, `/v1/users/${aliceId}/bundle`, makeBundle(aliceId), bobToken);
    assert.equal(wrongOwner.status, 403);

    const republish = await postJson(base, `/v1/users/${aliceId}/bundle`, makeBundle(aliceId), aliceToken);
    assert.equal(republish.status, 201);

    const mismatch = await postJson(base, `/v1/users/${bobId}/bundle`, makeBundle(aliceId), bobToken);
    assert.equal(mismatch.status, 400);
  });

  it('carries encrypted envelopes in an authenticated mailbox', async () => {
    const envelope = { type: 'bell/msg', from: bobId, envelope: { type: 'talkalot/1:msg', ciphertext: 'c2VhbGVk' } };
    const noAuth = await postJson(base, `/v1/mailboxes/${aliceId}`, envelope);
    assert.equal(noAuth.status, 401);

    const post = await postJson(base, `/v1/mailboxes/${aliceId}`, envelope, bobToken);
    assert.equal(post.status, 202);
    const { id } = await post.json();

    const foreign = await fetch(base + `/v1/mailboxes/${aliceId}`, { headers: { authorization: 'Bearer ' + bobToken } });
    assert.equal(foreign.status, 403);

    const list = await (await fetch(base + `/v1/mailboxes/${aliceId}`, {
      headers: { authorization: 'Bearer ' + aliceToken },
    })).json();
    assert.equal(list.envelopes.length, 1);
    assert.deepEqual(list.envelopes[0].envelope, envelope);

    const foreignDel = await fetch(`${base}/v1/mailboxes/${aliceId}/${id}`, {
      method: 'DELETE',
      headers: { authorization: 'Bearer ' + bobToken },
    });
    assert.equal(foreignDel.status, 403);

    const del = await fetch(`${base}/v1/mailboxes/${aliceId}/${id}`, {
      method: 'DELETE',
      headers: { authorization: 'Bearer ' + aliceToken },
    });
    assert.equal(del.status, 200);
    const after = await (await fetch(base + `/v1/mailboxes/${aliceId}`, {
      headers: { authorization: 'Bearer ' + aliceToken },
    })).json();
    assert.equal(after.envelopes.length, 0);
  });

  it('keeps the GIF API key private and proxies GIF search', async () => {
    const hidden = await (await fetch(base + '/v1/config')).json();
    assert.deepEqual(hidden, { relay: 'cloud.bell', gifEnabled: false });

    const unavailable = await fetch(base + '/v1/gifs/search?q=cat');
    assert.equal(unavailable.status, 503);

    const adminNoToken = await fetch(base + '/v1/admin/config', { method: 'POST', body: '{}' });
    assert.equal(adminNoToken.status, 401);

    const withKey = await startRelay({ name: 'Gif.bell', gifApiKey: 'super-secret-giphy-key', adminToken: 'admin-secret' });
    try {
      const pub = await fetch(withKey.base + '/v1/config');
      const text = await pub.text();
      assert.ok(!text.includes('super-secret-giphy-key'));
      assert.deepEqual(JSON.parse(text), { relay: 'Gif.bell', gifEnabled: true });

      const info = await (await fetch(withKey.base + '/')).text();
      assert.ok(!info.includes('super-secret-giphy-key'));

      const admin = await fetch(withKey.base + '/v1/admin/config', { headers: { 'x-admin-token': 'admin-secret' } });
      const adminBody = await admin.text();
      assert.ok(!adminBody.includes('super-secret-giphy-key'));
      assert.equal(JSON.parse(adminBody).gifEnabled, true);

      const setKey = await fetch(withKey.base + '/v1/admin/config', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-admin-token': 'admin-secret' },
        body: JSON.stringify({ gifApiKey: '' }),
      });
      assert.equal((await setKey.json()).gifEnabled, false);
      const off = await fetch(withKey.base + '/v1/gifs/search?q=cat');
      assert.equal(off.status, 503);
    } finally {
      await stopRelay(withKey.relay);
    }
  });

  it('rejects bad input', async () => {
    const badJson = await postJson(base, `/v1/mailboxes/${aliceId}`, undefined, aliceToken);
    assert.equal(badJson.status, 400);

    const badCreds = await fetch(base + '/v1/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{not json',
    });
    assert.equal(badCreds.status, 400);

    const shortPassword = await postJson(base, '/v1/accounts', {
      username: 'carol',
      password: 'abc',
      userId: 'userCCCC',
      bundle: makeBundle('userCCCC'),
      backup: makeBackup(),
    });
    assert.equal(shortPassword.status, 400);

    const noType = await postJson(base, `/v1/mailboxes/${aliceId}`, { hello: 'world' }, aliceToken);
    assert.equal(noType.status, 400);

    const unknown = await fetch(base + '/v1/nope');
    assert.equal(unknown.status, 404);

    const wrongMethod = await fetch(base + `/v1/mailboxes/${aliceId}`, {
      method: 'PUT',
      headers: { authorization: 'Bearer ' + aliceToken },
    });
    assert.equal(wrongMethod.status, 405);
  });

  it('stores Moments that expire on their own', async () => {
    const now = Date.now();
    const moment = {
      v: 1,
      id: 'moment-1',
      authorUserId: aliceId,
      authorSigningKey: 'c2ln',
      authorDhKey: 'ZGg',
      audience: 'everyone',
      createdAt: now,
      expiresAt: now + 60_000,
      ciphertext: 'c2VhbGVk',
      nonce: 'bm9uY2U',
      wrappedKeys: [],
      signature: 'c2ln',
    };
    const post = await postJson(base, '/v1/moments', moment);
    assert.equal(post.status, 201);

    const duplicate = await postJson(base, '/v1/moments', moment);
    assert.equal(duplicate.status, 409);

    const got = await (await fetch(base + '/v1/moments/moment-1')).json();
    assert.equal(got.id, 'moment-1');

    const feed = await (await fetch(base + `/v1/moments?author=${aliceId}`)).json();
    assert.equal(feed.moments.length, 1);

    const expired = await postJson(base, '/v1/moments', { ...moment, id: 'moment-old', expiresAt: now - 1000 });
    assert.equal(expired.status, 400);

    const tooLong = await postJson(base, '/v1/moments', { ...moment, id: 'moment-long', expiresAt: now + 30 * 24 * 60 * 60 * 1000 });
    assert.equal(tooLong.status, 400);
  });
});

describe('Bell Relay persistence and self-host', () => {
  it('keeps accounts, backup, bundles, mailboxes and Moments across restarts', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'bell-relay-'));
    const userId = 'persistUser1';
    try {
      const first = await startRelay({ name: 'chat.bell.server', dataDir: dir });
      const reg = await postJson(first.base, '/v1/accounts', {
        username: 'alice',
        password: 'secret1',
        userId,
        bundle: makeBundle(userId),
        backup: makeBackup('cGVyc2lzdA'),
      });
      const { token } = await reg.json();
      await postJson(first.base, `/v1/mailboxes/${userId}`, { type: 'bell/msg', from: 'x' }, token);
      const moment = {
        v: 1,
        id: 'persisted-moment',
        authorUserId: userId,
        authorSigningKey: 'c2ln',
        authorDhKey: 'ZGg',
        audience: 'contacts',
        createdAt: Date.now(),
        expiresAt: Date.now() + 60_000,
        ciphertext: 'c2VhbGVk',
        nonce: 'bm9uY2U',
        wrappedKeys: [],
        signature: 'c2ln',
      };
      await postJson(first.base, '/v1/moments', moment);
      await stopRelay(first.relay);

      const second = await startRelay({ name: 'chat.bell.server', dataDir: dir });
      const info = await (await fetch(second.base + '/')).json();
      assert.equal(info.relay, 'chat.bell.server');

      const login = await postJson(second.base, '/v1/auth/login', { username: 'alice', password: 'secret1' });
      assert.equal(login.status, 200);
      const data = await login.json();
      assert.equal(data.userId, userId);
      assert.equal(data.backup.ciphertext, 'cGVyc2lzdA');
      const freshToken = data.token;

      const mail = await (await fetch(second.base + `/v1/mailboxes/${userId}`, {
        headers: { authorization: 'Bearer ' + freshToken },
      })).json();
      assert.equal(mail.envelopes.length, 1);

      const got = await fetch(second.base + '/v1/moments/persisted-moment');
      assert.equal(got.status, 200);

      const b = await fetch(second.base + `/v1/users/${userId}/bundle`, {
        headers: { authorization: 'Bearer ' + freshToken },
      });
      assert.equal(b.status, 200);
      assert.equal((await b.json()).userId, userId);

      // The old token is still valid after restart, and logout revokes it.
      const logout = await postJson(second.base, '/v1/auth/logout', {}, token);
      assert.equal(logout.status, 200);
      const revoked = await fetch(second.base + '/v1/account/backup', { headers: { authorization: 'Bearer ' + token } });
      assert.equal(revoked.status, 401);
      await stopRelay(second.relay);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
