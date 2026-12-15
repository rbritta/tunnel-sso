'use strict';
// Section 3: passwords, the scrypt line, brute force; and the root sessions of section 4.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const { tempDir, clock } = require('./helpers');
const A = require('../src/accounts');

test('a right password, a wrong one, and an unknown user that pays the same scrypt', async () => {
  const stored = await A.hashPassword('correct horse battery');
  assert.match(stored, /^scrypt\$65536\$8\$1\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{86}$/);
  assert.equal(await A.verifyPassword('correct horse battery', stored), true);
  assert.equal(await A.verifyPassword('correct horse batterY', stored), false);
  assert.equal(await A.verifyPassword('correct horse battery', 'bcrypt$whatever'), false);

  const real = crypto.scrypt;
  const seen = [];
  crypto.scrypt = (password, salt, keylen, options, callback) => { seen.push(options); return real(password, salt, keylen, options, callback); };
  try {
    await A.verifyPassword('anything at all', null); // warms the decoy
    seen.length = 0;
    assert.equal(await A.verifyPassword('anything at all', null), false);
    assert.equal(seen.length, 1, 'one scrypt for a user that does not exist');
    assert.deepEqual({ N: seen[0].N, r: seen[0].r, p: seen[0].p }, { N: 65536, r: 8, p: 1 }, 'with the same parameters');
  } finally { crypto.scrypt = real; }
});

test('at most 2 scrypt at once, 20 in line, and the 23rd is refused at once', async () => {
  const real = crypto.scrypt;
  const held = [];
  let running = 0;
  let peak = 0;
  crypto.scrypt = (password, salt, keylen, options, callback) => {
    running++;
    peak = Math.max(peak, running);
    held.push(() => { running--; callback(null, Buffer.alloc(keylen)); });
  };
  try {
    const stored = `scrypt$65536$8$1$${Buffer.alloc(16).toString('base64url')}$${Buffer.alloc(64).toString('base64url')}`;
    const calls = Array.from({ length: 22 }, () => A.verifyPassword('pw', stored));
    await assert.rejects(A.verifyPassword('pw', stored), (err) => err.busy === true);
    assert.equal(held.length, 2, 'two running');
    while (held.length) { held.shift()(); await new Promise((r) => setImmediate(r)); }
    assert.deepEqual(await Promise.all(calls), Array(22).fill(true));
    assert.equal(peak, 2);
  } finally { crypto.scrypt = real; }
});

test('setting a password creates the user and ends their root sessions only', async () => {
  const dir = tempDir();
  const store = A.accountStore(dir);
  await store.setPassword('ana', 'first passphrase');
  await store.setPassword('bob', 'bobs passphrase');
  const a1 = store.openRoot('ana', { device: 'iPhone', ip: '203.0.113.7' });
  const b1 = store.openRoot('bob');
  assert.ok(store.rootOf(a1.token));
  await store.setPassword('ana', 'second passphrase');
  assert.equal(store.rootOf(a1.token), null);
  assert.ok(store.rootOf(b1.token));
  assert.equal(await A.verifyPassword('second passphrase', store.passwordOf('ana')), true);
  await assert.rejects(store.setPassword('Ana', 'whatever123'), /not a valid user name/);
  await assert.rejects(store.setPassword('ana', 'short'), /8 to 256/);
});

test('root sessions: a token is stored only as its hash, expires, and dies with its user or the allow list', async () => {
  const dir = tempDir();
  const now = clock();
  let allowed = ['ana'];
  const store = A.accountStore(dir, { now, allowed: (u) => allowed.includes(u) });
  await store.setPassword('ana', 'first passphrase');
  const { token, session } = store.openRoot('ana');
  const text = require('node:fs').readFileSync(path.join(dir, 'accounts.json'), 'utf8');
  assert.ok(!text.includes(token), 'the token itself is never written');
  assert.ok(text.includes(session.hash));
  assert.ok(store.rootOf(token));
  allowed = [];
  assert.equal(store.rootOf(token), null, 'not in accounts any more');
  allowed = ['ana'];
  now.advance(366 * 86400000);
  assert.equal(store.rootOf(token), null, 'a year later');
  assert.equal(store.rootOf('not-a-token'), null);
});

test('brute force: the IP locks at the fifth error, for 15 minutes; the user never locks', () => {
  const now = clock();
  const file = path.join(tempDir(), 'locks.json');
  const locks = A.lockStore(file, { now, log: () => {} });
  for (let i = 0; i < 4; i++) locks.failed('203.0.113.7', 'ana');
  assert.equal(locks.lockedUntil('203.0.113.7'), 0);
  locks.failed('203.0.113.7', 'ana');
  assert.equal(locks.lockedUntil('203.0.113.7'), now() + 15 * 60000);
  assert.equal(locks.lockedUntil('198.51.100.1'), 0, 'another address is not locked');
  now.advance(15 * 60000);
  assert.equal(locks.lockedUntil('203.0.113.7'), 0, 'fifteen minutes later');
});

test('brute force: the delay grows 400 ms an error of that IP or that user, up to 2 s; 30 errors an hour cap everyone', () => {
  const now = clock();
  const locks = A.lockStore(path.join(tempDir(), 'locks.json'), { now, log: () => {} });
  assert.equal(locks.delay('203.0.113.7', 'ana'), 0);
  locks.failed('203.0.113.7', 'ana');
  assert.equal(locks.delay('203.0.113.7', 'ana'), 400);
  locks.failed('203.0.113.8', 'ana');
  locks.failed('203.0.113.9', 'ana');
  assert.equal(locks.delay('198.51.100.1', 'ana'), 1200, "the user's errors count from a fresh address");
  for (let i = 0; i < 10; i++) locks.failed('203.0.113.7', 'ana');
  assert.equal(locks.delay('203.0.113.7', 'ana'), 2000, 'capped');
  now.advance(16 * 60000);
  assert.equal(locks.delay('203.0.113.7', 'ana'), 0, 'the window passed');

  const storm = A.lockStore(path.join(tempDir(), 'locks.json'), { now, log: () => {} });
  for (let i = 0; i < 30; i++) storm.failed(`198.51.100.${i}`, `user${i}`);
  assert.equal(storm.delay('192.0.2.1', 'carol'), 2000, 'a storm of errors from everywhere');
  now.advance(61 * 60000);
  assert.equal(storm.delay('192.0.2.1', 'carol'), 0);
});

test('brute force: a right answer clears that IP and user; the counters survive a restart', () => {
  const now = clock();
  const file = path.join(tempDir(), 'locks.json');
  const locks = A.lockStore(file, { now, log: () => {} });
  for (let i = 0; i < 5; i++) locks.failed('203.0.113.7', 'ana');
  locks.failed('198.51.100.1', 'bob');
  const again = A.lockStore(file, { now, log: () => {} });
  assert.equal(again.lockedUntil('203.0.113.7'), now() + 15 * 60000, 'the lock came back from disk');
  assert.equal(again.delay('198.51.100.1', 'bob'), 400);
  again.succeeded('198.51.100.1', 'bob');
  assert.equal(again.delay('198.51.100.1', 'bob'), 0);
});
