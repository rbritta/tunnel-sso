'use strict';
// Section 3: passwords, the scrypt line, brute force; and the root sessions of section 4.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { tempDir, clock } = require('./helpers');
const A = require('../src/accounts');

test('a right password, a wrong one, and an unknown user that pays the same scrypt', async () => {
  const stored = await A.hashPassword('correct horse battery');
  assert.match(stored, /^scrypt\$131072\$8\$1\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{86}$/);
  assert.equal(await A.verifyPassword('correct horse battery', stored), true);
  assert.equal(await A.verifyPassword('correct horse batterY', stored), false);
  assert.equal(await A.verifyPassword('correct horse battery', 'bcrypt$whatever'), false);

  // a fresh copy of the module: its decoy is not made yet, as in a hub that just started
  const file = require.resolve('../src/accounts');
  delete require.cache[file];
  const fresh = require('../src/accounts');
  delete require.cache[file];
  const real = crypto.scrypt;
  const seen = [];
  crypto.scrypt = (password, salt, keylen, options, callback) => { seen.push(options); return real(password, salt, keylen, options, callback); };
  try {
    await fresh.prepareDecoy(); // what the hub does when it starts
    seen.length = 0;
    assert.equal(await fresh.verifyPassword('anything at all', null), false);
    assert.equal(seen.length, 1, 'the first unknown user pays one scrypt, as a known one does');
    assert.deepEqual({ N: seen[0].N, r: seen[0].r, p: seen[0].p }, { N: 131072, r: 8, p: 1 }, 'with the same parameters');
  } finally { crypto.scrypt = real; }
});

test('a hash with weaker parameters is outdated; rehash replaces it and keeps the sessions', async () => {
  const dir = tempDir();
  const store = A.accountStore(dir);
  await store.setPassword('ana', 'first passphrase');
  assert.equal(A.isOutdated(store.passwordOf('ana')), false);
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync('first passphrase', salt, 64, { N: 65536, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
  const old = ['scrypt', 65536, 8, 1, salt.toString('base64url'), key.toString('base64url')].join('$');
  store.file.update((d) => { d.users.ana = { ...d.users.ana, password: old }; });
  assert.equal(A.isOutdated(store.passwordOf('ana')), true);
  assert.equal(await A.verifyPassword('first passphrase', old), true, 'an old hash still verifies');
  const { token } = store.openRoot('ana');
  await store.rehash('ana', 'first passphrase');
  assert.match(store.passwordOf('ana'), /^scrypt\$131072\$/);
  assert.ok(store.rootOf(token), 'the session survives');
  assert.equal(A.isOutdated('bcrypt$x'), true);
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
    const stored = `scrypt$131072$8$1$${Buffer.alloc(16).toString('base64url')}$${Buffer.alloc(64).toString('base64url')}`;
    const order = [];
    const calls = Array.from({ length: 22 }, (_, i) => A.verifyPassword('pw', stored).then((ok) => { order.push(i); return ok; }));
    await assert.rejects(A.verifyPassword('pw', stored), (err) => err.busy === true);
    const trusted = A.verifyPassword('pw', stored, { priority: true }).then((ok) => { order.push('trusted'); return ok; });
    assert.equal(held.length, 2, 'two running');
    while (held.length) { held.shift()(); await new Promise((r) => setImmediate(r)); }
    assert.deepEqual(await Promise.all(calls), Array(22).fill(true));
    assert.equal(await trusted, true, 'a device signed in before is never refused');
    assert.equal(order.indexOf('trusted'), 2, 'and goes ahead of the line');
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

/** One wrong answer, as the hub counts it: a turn, the error, the turn given back. */
function wrong(locks, ip, user, device = null) {
  const turn = locks.begin({ ip, user, device });
  if (turn.locked || turn.busy) return turn;
  const wait = locks.failed(turn);
  turn.release();
  return { ...turn, wait };
}

test('brute force: the address locks at the fifth error, for 15 minutes; the user never locks', () => {
  const now = clock();
  const locks = A.lockStore(path.join(tempDir(), 'locks.json'), { now, log: () => {} });
  for (let i = 0; i < 4; i++) wrong(locks, '203.0.113.7', 'ana');
  assert.equal(locks.lockedUntil('203.0.113.7'), 0);
  wrong(locks, '203.0.113.7', 'ana');
  assert.equal(locks.lockedUntil('203.0.113.7'), now() + 15 * 60000);
  assert.deepEqual(locks.begin({ ip: '203.0.113.7', user: 'bob' }), { locked: now() + 15 * 60000 });
  const elsewhere = locks.begin({ ip: '198.51.100.1', user: 'ana' });
  assert.equal(elsewhere.locked, undefined, 'another address is not locked, and neither is the user');
  elsewhere.release();
  now.advance(15 * 60000);
  assert.equal(locks.lockedUntil('203.0.113.7'), 0, 'fifteen minutes later');
});

test('brute force: one attempt at a time per address and per user; a turn is taken before any await', () => {
  const locks = A.lockStore(path.join(tempDir(), 'locks.json'), { now: clock(), log: () => {} });
  const first = locks.begin({ ip: '203.0.113.7', user: 'ana' });
  assert.equal(first.trusted, false);
  assert.deepEqual(locks.begin({ ip: '203.0.113.7', user: 'bob' }), { busy: true }, 'the same address');
  assert.deepEqual(locks.begin({ ip: '198.51.100.1', user: 'ana' }), { busy: true }, 'the same user from elsewhere');
  const other = locks.begin({ ip: '198.51.100.1', user: 'bob' });
  assert.equal(other.busy, undefined, 'another address and user go on');
  first.release();
  first.release(); // twice is harmless
  const again = locks.begin({ ip: '203.0.113.7', user: 'ana' });
  assert.equal(again.busy, undefined);
  again.release();
  other.release();
});

test('brute force: the delay grows 400 ms an error of that address or user, up to 2 s; 30 errors an hour cap the untrusted', () => {
  const now = clock();
  const locks = A.lockStore(path.join(tempDir(), 'locks.json'), { now, log: () => {} });
  assert.equal(wrong(locks, '203.0.113.7', 'ana').wait, 0);
  assert.equal(wrong(locks, '203.0.113.7', 'ana').wait, 400);
  wrong(locks, '203.0.113.8', 'ana');
  assert.equal(wrong(locks, '198.51.100.1', 'ana').wait, 1200, "the user's errors count from a fresh address");
  for (let i = 0; i < 3; i++) wrong(locks, `192.0.2.${i}`, 'ana');
  assert.equal(wrong(locks, '192.0.2.99', 'ana').wait, 2000, 'capped');
  now.advance(16 * 60000);
  assert.equal(wrong(locks, '192.0.2.98', 'ana').wait, 0, 'the window passed');

  const storm = A.lockStore(path.join(tempDir(), 'locks.json'), { now, log: () => {} });
  for (let i = 0; i < 30; i++) wrong(storm, `198.51.100.${i}`, `user${i}`);
  assert.equal(wrong(storm, '192.0.2.1', 'carol').wait, 2000, 'a storm of errors from everywhere');
  assert.equal(wrong(storm, '192.0.2.2', 'dave', 'a-device-nonce-of-22chr').wait, 0, 'not for a device signed in before');
  now.advance(61 * 60000);
  assert.equal(wrong(storm, '192.0.2.3', 'erin').wait, 0);
});

test('brute force: a right answer clears the user, not the address; the counters survive a restart', () => {
  const now = clock();
  const file = path.join(tempDir(), 'locks.json');
  const locks = A.lockStore(file, { now, log: () => {} });
  for (let i = 0; i < 4; i++) wrong(locks, '203.0.113.7', `guess${i}`);
  const right = locks.begin({ ip: '203.0.113.7', user: 'bob' });
  locks.succeeded(right); // bob signs in from the same address: it does not wipe the guesses
  assert.equal(wrong(locks, '203.0.113.7', 'guess4').wait, 1600);
  assert.ok(locks.lockedUntil('203.0.113.7'), 'the fifth error still locks');
  wrong(locks, '198.51.100.1', 'bob');
  const again = A.lockStore(file, { now, log: () => {} });
  assert.equal(again.lockedUntil('203.0.113.7'), now() + 15 * 60000, 'the lock came back from disk');
  const bob = again.begin({ ip: '198.51.100.2', user: 'bob' });
  assert.equal(again.delay(bob), 400);
  again.succeeded(bob);
  const after = again.begin({ ip: '198.51.100.2', user: 'bob' });
  assert.equal(again.delay(after), 0, "the user's counter is cleared");
  after.release();
});

test('brute force: an IPv6 /64 is one address', () => {
  const locks = A.lockStore(path.join(tempDir(), 'locks.json'), { now: clock(), log: () => {} });
  const { addressKey } = require('../src/request');
  for (let i = 1; i <= 5; i++) wrong(locks, addressKey(`2001:db8:1:2::${i}`), `guess${i}`);
  assert.ok(locks.lockedUntil(addressKey('2001:db8:1:2:ffff::1')), 'another address of the same /64');
  assert.equal(locks.lockedUntil(addressKey('2001:db8:1:3::1')), 0, 'the next /64 is someone else');
  assert.equal(addressKey('::ffff:203.0.113.7'), '203.0.113.7');
});

test('brute force: a device signed in before has its own turn and counter, skips the address lock, and loses that after 10 errors', () => {
  const now = clock();
  const locks = A.lockStore(path.join(tempDir(), 'locks.json'), { now, log: () => {} });
  const device = 'AAAAAAAAAAAAAAAAAAAAAA';
  for (let i = 0; i < 5; i++) wrong(locks, '203.0.113.7', `guess${i}`);
  assert.ok(locks.lockedUntil('203.0.113.7'), 'the household address is locked by an attack');
  const attacker = locks.begin({ ip: '198.51.100.1', user: 'ana' }); // someone guessing ana from elsewhere holds her turn
  const turn = locks.begin({ ip: '203.0.113.7', user: 'ana', device });
  assert.equal(turn.trusted, true, 'ana from her phone still gets a turn');
  assert.deepEqual(locks.begin({ ip: '203.0.113.7', user: 'ana', device }), { busy: true }, 'one at a time for the device too');
  locks.succeeded(turn);
  attacker.release();
  for (let i = 0; i < 9; i++) assert.equal(wrong(locks, '192.0.2.1', 'ana', device).trusted, true);
  assert.equal(wrong(locks, '192.0.2.1', 'ana', device).trusted, true, 'the tenth error');
  const after = locks.begin({ ip: '203.0.113.7', user: 'ana', device });
  assert.ok(after.locked, 'then the device is like any other, and the address is locked');
  now.advance(15 * 60000);
  const later = locks.begin({ ip: '192.0.2.1', user: 'ana', device });
  assert.equal(later.trusted, true, 'fifteen minutes later it is trusted again');
  later.release();
});

test('brute force: unlock lifts a lock at once, also for a hub that is running (it reads the file again)', () => {
  const now = clock();
  const file = path.join(tempDir(), 'locks.json');
  const hub = A.lockStore(file, { now, log: () => {} });
  for (let i = 0; i < 5; i++) wrong(hub, '203.0.113.7', 'ana');
  wrong(hub, '198.51.100.1', 'bob');
  for (let i = 0; i < 4; i++) wrong(hub, '198.51.100.1', 'bob');
  const cli = A.lockStore(file, { now, log: () => {} });
  assert.equal(cli.unlock('203.0.113.7'), 1);
  assert.equal(hub.lockedUntil('203.0.113.7'), 0, 'the hub sees it');
  assert.ok(hub.lockedUntil('198.51.100.1'), 'the other lock stays');
  assert.equal(cli.unlock(), 1);
  assert.equal(hub.lockedUntil('198.51.100.1'), 0);
});

test('brute force: an unlock holds against a hub that had an attempt in flight (it counts on the file as it is now)', () => {
  const file = path.join(tempDir(), 'accounts.locks.json');
  const hub = A.lockStore(file, { log: () => {} });
  for (let i = 0; i < 5; i++) { const t = hub.begin({ ip: '203.0.113.7', user: `guess${i}` }); hub.failed(t); t.release(); }
  const inFlight = hub.begin({ ip: '198.51.100.1', user: 'ana' }); // before the unlock; its scrypt is running
  assert.equal(A.lockStore(file, { log: () => {} }).unlock(), 1, 'the CLI, another process');
  hub.failed(inFlight);
  inFlight.release();
  assert.equal(hub.lockedUntil('203.0.113.7'), 0, 'the lock lifted by the CLI stays lifted');
  const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.deepEqual(saved.ip.map(([k]) => k), ['198.51.100.1'], 'only the error that came after');
  assert.equal(saved.everyone.length, 1);
});
