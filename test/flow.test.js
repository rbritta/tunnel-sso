'use strict';
// The flows of section 5 end to end, on loopback, with the tunnel simulated by its headers.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { browser, clock, tempDir } = require('./helpers');
const { family, PASSWORDS } = require('./setup');
const { accountStore } = require('../src/accounts');
const { challengeOf, newToken } = require('../src/util');

const json = (r) => JSON.parse(r.text);

/**
 * Says the installation moved to its current cookie names at `t`: the sessions made before then are the ones a
 * previous name may carry (the hub and each app keep that moment in their database).
 */
function movedAt(dir, t, { hub = [], apps = {} }) {
  const seed = (file, names) => {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const db = new DatabaseSync(file);
    db.exec('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
    for (const n of names) db.prepare('INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)').run(`previous since ${n}`, String(t));
    db.close();
  };
  seed(path.join(dir, 'hub.db'), hub);
  for (const [id, names] of Object.entries(apps)) seed(path.join(dir, 'apps', id, 'client.db'), names);
}

/** A POST with a Host header of our choosing (fetch does not let a caller set Host). */
function rawStatus(port, pathName, headers, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: pathName, method: 'POST', headers: { 'content-type': 'application/json', ...headers } }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on('error', reject);
    req.end(body);
  });
}

test('sign in at the hub, then open two apps without typing the password again', async () => {
  const f = await family();
  try {
    const b = browser();
    const first = await b.open(`${f.origin('recipes')}/menu?week=2`);
    assert.equal(first.status, 200, 'ends on the hub sign-in page');
    assert.match(first.url, /\/signin\?next=/);
    assert.match(first.text, /<form/);

    const next = new URL(first.url).searchParams.get('next');
    const signedIn = await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana, next);
    assert.equal(signedIn.status, 200);
    assert.deepEqual(json(signedIn), { account: { user: 'ana' }, path: '/menu?week=2' }, 'back on the page asked for');

    const second = await b.open(`${f.origin('budget')}/`);
    assert.equal(second.status, 200);
    assert.deepEqual(json(second).account, { user: 'ana' });
    assert.ok(!second.hops.some((h) => /<form/.test(h.text)), 'no password form on the way');

    const hubPage = await b.open(`${f.origin('diet')}/today`);
    assert.deepEqual(json(hubPage).account, { user: 'ana' });
  } finally { await f.stop(); }
});

test('cookies: __Host- names, Secure, HttpOnly, SameSite=Lax, no Domain, and HSTS on answers through the tunnel', async () => {
  const f = await family();
  try {
    const b = browser();
    const r = await b.request(`${f.origin('diet')}/signin`, { method: 'POST', site: 'same-origin', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: f.origin('diet') }, body: `user=ana&password=${encodeURIComponent(PASSWORDS.ana)}` });
    assert.equal(r.status, 303);
    const set = r.headers.getSetCookie();
    assert.equal(set.length, 2);
    assert.match(set[0], /^__Host-family-hub=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=31536000; Secure; HttpOnly; SameSite=Lax$/);
    assert.match(set[1], /^__Host-family-device=ana\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}; Path=\/; Max-Age=31536000; Secure; HttpOnly; SameSite=Lax$/, 'the device cookie');
    assert.equal(r.headers.get('strict-transport-security'), 'max-age=31536000');
    const page = await b.open(`${f.origin('recipes')}/`);
    assert.equal(page.status, 200);
    for (const hop of page.hops) assert.equal(hop.headers.get('strict-transport-security'), 'max-age=31536000');
    assert.ok(b.cookie(f.origin('recipes'), '__Host-recipes-family'));
  } finally { await f.stop(); }
});

test('a wrong password, an unknown user and a user not in accounts all get the same answer', async () => {
  const f = await family({ accounts: ['ana'] });
  try {
    accountStore(f.dir); // bob has no password here
    const b = browser();
    for (const [user, password] of [['ana', 'not the password'], ['nobody', 'whatever123'], ['bob', PASSWORDS.bob]]) {
      const r = await b.signIn(f.origin('diet'), user, password);
      assert.equal(r.status, 401, user);
      assert.match(r.text, /The user or the password is wrong/);
    }
  } finally { await f.stop(); }
});

test('two tabs signing in at once both land, and F5 on /sso/back goes to the page', async () => {
  const f = await family();
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    const tab1 = await b.request(`${f.origin('recipes')}/signin?next=%2Fone`);
    const tab2 = await b.request(`${f.origin('recipes')}/signin?next=%2Ftwo`);
    assert.equal(tab1.status, 303);
    assert.equal(tab2.status, 303);
    const back1 = await b.request(tab1.location);
    const back2 = await b.request(tab2.location);
    const done1 = await b.open(back1.location);
    const done2 = await b.open(back2.location);
    assert.equal(json(done1).path, '/one');
    assert.equal(json(done2).path, '/two');

    // F5 on the return address: the transaction is gone, the session is not
    const again = await b.open(back2.location);
    assert.equal(again.status, 200);
    assert.deepEqual(json(again).account, { user: 'ana' });
  } finally { await f.stop(); }
});

test('an expired transaction starts over once by itself, then shows a page with a link', async () => {
  const now = clock();
  const f = await family({ options: { now } });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    const start = await b.request(`${f.origin('recipes')}/signin?next=%2Fsoup`);
    const atHub = await b.request(start.location);
    now.advance(16 * 60000); // the pending login lived 15 minutes
    const back = await b.request(atHub.location);
    assert.equal(back.status, 303, 'starts over');
    assert.equal(back.location, '/signin?next=%2Fsoup');
    assert.ok(b.cookie(f.origin('recipes'), '__Host-recipes-again'));
    const second = await b.request(atHub.location);
    assert.equal(second.status, 400, 'the second time, a page');
    assert.match(second.text, /The sign-in expired/);
    assert.match(second.text, /href="\/signin\?next=%2Fsoup"/);
  } finally { await f.stop(); }
});

const secretOf = (f, id) => fs.readFileSync(path.join(f.dir, 'apps', id, 'secret'), 'utf8').trim();

async function exchange(f, appId, body, { secretApp = appId, headers = {} } = {}) {
  const r = await fetch(`${f.origin('diet')}/sso/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${secretOf(f, secretApp)}`, ...headers },
    body: JSON.stringify({ client_id: appId, redirect_uri: `${f.origin(appId)}/sso/back`, ...body }),
  });
  return { status: r.status, body: await r.json() };
}

test('the code: single use, bound to its app, its verifier, its state, its return address and 30 seconds', async () => {
  const now = clock();
  const f = await family({ options: { now } });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    // the verifier is in the app's client.db; the test plays the app with a verifier of its own
    const play = async () => {
      const verifier = newToken();
      const state = newToken();
      const authorize = new URL('/sso/authorize', f.origin('diet'));
      for (const [k, v] of Object.entries({ client_id: 'recipes', redirect_uri: `${f.origin('recipes')}/sso/back`, code_challenge: challengeOf(verifier), code_challenge_method: 'S256', state })) authorize.searchParams.set(k, v);
      const r = await b.request(authorize.href);
      assert.equal(r.status, 303);
      assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
      return { verifier, state, code: new URL(r.location).searchParams.get('code') };
    };

    let c = await play();
    const ok = await exchange(f, 'recipes', c);
    assert.equal(ok.status, 200);
    assert.equal(ok.body.user, 'ana');
    assert.equal((await exchange(f, 'recipes', c)).status, 400, 'a code used twice');

    c = await play();
    assert.equal((await exchange(f, 'budget', c, { secretApp: 'budget' })).status, 400, 'a code for another app');
    assert.equal((await exchange(f, 'recipes', c)).status, 400, 'and it is gone after the mismatch');

    c = await play();
    assert.equal((await exchange(f, 'recipes', { ...c, verifier: newToken() })).status, 400, 'a wrong verifier');
    c = await play();
    assert.equal((await exchange(f, 'recipes', { ...c, state: newToken() })).status, 400, 'a wrong state');
    c = await play();
    assert.equal((await exchange(f, 'recipes', { ...c, redirect_uri: 'https://evil.example/sso/back' })).status, 400, 'a wrong redirect_uri');
    c = await play();
    now.advance(31000);
    assert.equal((await exchange(f, 'recipes', c)).status, 400, 'an expired code');
  } finally { await f.stop(); }
});

test('authorize refuses malformed requests: repeated, unknown client, wrong return address, plain method', async () => {
  const f = await family();
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    const good = { client_id: 'recipes', redirect_uri: `${f.origin('recipes')}/sso/back`, code_challenge: challengeOf(newToken()), code_challenge_method: 'S256', state: newToken() };
    const url = (params, extra = '') => `${f.origin('diet')}/sso/authorize?${new URLSearchParams(params)}${extra}`;
    assert.equal((await b.request(url(good))).status, 303);
    assert.equal((await b.request(url(good, `&state=${newToken()}`))).status, 400, 'a parameter twice');
    assert.equal((await b.request(url({ ...good, client_id: 'nope' }))).status, 400);
    assert.equal((await b.request(url({ ...good, client_id: 'toString' }))).status, 400, 'no prototype names');
    assert.equal((await b.request(url({ ...good, redirect_uri: `${f.origin('budget')}/sso/back` }))).status, 400);
    assert.equal((await b.request(url({ ...good, code_challenge_method: 'plain' }))).status, 400);
  } finally { await f.stop(); }
});

test('the back channel: refused through the tunnel even with the secret, and with another app\'s secret', async () => {
  const f = await family();
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    const token = b.cookie(f.origin('recipes'), '__Host-recipes-family');
    const ask = (headers, secretApp = 'recipes') => fetch(`${f.origin('diet')}/sso/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${secretOf(f, secretApp)}`, ...headers },
      body: JSON.stringify({ client_id: 'recipes', token }),
    });
    const local = await ask({});
    assert.equal(local.status, 200);
    assert.equal((await local.json()).session.user, 'ana');
    assert.equal((await ask({ 'cf-ray': 'x', 'cf-connecting-ip': '203.0.113.9' })).status, 403, 'through the tunnel');
    assert.equal((await ask({ 'x-forwarded-for': '203.0.113.9' })).status, 403, 'through a proxy');
    assert.equal(await rawStatus(f.hubServer.port, '/sso/session', { host: 'diet.example.com', authorization: `Bearer ${secretOf(f, 'recipes')}` }, JSON.stringify({ client_id: 'recipes', token })), 403, 'a public host name (DNS rebinding)');
    assert.equal((await ask({}, 'budget')).status, 403, "another app's secret");
    const tunnelToken = await exchange(f, 'recipes', { code: newToken(), verifier: newToken(), state: newToken() }, { headers: { 'cf-ray': 'x' } });
    assert.equal(tunnelToken.status, 403);
  } finally { await f.stop(); }
});

test('sign out at an app ends the root and every app within a minute', async () => {
  const now = clock();
  const f = await family({ options: { now } });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    await b.open(`${f.origin('budget')}/`);
    const out = await b.request(`${f.origin('recipes')}/signout`, { method: 'POST', site: 'same-origin', headers: { origin: f.origin('recipes'), 'content-type': 'application/x-www-form-urlencoded' }, body: '' });
    assert.equal(out.status, 303);
    assert.equal(out.location, '/');
    assert.equal((await b.request(`${f.origin('diet')}/`)).status, 303, 'the hub signed out at once');
    assert.equal((await b.request(`${f.origin('recipes')}/`)).status, 303, 'the app that signed out, at once');
    const budget = await b.request(`${f.origin('budget')}/`);
    assert.equal(budget.status, 200, 'another app still trusts its check for up to a minute');
    now.advance(61000);
    assert.equal((await b.request(`${f.origin('budget')}/`)).status, 303, 'and not after');
  } finally { await f.stop(); }
});

test('sign out at the hub, and a new password, end the app sessions', async () => {
  const now = clock();
  const f = await family({ options: { now } });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    const out = await b.request(`${f.origin('diet')}/signout`, { method: 'POST', site: 'same-origin', headers: { origin: f.origin('diet') } });
    assert.equal(out.status, 303);
    assert.equal(out.location, '/signin');
    now.advance(61000);
    assert.equal((await b.request(`${f.origin('recipes')}/`)).status, 303);

    const c = browser();
    await c.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await c.open(`${f.origin('recipes')}/`);
    await f.hub.accounts.setPassword('ana', 'a brand new passphrase');
    now.advance(61000);
    assert.equal((await c.request(`${f.origin('recipes')}/`)).status, 303);
    assert.equal((await c.request(`${f.origin('diet')}/`)).status, 303);
    assert.equal((await c.signIn(f.origin('diet'), 'ana', 'a brand new passphrase')).status, 200);
  } finally { await f.stop(); }
});

test('sign out refuses another site', async () => {
  const f = await family();
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    const evil = { origin: 'https://evil.example' };
    assert.equal((await b.request(`${f.origin('diet')}/signout`, { method: 'POST', site: 'cross-site', headers: evil })).status, 403);
    assert.equal((await b.request(`${f.origin('recipes')}/signout`, { method: 'POST', site: 'cross-site', headers: evil })).status, 403);
    assert.equal((await b.request(`${f.origin('recipes')}/`)).status, 200, 'still signed in');
  } finally { await f.stop(); }
});

test('the hub down: a session checked in the last 15 minutes passes, an older one does not', async () => {
  const now = clock();
  const f = await family({ options: { now } });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    await f.hubServer.close();
    now.advance(10 * 60000);
    const during = await b.request(`${f.origin('recipes')}/`);
    assert.equal(during.status, 200, 'checked 10 minutes ago');
    now.advance(6 * 60000);
    const after = await b.request(`${f.origin('recipes')}/`);
    assert.equal(after.status, 503, 'checked 16 minutes ago: the page says the sign-in is unavailable');
    assert.match(after.text, /did not answer/);
    const api = await b.request(`${f.origin('recipes')}/data`, { navigate: false });
    assert.equal(api.status, 503);
  } finally { await f.stop(); }
});

test('an account not allowed for an app gets a page naming the app', async () => {
  const f = await family();
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'bob', PASSWORDS.bob);
    assert.equal((await b.open(`${f.origin('recipes')}/`)).status, 200);
    const budget = await b.open(`${f.origin('budget')}/`);
    assert.equal(budget.status, 403);
    assert.match(budget.text, /The account bob cannot open budget/);
  } finally { await f.stop(); }
});

test('two installations: a cookie or a secret of one is useless at the other, and their apps cannot post to each other', async () => {
  const a = await family({ name: 'family', apps: { recipes: {} } });
  const b = await family({ name: 'admin', accounts: ['ana'], apps: { logs: {} } });
  try {
    const user = browser();
    await user.signIn(a.origin('diet'), 'ana', PASSWORDS.ana);
    await user.open(`${a.origin('recipes')}/`);
    // carry the family's cookies to the admin hub and app, under the names the admin installation reads
    user.setCookie(b.origin('diet'), '__Host-admin-hub', user.cookie(a.origin('diet'), '__Host-family-hub'));
    user.setCookie(b.origin('logs'), '__Host-logs-admin', user.cookie(a.origin('recipes'), '__Host-recipes-family'));
    assert.equal((await user.request(`${b.origin('diet')}/`)).status, 303);
    assert.equal((await user.request(`${b.origin('logs')}/`)).status, 303);

    const r = await fetch(`${b.origin('diet')}/sso/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${secretOf(a, 'recipes')}` },
      body: JSON.stringify({ client_id: 'logs', token: newToken() }),
    });
    assert.equal(r.status, 403, "the family app's secret at the admin hub");

    const admin = browser();
    await admin.signIn(b.origin('diet'), 'ana', PASSWORDS.ana);
    await admin.open(`${b.origin('logs')}/`);
    // a form in one app that posts to another (navigation): allowed within the installation, refused across
    const form = (origin) => admin.request(`${b.origin('logs')}/save`, { method: 'POST', site: 'same-site', dest: 'document', headers: { origin, 'content-type': 'application/x-www-form-urlencoded' }, body: 'x=1' });
    assert.equal((await form(a.origin('recipes'))).status, 403, 'a write from the other installation');
    assert.equal((await form(b.origin('diet'))).status, 200, 'a write from the same installation');
    const fetched = await admin.request(`${b.origin('logs')}/save`, { method: 'POST', navigate: false, site: 'same-site', headers: { origin: b.origin('diet'), 'content-type': 'application/json' }, body: '{}' });
    assert.equal(fetched.status, 403, 'a fetch from a sibling origin is a read from another origin, even in the installation');
  } finally { await a.stop(); await b.stop(); }
});

const RENAMED = { hub: '__Host-family-root', app: '__Host-{app}-sess', previous: { hub: ['__Host-family-hub', { name: '__Secure-family', domain: 'example.com' }], app: ['__Host-{app}-family'] } };

test('renamed cookies: a session from before the move gets in under the previous name and moves to a new token', async () => {
  const dir = tempDir();
  movedAt(dir, Date.now() + 86400000, { hub: ['__Host-family-hub', '__Secure-family'], apps: { recipes: ['__Host-recipes-family'] } });
  const f = await family({ dir, cookies: RENAMED });
  try {
    const b = browser();
    // sign in, then rename the cookies as an older deployment would have named them
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    const hubToken = b.cookie(f.origin('diet'), '__Host-family-root');
    const appToken = b.cookie(f.origin('recipes'), '__Host-recipes-sess');
    b.clear(f.origin('diet'));
    b.clear(f.origin('recipes'));
    b.setCookie(f.origin('diet'), '__Secure-family', hubToken);
    b.setCookie(f.origin('recipes'), '__Host-recipes-family', appToken);

    const [hubPage, inFlight] = await Promise.all([b.request(`${f.origin('diet')}/`), b.request(`${f.origin('diet')}/`)]);
    assert.equal(hubPage.status, 200);
    const set = hubPage.headers.getSetCookie();
    const fresh = b.cookie(f.origin('diet'), '__Host-family-root');
    assert.ok(fresh && fresh !== hubToken, 'a new token under the new name: every subdomain could read the old one');
    assert.ok(set.some((c) => c.startsWith(`__Host-family-root=${fresh};`)));
    assert.ok(inFlight.headers.getSetCookie().some((c) => c.startsWith(`__Host-family-root=${fresh};`)), 'a request in flight gets the same new token');
    assert.ok(set.some((c) => /^__Secure-family=; Path=\/; Domain=example\.com; Max-Age=0/.test(c)), 'the old one deleted with its Domain');
    assert.equal(f.hub.accounts.sessions().length, 2, 'the old token lasts two more minutes');

    const appPage = await b.request(`${f.origin('recipes')}/`);
    assert.equal(appPage.status, 200, 'the app session followed the new root');
    assert.equal(b.cookie(f.origin('recipes'), '__Host-recipes-sess'), appToken);
    assert.equal(b.cookie(f.origin('recipes'), '__Host-recipes-family'), undefined);
  } finally { await f.stop(); }
});

test('renamed cookies: a session made after the move, under a previous name, is ignored (a sibling subdomain planted it)', async () => {
  const f = await family({ cookies: RENAMED });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    const hubToken = b.cookie(f.origin('diet'), '__Host-family-root');
    const appToken = b.cookie(f.origin('recipes'), '__Host-recipes-sess');
    const victim = browser();
    victim.setCookie(f.origin('diet'), '__Secure-family', hubToken);
    victim.setCookie(f.origin('recipes'), '__Host-recipes-family', appToken);
    assert.equal((await victim.request(`${f.origin('diet')}/`)).status, 303, 'the hub: off to sign in');
    assert.equal((await victim.request(`${f.origin('recipes')}/`)).status, 303, 'the app too');
    assert.ok(f.logLines.some((l) => /created after the move .* ignored/.test(l)));
  } finally { await f.stop(); }
});

test('a dead current cookie does not hide a live previous one', async () => {
  const dir = tempDir();
  movedAt(dir, Date.now() + 86400000, { hub: ['__Host-family-hub'] });
  const f = await family({ dir, cookies: { hub: '__Host-family-root', previous: { hub: ['__Host-family-hub'] } } });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    const token = b.cookie(f.origin('diet'), '__Host-family-root');
    const dead = newToken();
    b.clear(f.origin('diet'));
    b.setCookie(f.origin('diet'), '__Host-family-root', dead);
    b.setCookie(f.origin('diet'), '__Host-family-hub', token);
    assert.equal((await b.request(`${f.origin('diet')}/`)).status, 200);
    const now = b.cookie(f.origin('diet'), '__Host-family-root');
    assert.ok(now !== dead && now !== token && /^[A-Za-z0-9_-]{43}$/.test(now));
  } finally { await f.stop(); }
});

test('a duplicated cookie name reads as absent', async () => {
  const f = await family();
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    const token = b.cookie(f.origin('diet'), '__Host-family-hub');
    const r = await b.request(`${f.origin('diet')}/`, { headers: { cookie: `__Host-family-hub=${token}; __Host-family-hub=${token}` } });
    assert.equal(r.status, 303);
  } finally { await f.stop(); }
});

test('brute force at the hub: the fifth error locks the address with a 429, the right password never waits', async () => {
  const waits = [];
  const f = await family({ options: { wait: async (ms) => { waits.push(ms); } } });
  try {
    const attacker = browser({ ip: '198.51.100.66' });
    const statuses = [];
    for (let i = 0; i < 6; i++) statuses.push((await attacker.signIn(f.origin('diet'), 'ana', `wrong guess ${i}`)).status);
    assert.deepEqual(statuses, [401, 401, 401, 401, 401, 429]);
    assert.deepEqual(waits, [0, 400, 800, 1200, 1600].filter(Boolean), 'each wrong answer waits longer');
    const locked = await attacker.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    assert.equal(locked.status, 429, 'even with the right password, from a locked address');
    assert.match(locked.text, /Try again in 15 min/);
    assert.equal(locked.headers.get('retry-after'), '900');

    waits.length = 0;
    const owner = browser({ ip: '203.0.113.7' });
    assert.equal((await owner.signIn(f.origin('diet'), 'ana', PASSWORDS.ana)).status, 200, 'the account is not locked');
    assert.deepEqual(waits, [], 'and the right answer did not wait');
  } finally { await f.stop(); }
});

test('the sign-in form refuses another site, a wrong content type and a body over 4 KiB', async () => {
  const f = await family();
  try {
    const b = browser();
    const post = (headers, body = 'user=ana&password=x') => b.request(`${f.origin('diet')}/signin`, { method: 'POST', site: headers.site || 'same-origin', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: f.origin('diet'), ...headers.h }, body });
    assert.equal((await post({ site: 'cross-site', h: { origin: 'https://evil.example' } })).status, 403);
    assert.equal((await post({ h: { 'content-type': 'application/json' } }, '{}')).status, 415);
    assert.equal((await post({ h: {} }, `user=ana&password=${'x'.repeat(5000)}`)).status, 413);
    const page = await b.request(`${f.origin('diet')}/signin?next=%2Fsoup`);
    assert.equal(page.status, 200);
    assert.equal(page.headers.get('x-frame-options'), 'DENY');
    assert.match(page.headers.get('content-security-policy'), /default-src 'none'.*form-action 'self' http:\/\/127\.0\.0\.1:\d+ http:\/\/127\.0\.0\.1:\d+;.*frame-ancestors 'none'/);
    assert.ok(!/<script/i.test(page.text), 'no script on the page');
    assert.match(page.text, /name="next" value="\/soup"/);
    const bad = await b.request(`${f.origin('diet')}/signin?next=%2F%2Fevil.example`);
    assert.match(bad.text, /name="next" value="\/"/);
  } finally { await f.stop(); }
});

test('the pages speak the installation\'s language', async () => {
  const strings = { lang: 'fr', signIn: 'Connexion', user: 'Utilisateur', password: 'Mot de passe', submit: 'Se connecter', wrongPassword: "L'utilisateur ou le mot de passe est incorrect." };
  const f = await family({ options: { strings } });
  try {
    const b = browser();
    const page = await b.request(`${f.origin('diet')}/signin`);
    assert.match(page.text, /<html lang="fr">/);
    assert.match(page.text, /Mot de passe<input/);
    const wrong = await b.signIn(f.origin('diet'), 'ana', 'not it at all');
    assert.match(wrong.text, /utilisateur ou le mot de passe est incorrect/);
  } finally { await f.stop(); }
});

test('a return address outside printable ASCII becomes the root, after a right password too: no 500, no session left behind', async () => {
  const f = await family();
  try {
    const b = browser();
    const r = await b.request(`${f.origin('diet')}/signin`, { method: 'POST', site: 'same-origin', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: f.origin('diet') }, body: new URLSearchParams({ user: 'ana', password: PASSWORDS.ana, next: '/€' }).toString() });
    assert.equal(r.status, 303);
    assert.equal(r.location, '/');
    assert.equal(f.hub.accounts.sessions().length, 1);
    assert.equal((await b.request(`${f.origin('diet')}/signin?next=${encodeURIComponent('/%E6%97%A5')}`)).location, '/%E6%97%A5', 'percent-encoded, as protect() sends it, is fine');
    assert.equal((await b.request(`${f.origin('recipes')}/signin?next=/日本`)).status, 303);
  } finally { await f.stop(); }
});

test('brute force at the hub: attempts at once from one address are one at a time; an IPv6 /64 is one address', async () => {
  const f = await family({ options: { wait: async () => {} } });
  try {
    const attacker = browser({ ip: '198.51.100.66' });
    const results = await Promise.all(Array.from({ length: 12 }, (_, i) => attacker.signIn(f.origin('diet'), `user${i % 3}`, `wrong guess ${i}`)));
    const statuses = results.map((r) => r.status);
    assert.equal(statuses.filter((s) => s === 401).length, 1, statuses.join(' '));
    assert.ok(results.filter((r) => r.status === 429).every((r) => r.headers.get('retry-after') === '3' && /Too many sign-ins right now/.test(r.text)));

    for (let i = 1; i <= 5; i++) await browser({ ip: `2001:db8:1:2::${i}` }).signIn(f.origin('diet'), 'ana', `wrong ${i}`);
    const neighbour = await browser({ ip: '2001:db8:1:2:ffff::1' }).signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    assert.equal(neighbour.status, 429, 'another address of the same /64 is locked too');
  } finally { await f.stop(); }
});

test('brute force at the hub: a browser signed in before still gets in while the household address is locked', async () => {
  const f = await family({ options: { wait: async () => {} } });
  try {
    const phone = browser({ ip: '203.0.113.7' });
    assert.equal((await phone.signIn(f.origin('diet'), 'ana', PASSWORDS.ana)).status, 200);
    assert.match(phone.cookie(f.origin('diet'), '__Host-family-device'), /^ana\./);
    phone.jar.get(f.origin('diet')).delete('__Host-family-hub'); // signed out, the device cookie stays

    const visitor = browser({ ip: '203.0.113.7' }); // the same Wi-Fi
    for (let i = 0; i < 5; i++) await visitor.signIn(f.origin('diet'), 'ana', `wrong ${i}`);
    assert.equal((await visitor.signIn(f.origin('diet'), 'ana', PASSWORDS.ana)).status, 429, 'the address is locked');
    assert.equal((await phone.signIn(f.origin('diet'), 'ana', PASSWORDS.ana)).status, 200, 'the phone is not');
    assert.equal((await phone.signIn(f.origin('diet'), 'bob', PASSWORDS.bob)).status, 429, 'its cookie is for ana only');

    const forged = browser({ ip: '203.0.113.7' });
    forged.setCookie(f.origin('diet'), '__Host-family-device', `ana.${'A'.repeat(22)}.${'B'.repeat(43)}`);
    assert.equal((await forged.signIn(f.origin('diet'), 'ana', PASSWORDS.ana)).status, 429, 'a forged one is nobody');
  } finally { await f.stop(); }
});

test('a password hashed with weaker parameters is hashed again at the next right sign-in', async () => {
  const crypto = require('node:crypto');
  const f = await family();
  try {
    const store = accountStore(f.dir);
    const salt = crypto.randomBytes(16);
    const key = crypto.scryptSync(PASSWORDS.ana, salt, 64, { N: 65536, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
    store.file.update((d) => { d.users.ana = { ...d.users.ana, password: ['scrypt', 65536, 8, 1, salt.toString('base64url'), key.toString('base64url')].join('$') }; });
    assert.equal((await browser().signIn(f.origin('diet'), 'ana', PASSWORDS.ana)).status, 200);
    for (let i = 0; i < 50 && !/^scrypt\$131072\$/.test(store.passwordOf('ana')); i++) await new Promise((r) => setTimeout(r, 20));
    assert.match(store.passwordOf('ana'), /^scrypt\$131072\$/);
    assert.equal(f.hub.accounts.sessions().length, 1, 'the new session stays');
  } finally { await f.stop(); }
});

test('the hub down: an earlier answer stands at once; the hub gets one quick try, then none for 10 s; one check per token at a time', async () => {
  const now = clock();
  let calls = 0;
  const sleeps = [];
  const counting = (url, options) => { calls++; return fetch(url, options); };
  const f = await family({ options: { now, fetch: counting, sleep: async (ms) => { sleeps.push(ms); } } });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    await f.hubServer.close();
    now.advance(2 * 60000);
    calls = 0;
    const page = () => b.request(`${f.origin('recipes')}/`);
    assert.equal((await page()).status, 200);
    assert.deepEqual([calls, sleeps.length], [1, 0], 'one try, no retries');
    now.advance(1000);
    assert.equal((await page()).status, 200);
    assert.equal(calls, 1, 'within 10 s of a failure, no call at all');
    now.advance(10000);
    const together = await Promise.all(Array.from({ length: 5 }, page));
    assert.ok(together.every((r) => r.status === 200));
    assert.equal(calls, 2, 'five requests at once, one check');

    const stranger = browser();
    stranger.setCookie(f.origin('recipes'), '__Host-recipes-family', newToken());
    now.advance(1000);
    const before = calls;
    assert.equal((await stranger.request(`${f.origin('recipes')}/`)).status, 503, 'nothing vouches for a token never seen');
    assert.deepEqual([calls - before, sleeps.length], [1, 0], 'and it does not wait for the retries either');
  } finally { await f.stop(); }
});

test('close() ends a call to the hub in progress', async () => {
  const now = clock();
  let hang = false;
  const hanging = (url, options) => (hang ? new Promise((_, reject) => options.signal.addEventListener('abort', () => reject(options.signal.reason), { once: true })) : fetch(url, options));
  const f = await family({ options: { now, fetch: hanging } });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    now.advance(20 * 60000); // past the grace: a full check with retries
    hang = true;
    const started = performance.now();
    const pending = b.request(`${f.origin('recipes')}/`);
    await new Promise((r) => setTimeout(r, 100));
    f.apps.recipes.close();
    const r = await pending;
    assert.equal(r.status, 503);
    assert.ok(performance.now() - started < 2000, `${Math.round(performance.now() - started)} ms`);
  } finally { await f.stop(); }
});

test('a second sign-in in the same browser (a tab left at the form) takes over the first: one sign-out ends every app', async () => {
  const now = clock();
  const f = await family({ options: { now } });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    assert.equal((await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana)).status, 200);
    assert.equal(f.hub.accounts.sessions().filter((s) => s.user === 'ana').length, 1, 'one root for one browser');
    now.advance(61000);
    assert.equal((await b.request(`${f.origin('recipes')}/`)).status, 200, "the app's session moved to the new root");
    await b.request(`${f.origin('diet')}/signout`, { method: 'POST', site: 'same-origin', headers: { origin: f.origin('diet') } });
    now.advance(61000);
    assert.equal((await b.request(`${f.origin('recipes')}/`)).status, 303, 'one sign-out ends it');
  } finally { await f.stop(); }
});

test('sign-out with the hub down says so and keeps the person signed in', async () => {
  const f = await family();
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    await f.hubServer.close();
    const signout = (form) => b.request(`${f.origin('recipes')}/signout`, {
      method: 'POST', site: 'same-origin', navigate: form, headers: { origin: f.origin('recipes'), ...(form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}) }, body: '',
    });
    const page = await signout(true);
    assert.equal(page.status, 503);
    assert.match(page.text, /You are still signed in/);
    const call = await signout(false);
    assert.equal(call.status, 503);
    assert.match(JSON.parse(call.text).error, /You are still signed in/);
    assert.ok(b.cookie(f.origin('recipes'), '__Host-recipes-family'), 'the cookie stays');
    assert.equal((await b.request(`${f.origin('recipes')}/`)).status, 200, 'and the app goes on with its earlier answer');
  } finally { await f.stop(); }
});

test('the code exchange is sent once: an answer lost on the way is a page to try again; a refused connection is tried again', async () => {
  const now = clock();
  let mode = 'lose';
  let calls = 0;
  const failure = (code) => new TypeError('fetch failed', { cause: Object.assign(new Error(code), { code }) });
  const flaky = async (url, options) => {
    if (!String(url).endsWith('/sso/token')) return fetch(url, options);
    calls++;
    if (mode === 'refuse' && calls === 1) throw failure('ECONNREFUSED');
    const r = await fetch(url, options);
    if (mode === 'lose') { await r.body?.cancel(); throw failure('ECONNRESET'); }
    return r;
  };
  const f = await family({ options: { now, fetch: flaky } });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    const lost = await b.open(`${f.origin('recipes')}/`);
    assert.equal(lost.status, 503, 'the sign-in service did not answer: try again');
    assert.equal(calls, 1, 'not again: the hub used the code up');

    now.advance(11000);
    mode = 'refuse';
    calls = 0;
    const c = browser({ ip: '198.51.100.4' });
    await c.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    const page = await c.open(`${f.origin('recipes')}/`);
    assert.equal(page.status, 200);
    assert.equal(calls, 2, 'nothing reached the hub the first time');
  } finally { await f.stop(); }
});

test('sign-ins in progress: at most 10 kept per browser, and a ceiling for the whole table', async () => {
  const f = await family();
  try {
    const b = browser();
    for (let i = 0; i < 12; i++) assert.equal((await b.request(`${f.origin('recipes')}/signin?next=%2F${i}`)).status, 303);
    const count = () => {
      const db = new DatabaseSync(path.join(f.dir, 'apps', 'recipes', 'client.db'));
      try { return db.prepare('SELECT count(*) AS n FROM pending').get().n; } finally { db.close(); }
    };
    assert.equal(count(), 10);
    const db = new DatabaseSync(path.join(f.dir, 'apps', 'recipes', 'client.db'));
    try {
      const insert = db.prepare('INSERT INTO pending (hash, state, verifier, next, expires) VALUES (?, ?, ?, ?, ?)');
      db.exec('BEGIN');
      for (let i = 0; i < 2100; i++) insert.run(newToken(), newToken(), newToken(), '/', Date.now() + 60000);
      db.exec('COMMIT');
    } finally { db.close(); }
    assert.equal((await browser().request(`${f.origin('recipes')}/signin`)).status, 303);
    assert.equal(count(), 2000, 'the ones closest to expiring went');
  } finally { await f.stop(); }
});

test('more sign-ins at once than scrypt can take: a 503 with Retry-After, at once', async () => {
  const { verifyPassword } = require('../src/accounts');
  const f = await family();
  try {
    const stored = accountStore(f.dir).passwordOf('ana');
    const line = Array.from({ length: 24 }, () => verifyPassword('not it', stored).catch(() => {}));
    const r = await browser({ ip: '198.51.100.9' }).signIn(f.origin('diet'), 'bob', PASSWORDS.bob);
    assert.equal(r.status, 503);
    assert.equal(r.headers.get('retry-after'), '10');
    await Promise.all(line);
    assert.equal((await browser({ ip: '198.51.100.9' }).signIn(f.origin('diet'), 'bob', PASSWORDS.bob)).status, 200, 'then it goes through');
  } finally { await f.stop(); }
});

for (const [what, end] of [['a revoke', (f) => f.hub.accounts.revoke('ana')], ['a new password', (f) => f.hub.accounts.setPassword('ana', 'a brand new passphrase')]]) {
  test(`brute force at the hub: ${what} ends the trust in the browsers signed in before`, async () => {
    const f = await family({ options: { wait: async () => {} } });
    try {
      const phone = browser({ ip: '203.0.113.7' });
      await phone.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
      phone.jar.get(f.origin('diet')).delete('__Host-family-hub');
      const visitor = browser({ ip: '203.0.113.7' });
      for (let i = 0; i < 5; i++) await visitor.signIn(f.origin('diet'), 'ana', `wrong ${i}`);
      await end(f);
      const password = what === 'a new password' ? 'a brand new passphrase' : PASSWORDS.ana;
      assert.equal((await phone.signIn(f.origin('diet'), 'ana', password)).status, 429, 'the phone is a stranger now');
    } finally { await f.stop(); }
  });
}
