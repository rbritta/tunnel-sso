'use strict';
// Section 6: the order protect() keeps, the machine's own door, and the account context.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const sso = require('../src');
const { browser, whoami } = require('./helpers');
const { family, PASSWORDS } = require('./setup');

/** A request straight to the port, as the machine itself (no tunnel headers). */
function local(port, pathName, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: pathName, method, headers }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { text += c; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

test('public paths and hosts outside onlyHost reach the handler untouched', async () => {
  const f = await family({ protectOptions: { public: [/^\/manifest\.webmanifest$/], onlyHost: (req) => !String(req.headers.host).startsWith('public.') } });
  try {
    const b = browser();
    const manifest = await b.request(`${f.origin('recipes')}/manifest.webmanifest`);
    assert.equal(manifest.status, 200);
    assert.equal(JSON.parse(manifest.text).account, null, 'no account, no login');
    assert.equal((await b.request(`${f.origin('recipes')}/`)).status, 303);
  } finally { await f.stop(); }
});

test('the machine itself gets in with no account; with a session it is logged as that account', async () => {
  const f = await family();
  try {
    const r = await local(f.appServers.recipes.port, '/state');
    assert.equal(r.status, 200);
    assert.deepEqual(JSON.parse(r.text).account, { user: null, local: true });
    assert.equal(r.headers['strict-transport-security'], undefined, 'no HSTS for the machine');

    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    const token = b.cookie(f.origin('diet'), '__Host-family-hub');
    const withSession = await local(f.hubServer.port, '/x', { headers: { cookie: `__Host-family-hub=${token}` } });
    assert.deepEqual(JSON.parse(withSession.text).account, { user: 'ana', local: true });
  } finally { await f.stop(); }
});

test('a web page on the machine cannot use its door', async () => {
  const f = await family();
  try {
    const port = f.appServers.recipes.port;
    assert.equal((await local(port, '/state.js', { headers: { 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'script' } })).status, 403);
    assert.equal((await local(port, '/save', { method: 'POST', headers: { origin: 'https://evil.example', 'content-type': 'application/x-www-form-urlencoded' }, body: 'a=1' })).status, 403);
    assert.equal((await local(port, '/save', { method: 'POST', headers: { origin: 'http://localhost:3100', 'sec-fetch-site': 'same-site' }, body: 'a=1' })).status, 200, 'another app on localhost');
    assert.equal((await local(port, '/x', { headers: { host: 'evil.example' } })).status, 303, 'DNS rebinding is not the machine');
  } finally { await f.stop(); }
});

test('signed in through the tunnel: reads from another origin and writes from outside are refused', async () => {
  const f = await family();
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    const recipes = f.origin('recipes');
    assert.equal((await b.request(`${recipes}/state.js`, { navigate: false, site: 'same-site', dest: 'script' })).status, 403);
    assert.equal((await b.request(`${recipes}/data`, { navigate: false, site: 'same-site', dest: 'empty' })).status, 403);
    assert.equal((await b.request(`${recipes}/`, { site: 'same-site', dest: 'iframe' })).status, 403);
    assert.equal((await b.request(`${recipes}/logo.png`, { navigate: false, site: 'same-site', dest: 'image' })).status, 200);
    assert.equal((await b.request(`${recipes}/`, { site: 'cross-site' })).status, 200, 'a link from a chat message');
    assert.equal((await b.request(`${recipes}/data`, { navigate: false, site: 'same-origin' })).status, 200);
    const post = (headers) => b.request(`${recipes}/save`, { method: 'POST', navigate: false, site: headers.site || 'same-origin', headers: { 'content-type': 'application/json', ...headers.h }, body: '{}' });
    assert.equal((await post({ h: { origin: recipes } })).status, 200);
    assert.equal((await post({ h: {} })).status, 200, 'no Origin: not a browser');
    assert.equal((await post({ site: 'cross-site', h: { origin: 'https://evil.example' } })).status, 403);
  } finally { await f.stop(); }
});

test('no session through the tunnel: pages go to sign in, calls get a 401, a posted form starts over at /signin', async () => {
  const f = await family();
  try {
    const b = browser();
    const page = await b.request(`${f.origin('recipes')}/menu?week=2`);
    assert.equal(page.status, 303);
    assert.equal(page.location, '/signin?next=%2Fmenu%3Fweek%3D2');
    const api = await b.request(`${f.origin('recipes')}/data`, { navigate: false });
    assert.equal(api.status, 401);
    assert.deepEqual(JSON.parse(api.text), { signin: true, error: 'signed out' });
    const form = await b.request(`${f.origin('recipes')}/save`, { method: 'POST', navigate: true, site: 'same-site', headers: { origin: f.origin('diet'), 'content-type': 'application/x-www-form-urlencoded' }, body: 'a=1' });
    assert.equal(form.status, 303);
    assert.equal(form.location, '/signin');
    const hub = await b.request(`${f.origin('diet')}/`);
    assert.equal(hub.location, '/signin');
  } finally { await f.stop(); }
});

test('currentAccount() and detail() inside the handler, the request body events included', async () => {
  let seenInBody = null;
  const handler = (req, res) => {
    const atStart = sso.currentAccount();
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      seenInBody = sso.currentAccount();
      sso.detail({ recipe: 12 });
      sso.detail({ action: 'save' });
      res.end(JSON.stringify({ atStart, body }));
    });
  };
  const f = await family({ handler });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    const r = await b.request(`${f.origin('recipes')}/save`, { method: 'POST', navigate: false, site: 'same-origin', headers: { origin: f.origin('recipes'), 'content-type': 'text/plain' }, body: 'soup' });
    assert.deepEqual(JSON.parse(r.text), { atStart: 'ana', body: 'soup' });
    assert.equal(seenInBody, 'ana');
    assert.equal(sso.currentAccount(), null, 'outside a request');
    await new Promise((resolve) => setTimeout(resolve, 50));
    const writes = sso.usage.writes({ db: f.config.usage.db });
    assert.equal(writes.length, 1);
    assert.deepEqual(writes[0].detail, { recipe: 12, action: 'save' });
    assert.equal(writes[0].status, 200);
  } finally { await f.stop(); }
});

test('a handler that throws gets a 500 and a log line, and the server goes on', async () => {
  const f = await family({ handler: (req, res) => { if (req.url === '/boom') throw new Error('boom'); return whoami(req, res); } });
  try {
    const r = await local(f.appServers.recipes.port, '/boom');
    assert.equal(r.status, 500);
    assert.ok(f.logLines.some((l) => /boom/.test(l)));
  } finally { await f.stop(); }
});
