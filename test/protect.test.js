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

const TUNNEL = { 'cf-ray': '8f0000000000-GRU', 'cf-connecting-ip': '203.0.113.7' };

test('a public path given as a /g or /y RegExp matches every time, not every other time', async () => {
  const f = await family({ protectOptions: { public: [/^\/manifest\.webmanifest$/g, /^\/icon/y] } });
  try {
    const b = browser();
    for (let i = 0; i < 3; i++) {
      assert.equal((await b.request(`${f.origin('recipes')}/manifest.webmanifest`)).status, 200, `manifest, time ${i + 1}`);
      assert.equal((await b.request(`${f.origin('recipes')}/icon.png`, { navigate: false, dest: 'image' })).status, 200, `icon, time ${i + 1}`);
    }
  } finally { await f.stop(); }
});

test('public paths reach the handler with no login, and with HSTS', async () => {
  const f = await family({ protectOptions: { public: [/^\/manifest\.webmanifest$/] } });
  try {
    const b = browser();
    const manifest = await b.request(`${f.origin('recipes')}/manifest.webmanifest`);
    assert.equal(manifest.status, 200);
    assert.deepEqual(JSON.parse(manifest.text).account, { user: null }, 'no account, no login');
    assert.equal(manifest.headers.get('strict-transport-security'), 'max-age=31536000');
    assert.equal((await b.request(`${f.origin('recipes')}/`)).status, 303);
  } finally { await f.stop(); }
});

test('a host outside onlyHost reaches the handler untouched: no login, no HSTS', async () => {
  const f = await family({ protectOptions: { onlyHost: (req) => req.headers.host !== 'other.example' } });
  try {
    const port = f.appServers.recipes.port;
    const other = await local(port, '/x', { headers: { ...TUNNEL, host: 'other.example' } });
    assert.equal(other.status, 200);
    assert.equal(JSON.parse(other.text).account, null);
    assert.equal(other.headers['strict-transport-security'], undefined);
    assert.equal((await local(port, '/x', { headers: TUNNEL })).status, 303, 'its own host still asks for sign-in');
  } finally { await f.stop(); }
});

test('a path whose parsed and raw forms could differ gets a 400, public or not', async () => {
  const f = await family({ protectOptions: { public: [/^\/public\//] } });
  try {
    const port = f.appServers.recipes.port;
    for (const p of ['/public/../admin', '/public/%2e%2e/admin', '/public/.%2E/admin', '/public/x/..', '/public/./x', '//public/x', '/public\\..\\admin', '/public/%5c..%5cadmin', '//[/admin',
      '/public/..%2fadmin', '/public/%2e%2e%2fadmin', '/public/..%5cadmin', '/public/x%00.js', '/public/..%2fadmin%', '/public/x#/../admin']) {
      const r = await local(port, p, { headers: TUNNEL });
      assert.equal(r.status, 400, p);
      assert.equal(r.text, 'This address is not valid.');
      assert.equal(r.headers['strict-transport-security'], 'max-age=31536000', `HSTS on ${p}`);
    }
    assert.equal((await local(port, '/public/x', { headers: TUNNEL })).status, 200);
    assert.equal((await local(port, '/public/..x', { headers: TUNNEL })).status, 200, 'dots inside a name are fine');
    assert.equal((await local(port, '/public/a%2fb', { headers: TUNNEL })).status, 200, 'an encoded slash between names is fine');
    assert.equal((await local(port, '/public/100%', { headers: TUNNEL })).status, 200, 'a stray % is for the handler to judge');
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
    assert.equal((await local(port, '/save', { method: 'POST', headers: { origin: 'http://localhost:3100' }, body: 'a=1' })).status, 200, 'a program on the machine that sends an Origin');
    const form = { origin: 'http://localhost:5173', 'sec-fetch-site': 'same-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'content-type': 'application/x-www-form-urlencoded' };
    assert.equal((await local(port, '/save', { method: 'POST', headers: form, body: 'a=1' })).status, 403, 'a form on a page served by another port of localhost');
    assert.equal((await local(port, '/save', { method: 'POST', headers: { ...form, origin: `http://localhost:${port}`, 'sec-fetch-site': 'same-origin' }, body: 'a=1' })).status, 200, "the app's own page on the machine");
    assert.equal((await local(port, '/state.js', { headers: { 'sec-fetch-site': 'same-site', 'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'script' } })).status, 403, 'a page on another port of localhost reading a script');
    assert.equal((await local(port, '/data', { headers: { origin: 'http://localhost:3100', 'sec-fetch-site': 'same-site', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' } })).status, 403, 'or fetching');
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

test('a handler that throws or rejects gets a 500 of its own and a log line, public paths included, and the server goes on', async () => {
  const handler = (req, res) => {
    if (req.url.endsWith('/boom')) throw new Error('boom');
    if (req.url.endsWith('/later')) return Promise.reject(new Error('later'));
    return whoami(req, res);
  };
  const f = await family({ handler, protectOptions: { public: [/^\/public\//] } });
  try {
    const port = f.appServers.recipes.port;
    for (const p of ['/boom', '/later', '/public/boom', '/public/later']) {
      const r = await local(port, p, { headers: p.startsWith('/public') ? TUNNEL : {} });
      assert.equal(r.status, 500, p);
      assert.equal(r.text, 'Something went wrong. Try again.', `${p}: not a sign-in error`);
    }
    assert.ok(f.logLines.some((l) => /error in the handler: Error: boom/.test(l)));
    assert.ok(f.logLines.some((l) => /later/.test(l)));
    assert.equal((await local(port, '/x')).status, 200, 'still serving');
  } finally { await f.stop(); }
});

test('an answer to someone signed in is private, no-store, unless the handler says otherwise', async () => {
  const handler = (req, res) => {
    if (req.url === '/logo.png') res.setHeader('cache-control', 'public, max-age=60');
    if (req.url === '/head.png') { res.writeHead(200, { 'Cache-Control': 'public, max-age=30' }); return res.end('x'); }
    if (req.url === '/late.png') {
      // the header set after a first write of the head's other fields still wins over the guard's
      res.statusCode = 200;
      res.setHeader('content-type', 'image/png');
      setImmediate(() => { res.setHeader('cache-control', 'public, max-age=90'); res.end('x'); });
      return undefined;
    }
    res.end('x');
  };
  const f = await family({ handler, protectOptions: { public: [/^\/manifest/] } });
  try {
    const b = browser();
    await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    await b.open(`${f.origin('recipes')}/`);
    assert.equal((await b.request(`${f.origin('recipes')}/data`, { navigate: false, site: 'same-origin' })).headers.get('cache-control'), 'private, no-store');
    assert.equal((await b.request(`${f.origin('diet')}/`)).headers.get('cache-control'), 'private, no-store', 'the hub app too');
    const image = (p) => b.request(`${f.origin('recipes')}${p}`, { navigate: false, site: 'same-origin', dest: 'image' });
    assert.equal((await image('/logo.png')).headers.get('cache-control'), 'public, max-age=60');
    assert.equal((await image('/head.png')).headers.get('cache-control'), 'public, max-age=30', 'given to writeHead, in any case');
    assert.equal((await image('/late.png')).headers.get('cache-control'), 'public, max-age=90', 'set later, before the answer starts');
    assert.equal((await b.request(`${f.origin('recipes')}/manifest`)).headers.get('cache-control'), null, 'a public path is the handler\'s business');
  } finally { await f.stop(); }
});

test('local: false closes the machine\'s door for that handler', async () => {
  const f = await family({ protectOptions: { local: false } });
  try {
    const port = f.appServers.recipes.port;
    assert.equal((await local(port, '/state')).status, 303, 'the machine signs in like anyone');
    assert.equal((await local(port, '/data', { headers: { accept: 'application/json', 'sec-fetch-dest': 'empty' } })).status, 401);
    assert.throws(() => f.apps.recipes.protect(whoami, { local: 'no' }), /local must be true or false/);
  } finally { await f.stop(); }
});
