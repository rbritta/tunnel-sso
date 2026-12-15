'use strict';
// Test helpers: an installation in a temporary directory, servers on loopback with ephemeral ports, and a browser
// that keeps cookies per origin, follows redirects by hand and arrives "through the tunnel" (cf-ray and
// cf-connecting-ip headers). Nothing here reaches anything but 127.0.0.1.

const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { newToken } = require('../src/util');

const made = [];
process.once('exit', () => {
  for (const dir of made) {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* a file still open (Windows): the system's cleanup takes it */ }
  }
});

/** A temporary directory, deleted when the test file's process ends. */
function tempDir(prefix = 'tunnel-sso-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  made.push(dir);
  return dir;
}

/** A server on an ephemeral loopback port whose handler is set later (the config needs the port first). */
async function listen() {
  let handler = (req, res) => { res.statusCode = 503; res.end('not ready'); };
  const server = http.createServer((req, res) => handler(req, res));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  return {
    server,
    origin,
    port: server.address().port,
    set: (h) => { handler = h; },
    close: () => new Promise((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }),
  };
}

/** Writes an installation: config, one secret per app. Passwords are set with the accounts store. */
function writeInstallation(dir, { name = 'family', accounts = ['ana', 'bob'], hub, apps = {}, cookies, usage } = {}) {
  fs.mkdirSync(dir, { recursive: true });
  const config = { name, title: 'Family', accounts, hub, apps, ...(cookies ? { cookies } : {}), ...(usage !== undefined ? { usage } : {}) };
  fs.writeFileSync(path.join(dir, 'tunnel-sso.json'), JSON.stringify(config, null, 2));
  for (const id of Object.keys(apps)) {
    fs.mkdirSync(path.join(dir, 'apps', id), { recursive: true });
    fs.writeFileSync(path.join(dir, 'apps', id, 'secret'), `${newToken()}\n`, { mode: 0o600 });
  }
  return config;
}

/** A browser: cookies per origin, redirects followed by hand, the tunnel's headers on every request. */
function browser({ ip = '203.0.113.7', userAgent = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)', tunnel = true } = {}) {
  const jar = new Map(); // origin -> Map(name -> value)
  const cookiesOf = (origin) => jar.get(origin) || jar.set(origin, new Map()).get(origin);

  function store(origin, res) {
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attrs] = line.split(';');
      const i = pair.indexOf('=');
      const name = pair.slice(0, i).trim();
      const value = pair.slice(i + 1).trim();
      const maxAge = attrs.map((a) => a.trim()).find((a) => /^max-age=/i.test(a));
      if (maxAge && Number(maxAge.split('=')[1]) <= 0) cookiesOf(origin).delete(name);
      else cookiesOf(origin).set(name, value);
    }
  }

  /** One request, no redirects followed. `site` is what Sec-Fetch-Site would say. */
  async function request(url, { method = 'GET', headers = {}, body, navigate = method === 'GET', site = 'none', dest } = {}) {
    const u = new URL(url);
    const h = {
      'user-agent': userAgent,
      ...(tunnel ? { 'cf-ray': '8f0000000000-GRU', 'cf-connecting-ip': ip } : {}),
      'sec-fetch-site': site,
      'sec-fetch-mode': navigate ? 'navigate' : 'cors',
      'sec-fetch-dest': dest || (navigate ? 'document' : 'empty'),
      accept: navigate ? 'text/html,application/xhtml+xml' : 'application/json',
      ...headers,
    };
    const cookies = [...cookiesOf(u.origin)].map(([k, v]) => `${k}=${v}`).join('; ');
    if (cookies && headers.cookie === undefined) h.cookie = cookies;
    for (const [k, v] of Object.entries(h)) if (v === undefined || v === null) delete h[k];
    const res = await fetch(u, { method, headers: h, body, redirect: 'manual' });
    store(u.origin, res);
    const text = await res.text();
    return { status: res.status, location: res.headers.get('location'), headers: res.headers, text, url: u.href };
  }

  /** A navigation that follows redirects across origins, as a browser does. Returns every hop and the last answer. */
  async function open(url, options = {}) {
    const hops = [];
    let current = new URL(url);
    let r = await request(current.href, options);
    hops.push(r);
    while ([301, 302, 303, 307, 308].includes(r.status) && hops.length < 20) {
      const nextUrl = new URL(r.location, current);
      const site = nextUrl.origin === current.origin ? 'same-origin' : 'cross-site';
      current = nextUrl;
      r = await request(current.href, { site, headers: options.headers });
      hops.push(r);
    }
    return { ...r, hops };
  }

  /** Posts the sign-in form at the hub and follows where it leads. */
  async function signIn(hubOrigin, user, password, next = '/') {
    const r = await request(`${hubOrigin}/signin`, {
      method: 'POST',
      site: 'same-origin',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: hubOrigin },
      body: new URLSearchParams({ user, password, next }).toString(),
    });
    if (r.status !== 303) return { ...r, hops: [r] };
    const rest = await open(new URL(r.location, hubOrigin).href, { site: 'same-origin' });
    return { ...rest, hops: [r, ...rest.hops] };
  }

  return { request, open, signIn, jar, cookie: (origin, name) => cookiesOf(origin).get(name), setCookie: (origin, name, value) => cookiesOf(origin).set(name, value), clear: (origin) => jar.delete(origin) };
}

/** A clock the test moves by hand. */
function clock(start = Date.UTC(2026, 11, 14, 12, 0, 0)) {
  let t = start;
  const now = () => t;
  now.advance = (ms) => { t += ms; };
  now.set = (ms) => { t = ms; };
  return now;
}

/** A handler that answers with the account it saw. */
const whoami = (req, res) => {
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify({ account: req.account || null, path: req.url }));
};

module.exports = { tempDir, listen, writeInstallation, browser, clock, whoami };
