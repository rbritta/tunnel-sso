'use strict';
// The hub: the password page, the root session, and the authorization server the installation's apps sign in
// through. It lives inside one app (the one installed on the phone) and protects that app's pages too.

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { loadConfig, allowedAt, originsOf } = require('./config');
const crypto = require('node:crypto');
const timers = require('node:timers/promises');
const { accountStore, lockStore, verifyPassword, prepareDecoy, isOutdated, ROOT_LIFETIME } = require('./accounts');
const { STRINGS, SECURITY_HEADERS, checkColors, fill, pageCsp, signinPage, noticePage } = require('./pages');
const { isLocal, isPage, clientIp, addressKey, deviceOf, safeNext, readCookie, cookie } = require('./request');
const { makeProtect } = require('./guard');
const { loggerFor } = require('./usage');
const { isToken, newToken, sha256, challengeOf, safeEqual, readBody, readJson, sendJson, sendText, redirect, writeFileAtomic, privateFile } = require('./util');

const CODE_LIFETIME = 30000;
const ROTATE_GRACE = 120000;
const FORM_LIMIT = 4096;
const HUB_RESERVED = ['/signin', '/signout'];

const SCHEMA = `
PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS code (
  hash TEXT PRIMARY KEY, root TEXT NOT NULL, user TEXT NOT NULL, app TEXT NOT NULL,
  challenge TEXT NOT NULL, state TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS app_session (
  hash TEXT PRIMARY KEY, root TEXT NOT NULL, user TEXT NOT NULL, app TEXT NOT NULL, expires INTEGER NOT NULL,
  created INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS code_expires ON code (expires);
CREATE INDEX IF NOT EXISTS app_session_root ON app_session (root);
CREATE INDEX IF NOT EXISTS app_session_expires ON app_session (expires);
`;

/** Opens `<dir>/hub.db`, the authorization codes and the app sessions. */
function openHubDb(dir) {
  const file = path.join(dir, 'hub.db');
  privateFile(file);
  const db = new DatabaseSync(file);
  db.exec(SCHEMA);
  if (!db.prepare("SELECT value FROM meta WHERE key = 'version'").get()) db.prepare("INSERT INTO meta (key, value) VALUES ('version', '1')").run();
  return db;
}

/** When the installation first ran with a previous cookie name (ms), kept in `meta` so a restart does not move it. */
function previousSince(db, name, t) {
  db.prepare('INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)').run(`previous since ${name}`, String(t));
  return Number(db.prepare('SELECT value FROM meta WHERE key = ?').get(`previous since ${name}`).value);
}

/** The secret an app shows the hub: `<dir>/apps/<id>/secret`. Null when missing or malformed. */
function readSecret(dir, appId) {
  try {
    const s = fs.readFileSync(path.join(dir, 'apps', appId, 'secret'), 'utf8').trim();
    return isToken(s) ? s : null;
  } catch {
    return null;
  }
}

const sleep = (ms, signal) => timers.setTimeout(ms, undefined, { signal });

/**
 * The hub of an installation. Options: `dir` (the installation), `config` (overrides of tunnel-sso.json),
 * `insecureOrigins`, `strings` and `colors` (the pages), `now`, `log`.
 */
function hub({ dir, config: overrides, insecureOrigins, strings: words, colors = {}, now = Date.now, log = (line) => console.error(line), wait = sleep } = {}) {
  if (!dir) throw new TypeError('hub({ dir }): dir is the installation directory');
  const config = loadConfig(dir, { config: overrides, insecureOrigins });
  checkColors(colors);
  const strings = { ...STRINGS, ...words };
  const say = (line) => log(`tunnel-sso ${config.name}: ${line}`);
  const accounts = accountStore(dir, { allowed: (user) => config.accounts.includes(user), now });
  const locks = lockStore(path.join(dir, 'accounts.locks.json'), { now, log: say });
  prepareDecoy().catch(() => {}); // so the first unknown user does not pay for making it
  const deviceCookie = `__Host-${config.name}-device`;
  const appOrigins = Object.values(config.apps).map((a) => a.origin);
  const origins = originsOf(config);
  const usage = config.usage ? loggerFor(config.usage.db, { now, log }) : null;
  let db = null;
  const stop = new AbortController(); // close() ends the waits in progress
  const database = () => db || (db = openHubDb(dir));
  const hubCookie = { name: config.cookies.hub, domain: null, current: true };
  /* A previous name reads only sessions created before the hub first ran with it: nothing issues a session under a
     previous name, so a newer one there was planted (a sibling subdomain can set a cookie for the parent domain). */
  const candidates = [hubCookie, ...config.cookies.previous.hub.map((c) => ({ ...c, since: previousSince(database(), c.name, now()) }))];
  const rotated = new Map(); // a previous-name root's hash -> the token that replaced it, for the requests in flight

  const page = (res, status, html, headers = {}) => {
    res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...SECURITY_HEADERS, 'content-security-policy': pageCsp(appOrigins), ...headers });
    res.end(html);
  };
  const signin = (res, status, { error = '', user = '', next = '/' } = {}, headers = {}) => page(res, status,
    signinPage({ title: config.hub.title || config.title, icon: config.icon, user, next, error, strings, colors }), headers);
  const notice = (res, status, title, text, link = null, linkText = '') => page(res, status,
    noticePage({ title, text, link, linkText, icon: config.icon, strings, colors }));

  /** The root session of the request: the current cookie first, then the previous names, the first that is valid. */
  function rootFromRequest(req) {
    for (const c of candidates) {
      const token = readCookie(req, c.name);
      const session = accounts.rootOf(token);
      if (session && (c.current || session.created < c.since)) return { session, token, cookie: c };
    }
    return null;
  }

  /**
   * A root found under a previous name moves to the current name with a new token (the old one was readable by every
   * subdomain): the app sessions follow it, and the old token lasts two more minutes for the requests already on
   * their way, which get the same new token.
   */
  function upgrade(found) {
    if (!found || found.cookie.current) return [];
    const t = now();
    for (const [h, r] of rotated) if (r.until <= t) rotated.delete(h);
    let r = rotated.get(found.session.hash);
    if (!r) {
      const { user, device, ip, created, expires } = found.session;
      const fresh = accounts.openRoot(user, { device, ip, created, expires });
      database().prepare('UPDATE app_session SET root = ? WHERE root = ?').run(fresh.session.hash, found.session.hash);
      accounts.endRootAt(found.session.hash, t + ROTATE_GRACE);
      r = { token: fresh.token, until: t + ROTATE_GRACE };
      rotated.set(found.session.hash, r);
    }
    const left = (found.session.expires - t) / 1000;
    return [cookie(config.cookies.hub, r.token, left), cookie(found.cookie.name, '', 0, { domain: found.cookie.domain })];
  }

  /** Deletes expired codes and sessions, and app sessions whose root is gone. On write paths only. */
  function cleanup() {
    const d = database();
    const t = now();
    d.prepare('DELETE FROM code WHERE expires <= ?').run(t);
    d.prepare('DELETE FROM app_session WHERE expires <= ?').run(t);
    const roots = JSON.stringify(accounts.sessions().map((s) => s.hash));
    d.prepare('DELETE FROM app_session WHERE root NOT IN (SELECT value FROM json_each(?))').run(roots);
  }

  /** Ends root sessions and every app session that came from them. */
  function endRoots(hashes) {
    if (!hashes.length) return;
    accounts.endRoots(hashes);
    const d = database();
    for (const h of hashes) d.prepare('DELETE FROM app_session WHERE root = ?').run(h);
  }

  const appTitle = (id) => (config.apps[id] && config.apps[id].title) || id;

  // ── the device cookie ──

  /**
   * After a right password, the browser gets a device cookie: `<user>.<nonce>.<mac>`, signed with `device.key`. It
   * opens nothing; at the next sign-in of that user from that browser it gives a turn and a counter of its own, so an
   * attack on the account or a lock on the household's address does not keep the family out.
   */
  let deviceSecret = null;
  function deviceKey() {
    if (deviceSecret) return deviceSecret;
    const file = path.join(dir, 'device.key');
    try { deviceSecret = Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'base64url'); } catch { /* made below */ }
    if (!deviceSecret || deviceSecret.length < 32) {
      deviceSecret = crypto.randomBytes(32);
      writeFileAtomic(file, `${deviceSecret.toString('base64url')}\n`);
    }
    return deviceSecret;
  }
  // the MAC covers the user's epoch (last password, last revocation): a new password or a revoke ends the trust
  const mac = (text, user) => crypto.createHmac('sha256', deviceKey()).update(`device\0${accounts.epochOf(user)}\0${text}`).digest('base64url');
  const newDevice = (user) => { const body = `${user}.${newToken().slice(0, 22)}`; return `${body}.${mac(body, user)}`; };
  /** The device's nonce when the request carries a valid device cookie for `user`, else null. */
  function deviceOfUser(req, user) {
    const value = readCookie(req, deviceCookie);
    const m = /^([a-z0-9._-]{1,64})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/.exec(String(value || ''));
    if (!m || m[1] !== user || !accounts.epochOf(user) || !safeEqual(m[3], mac(`${m[1]}.${m[2]}`, user))) return null;
    return m[2];
  }

  // ── the sign-in page ──

  async function signinRoute(req, res, url) {
    if (req.method === 'GET' || req.method === 'HEAD') {
      req.resume();
      const next = safeNext(url.searchParams.get('next'), HUB_RESERVED);
      const found = rootFromRequest(req);
      if (found) return redirect(res, next, upgrade(found));
      return signin(res, 200, { next });
    }
    if (req.method !== 'POST') { req.resume(); return signin(res, 405, { error: strings.badForm }, { allow: 'GET, POST' }); }
    const h = req.headers;
    if (h['sec-fetch-site'] === 'cross-site' || (h.origin !== undefined && h.origin !== config.hub.origin)) {
      req.resume();
      return signin(res, 403, { error: strings.otherSite });
    }
    if (!/^application\/x-www-form-urlencoded\b/i.test(String(h['content-type'] || ''))) {
      req.resume();
      return signin(res, 415, { error: strings.badForm });
    }
    let fields;
    try { fields = new URLSearchParams(await readBody(req, FORM_LIMIT)); } catch (err) {
      return signin(res, err.status || 400, { error: strings.badForm });
    }
    const user = String(fields.get('user') || '').trim().toLowerCase().slice(0, 64);
    const password = String(fields.get('password') || '').slice(0, 256);
    const next = safeNext(fields.get('next'), HUB_RESERVED);
    const ip = clientIp(req) || 'unknown';
    if (!config.accounts.includes(user) && accounts.passwordOf(user)) {
      say(`${user} has a password but is not in this hub's accounts: if it was just added with "tunnel-sso accounts --add", restart the hub`);
    }
    const turn = locks.begin({ ip: addressKey(ip), user, device: deviceOfUser(req, user) });
    if (turn.locked) {
      const minutes = Math.max(1, Math.ceil((turn.locked - now()) / 60000));
      return signin(res, 429, { error: fill(strings.locked, { minutes }), user, next }, { 'retry-after': String(minutes * 60) });
    }
    if (turn.busy) return signin(res, 429, { error: strings.busy, user, next }, { 'retry-after': '3' });
    let right;
    let stored = null;
    try {
      stored = config.accounts.includes(user) ? accounts.passwordOf(user) : null;
      right = (await verifyPassword(password, stored, { priority: turn.trusted })) && !!stored;
    } catch (err) {
      turn.release();
      if (err.busy) return signin(res, 503, { error: strings.busy, user, next }, { 'retry-after': '10' });
      throw err;
    }
    const device = deviceOf(h['user-agent']);
    if (!right) {
      const delay = locks.failed(turn);
      try {
        if (delay) await wait(delay, stop.signal); // the turn is held through the wait, even if the client hangs up
      } finally { turn.release(); }
      say(`wrong password from ${ip} (${device || 'unknown device'})${turn.trusted ? ', a device this user signed in from before' : ''}`);
      return signin(res, 401, { error: strings.wrongPassword, user, next });
    }
    locks.succeeded(turn);
    if (isOutdated(stored)) accounts.rehash(user, password).catch((err) => say(`the password of ${user} was not hashed again: ${err.message}`));
    const { token, session: fresh } = accounts.openRoot(user, { device, ip });
    // the same browser signing in again (a second tab left at the form): the root it had ends, and its app sessions
    // of this user move to the new one, so one sign-out still ends every app of this browser
    const before = candidates.map((c) => readCookie(req, c.name)).filter(isToken).map(sha256).filter((x) => x !== fresh.hash);
    if (before.length) {
      const d = database();
      for (const x of before) d.prepare('UPDATE app_session SET root = ? WHERE root = ? AND user = ?').run(fresh.hash, x, user);
      endRoots(before);
    }
    say(`${user} signed in from ${ip} (${device || 'unknown device'})`);
    const cookies = [cookie(config.cookies.hub, token, ROOT_LIFETIME / 1000), cookie(deviceCookie, newDevice(user), ROOT_LIFETIME / 1000)];
    for (const c of config.cookies.previous.hub) if (readCookie(req, c.name) !== null) cookies.push(cookie(c.name, '', 0, { domain: c.domain }));
    return redirect(res, next, cookies);
  }

  function signoutRoute(req, res) {
    req.resume();
    if (req.method !== 'POST') return sendText(res, 405, 'POST only.', { allow: 'POST' });
    const h = req.headers;
    if (h['sec-fetch-site'] === 'cross-site' || (h.origin !== undefined && h.origin !== config.hub.origin)) return sendText(res, 403, strings.otherSite);
    const hashes = candidates.map((c) => readCookie(req, c.name)).filter(isToken).map(sha256);
    endRoots(hashes);
    return redirect(res, '/signin', candidates.map((c) => cookie(c.name, '', 0, { domain: c.domain })));
  }

  // ── the authorization server ──

  function authorizeRoute(req, res, url) {
    req.resume();
    if (req.method !== 'GET') return sendText(res, 405, 'GET only.', { allow: 'GET' });
    const p = url.searchParams;
    const names = ['client_id', 'redirect_uri', 'code_challenge', 'code_challenge_method', 'state'];
    const appId = p.get('client_id');
    const app = Object.hasOwn(config.apps, appId) ? config.apps[appId] : null;
    if (p.getAll('client_id').length === 1 && !app) {
      return sendText(res, 400, `The app "${String(appId).slice(0, 32)}" is not in this hub's configuration: if it was just added, restart the hub.`);
    }
    if (names.some((k) => p.getAll(k).length !== 1) || p.get('redirect_uri') !== `${app.origin}/sso/back`
      || p.get('code_challenge_method') !== 'S256' || !isToken(p.get('state')) || !isToken(p.get('code_challenge'))) {
      return sendText(res, 400, 'Invalid authorization request.');
    }
    const found = rootFromRequest(req); // only the cookie: the machine's own bypass never authorizes anyone
    if (!found) return redirect(res, `/signin?next=${encodeURIComponent(url.pathname + url.search)}`);
    if (!allowedAt(config, appId, found.session.user)) {
      return notice(res, 403, appTitle(appId), fill(strings.notAllowed, { user: found.session.user, app: appTitle(appId) }));
    }
    cleanup();
    const code = newToken();
    database().prepare('INSERT INTO code (hash, root, user, app, challenge, state, expires) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(sha256(code), found.session.hash, found.session.user, appId, p.get('code_challenge'), p.get('state'), now() + CODE_LIFETIME);
    const back = new URL(`${app.origin}/sso/back`);
    back.searchParams.set('code', code);
    back.searchParams.set('state', p.get('state'));
    return redirect(res, back.href, upgrade(found), { 'referrer-policy': 'no-referrer' });
  }

  /** The back channel: loopback only, and the app's own secret. */
  async function internalRoute(req, res, url) {
    if (req.method !== 'POST') { req.resume(); return sendJson(res, 405, { error: 'POST only' }, { allow: 'POST' }); }
    if (!isLocal(req)) { req.resume(); return sendJson(res, 403, { error: 'internal endpoint' }); }
    let body;
    try { body = await readJson(req, 4096); } catch (err) { return sendJson(res, err.status || 400, { error: err.message }); }
    const appId = typeof body.client_id === 'string' ? body.client_id : '';
    const app = Object.hasOwn(config.apps, appId) ? config.apps[appId] : null;
    if (!app) return sendJson(res, 403, { error: `app "${appId.slice(0, 32)}" is not in this hub's configuration: if it was just added, restart the hub` });
    const secret = readSecret(dir, appId);
    if (!secret || !safeEqual(req.headers.authorization, `Bearer ${secret}`)) return sendJson(res, 403, { error: `wrong secret for app "${appId}": the app and the hub must read the same ${path.join('apps', appId, 'secret')}` });

    if (url.pathname === '/sso/session') {
      const s = isToken(body.token) ? database().prepare('SELECT * FROM app_session WHERE hash = ? AND expires > ?').get(sha256(body.token), now()) : null;
      const root = s && s.app === appId ? accounts.rootByHash(s.root) : null;
      const ok = root && root.user === s.user && allowedAt(config, appId, s.user);
      return sendJson(res, 200, { session: ok ? { user: s.user, expires: s.expires, created: s.created } : null });
    }
    if (url.pathname === '/sso/signout') {
      const s = isToken(body.token) ? database().prepare('SELECT root FROM app_session WHERE hash = ? AND app = ?').get(sha256(body.token), appId) : null;
      if (s) endRoots([s.root]);
      return sendJson(res, 200, { ok: true });
    }
    if (url.pathname !== '/sso/token') return sendJson(res, 404, { error: 'not found' });

    if (!isToken(body.code)) return sendJson(res, 400, { error: 'invalid code' });
    const d = database();
    const codeHash = sha256(body.code);
    d.exec('BEGIN IMMEDIATE');
    try {
      const c = d.prepare('SELECT * FROM code WHERE hash = ? AND expires > ?').get(codeHash, now());
      d.prepare('DELETE FROM code WHERE hash = ?').run(codeHash); // used once, right or wrong
      const root = c ? accounts.rootByHash(c.root) : null;
      const valid = c && root && root.user === c.user && c.app === appId && allowedAt(config, appId, c.user)
        && body.redirect_uri === `${app.origin}/sso/back` && isToken(body.verifier) && isToken(body.state)
        && safeEqual(c.challenge, challengeOf(body.verifier)) && safeEqual(c.state, body.state);
      if (!valid) {
        d.exec('COMMIT');
        return sendJson(res, 400, { error: 'invalid or expired code' });
      }
      const token = newToken();
      d.prepare('INSERT INTO app_session (hash, root, user, app, expires, created) VALUES (?, ?, ?, ?, ?, ?)').run(sha256(token), c.root, c.user, appId, root.expires, now());
      d.exec('COMMIT');
      return sendJson(res, 200, { token, expires: root.expires, user: c.user });
    } catch (err) {
      try { d.exec('ROLLBACK'); } catch { /* the transaction already ended */ }
      throw err;
    }
  }

  /** Answers the login routes (sign in, sign out, the authorization server); false for anything else. */
  async function routes(req, res, url = new URL(req.url, 'http://host.invalid')) {
    switch (url.pathname) {
      case '/signin': await signinRoute(req, res, url); return true;
      case '/signout': signoutRoute(req, res); return true;
      case '/sso/authorize': authorizeRoute(req, res, url); return true;
      case '/sso/token':
      case '/sso/session':
      case '/sso/signout': await internalRoute(req, res, url); return true;
      default: return false;
    }
  }

  /** The root session of a request: `{ user, device, ip, created, expires, cookies }`, or null. */
  async function session(req) {
    const found = rootFromRequest(req);
    if (!found) return null;
    const { user, device, ip, created, expires } = found.session;
    return { user, device, ip, created, expires, cookies: upgrade(found) };
  }

  /** Logs a request with an account in the access log, as `protect` does. */
  function track(req, res, user, url = new URL(req.url, 'http://host.invalid')) {
    if (!usage || !user) return;
    usage.track({ installation: config.name, app: config.hub.id, user, req, res, page: isPage(req), path: url.pathname + (config.usage.query ? url.search : '') });
  }

  // no `allowed`: a root session of an account not in `accounts` is never found (rootOf)
  const side = { routes, session, track, origins, strings, log: say };

  return {
    config,
    /** Wraps a `node:http` handler: the hub's own pages behind the login, and the login routes. */
    protect: (handler, options) => makeProtect(side, handler, options),
    routes,
    session,
    track,
    accounts: {
      setPassword: (user, password) => accounts.setPassword(user, password).then(() => cleanup()),
      users: accounts.users,
      sessions: () => accounts.sessions().map(({ user, device, ip, created, expires }) => ({ user, device, ip, created, expires })),
      revoke: (user) => { const ended = accounts.revoke(user); if (ended.length) endRoots(ended); return ended.length; },
    },
    /** Closes the hub's database and its handle on the access log (which writes what it kept in memory). */
    close() {
      stop.abort(); // a wrong password's wait ends now, not seconds after the process wanted to exit
      if (usage) usage.close();
      if (db) { db.close(); db = null; }
    },
  };
}

module.exports = { hub, openHubDb, readSecret, previousSince, CODE_LIFETIME, ROTATE_GRACE };
