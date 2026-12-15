'use strict';
// An app of the installation: its own cookie, obtained from the hub by an authorization code with PKCE, and checked
// with the hub over loopback at most once a minute. Section 5 of docs/spec.md.

const path = require('node:path');
const timers = require('node:timers/promises');
const { DatabaseSync } = require('node:sqlite');
const { loadConfig, allowedAt, originsOf, appCookieName, ConfigError } = require('./config');
const { STRINGS, SECURITY_HEADERS, checkColors, fill, noticePage } = require('./pages');
const { isPage, safeNext, readCookie, cookie } = require('./request');
const { makeProtect, RESERVED } = require('./guard');
const { readSecret, previousSince } = require('./hub');
const { loggerFor } = require('./usage');
const { isToken, newToken, sha256, challengeOf, sendJson, redirect, closest, privateFile } = require('./util');

const PENDING_LIFETIME = 15 * 60000;
const PENDING_PER_BROWSER = 10; // sign-ins in progress one browser keeps (one per tab)
const PENDING_MAX = 2000;       // and the whole table: anyone can start a sign-in, so it has a ceiling
const CHECK_CACHE_MS = 60000;
const GRACE_MS = 15 * 60000;
const CACHE_MAX = 500;
const RETRIES = [0, 700, 1500, 2500, 3500];
const CALL_TIMEOUT_MS = 5000;
const CALL_BUDGET_MS = 10000; // a call with retries gives up after this, however the attempts went
const QUICK_TIMEOUT_MS = 1500; // a single attempt, when an earlier answer can stand in
const HUB_DOWN_MS = 10000; // after the hub did not answer, checks with an earlier answer use it at once for this long

const hubDown = () => Object.assign(new Error('the hub did not answer'), { code: 'TUNNEL_SSO_HUB_DOWN' });
const pause = (ms, signal) => timers.setTimeout(ms, undefined, { signal });

/**
 * One app of an installation. Options: `dir`, `id`, `config` (overrides), `insecureOrigins`, `strings`, `colors`,
 * `fetch` and `sleep` (tests), `now`, `log`.
 */
function app({ dir, id, config: overrides, insecureOrigins, strings: words, colors = {}, fetch: fetchImpl = globalThis.fetch,
  sleep = pause, now = Date.now, log = (line) => console.error(line) } = {}) {
  if (!dir) throw new TypeError('app({ dir, id }): dir is the installation directory');
  const config = loadConfig(dir, { config: overrides, insecureOrigins });
  if (!Object.hasOwn(config.apps, id)) {
    const near = closest(String(id), Object.keys(config.apps));
    throw new ConfigError(`app "${id}" is not in the installation "${config.name}"${near ? ` (did you mean "${near}"?)` : ''}; add it with "tunnel-sso app add"`);
  }
  if (!readSecret(dir, id)) throw new ConfigError(`the secret of app "${id}" is missing or malformed: ${path.join(dir, 'apps', id, 'secret')}`);
  checkColors(colors);
  const strings = { ...STRINGS, ...words };
  const say = (line) => log(`tunnel-sso ${config.name}/${id}: ${line}`);
  const origin = config.apps[id].origin;
  const back = `${origin}/sso/back`;
  const title = config.apps[id].title || id;
  const names = {
    session: appCookieName(config.cookies.app, id),
    login: `__Host-${id}-login`,
    next: `__Host-${id}-next`,
    again: `__Host-${id}-again`,
  };
  const usage = config.usage ? loggerFor(config.usage.db, { now, log }) : null;
  const checked = new Map(); // token hash -> { session, at }
  const inflight = new Map(); // token hash -> the check with the hub in progress
  const stop = new AbortController(); // close() ends the calls in progress
  let downUntil = 0;

  let db = null;
  function database() {
    if (db) return db;
    const file = path.join(dir, 'apps', id, 'client.db');
    privateFile(file);
    db = new DatabaseSync(file);
    db.exec(`PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS pending (hash TEXT NOT NULL, state TEXT NOT NULL, verifier TEXT NOT NULL, next TEXT NOT NULL,
        expires INTEGER NOT NULL, PRIMARY KEY (hash, state));
      CREATE INDEX IF NOT EXISTS pending_expires ON pending (expires);`);
    return db;
  }

  /* As at the hub, a previous name reads only sessions created before this app first ran with it: a newer one there
     was planted by a sibling subdomain. */
  const candidates = [{ name: names.session, domain: null, current: true },
    ...config.cookies.previous.app.map((p) => {
      const name = appCookieName(p.name, id);
      return { name, domain: p.domain, since: previousSince(database(), name, now()) };
    })];

  /**
   * A call to the hub over loopback. Network errors and 5xx are retried for up to 10 s, or tried `once` (when an
   * earlier answer can stand in); a 4xx is final and carries the hub's reason. The code exchange is used up by the
   * hub's first answer, so it is tried again only when the connection was refused (nothing reached the hub).
   */
  async function call(route, body, { once = false } = {}) {
    const repeatable = route !== 'token';
    const secret = readSecret(dir, id);
    if (!secret) throw new ConfigError(`the secret of app "${id}" is missing: ${path.join(dir, 'apps', id, 'secret')}`);
    const deadline = performance.now() + CALL_BUDGET_MS;
    for (const ms of once ? [0] : RETRIES) {
      if (ms) {
        try { await sleep(ms, stop.signal); } catch { break; }
      }
      const left = deadline - performance.now();
      if (stop.signal.aborted || left <= 0) break;
      let r;
      try {
        r = await fetchImpl(`${config.hub.internal}/sso/${route}`, {
          method: 'POST',
          headers: { authorization: `Bearer ${secret}`, 'content-type': 'application/json' },
          body: JSON.stringify({ ...body, client_id: id }),
          signal: AbortSignal.any([stop.signal, AbortSignal.timeout(Math.min(once ? QUICK_TIMEOUT_MS : CALL_TIMEOUT_MS, left))]),
          redirect: 'error',
        });
      } catch (err) {
        if (!repeatable && !(err && err.cause && err.cause.code === 'ECONNREFUSED')) break;
        continue;
      }
      if (r.ok) { downUntil = 0; return r.json(); }
      if (r.status < 500) {
        let why = '';
        try { why = String((await r.json()).error || ''); } catch { /* not JSON */ }
        throw Object.assign(new Error(`the hub refused /sso/${route} (${r.status})${why ? `: ${why}` : ''}`), { status: r.status });
      }
      await r.body?.cancel();
      if (!repeatable) break;
    }
    downUntil = now() + HUB_DOWN_MS;
    throw hubDown();
  }

  /**
   * Checks a token with the hub, one check per token at a time; an answer counts for 60 s. With the hub down, an
   * answer from the last 15 minutes still counts: the hub gets one quick try, and after a failure none for 10 s.
   */
  async function check(token) {
    const key = sha256(token);
    const cached = checked.get(key);
    const t = now();
    const alive = !!cached && cached.session.expires > t;
    if (alive && t - cached.at < CHECK_CACHE_MS) return cached.session;
    const graceful = alive && t - cached.at < GRACE_MS;
    if (graceful && t < downUntil) return cached.session;
    let pending = inflight.get(key);
    if (!pending) {
      pending = call('session', { token }, { once: graceful || t < downUntil }).finally(() => inflight.delete(key));
      inflight.set(key, pending);
    }
    let s;
    try {
      s = (await pending).session;
    } catch (err) {
      if (err.code === 'TUNNEL_SSO_HUB_DOWN' && graceful) return cached.session;
      throw err;
    }
    checked.delete(key);
    if (!s || typeof s.user !== 'string') return null;
    const session = { user: s.user, expires: Number(s.expires), created: Number(s.created) || 0 };
    checked.set(key, { session, at: t });
    while (checked.size > CACHE_MAX) checked.delete(checked.keys().next().value);
    return session;
  }

  /**
   * The session of a request: `{ user, expires, cookies }`, or null. Throws `TUNNEL_SSO_HUB_DOWN` when the hub does
   * not answer and nothing recent vouches for the session.
   */
  async function session(req) {
    for (const c of candidates) {
      const token = readCookie(req, c.name);
      if (!isToken(token)) continue;
      const s = await check(token);
      if (!s) continue;
      if (!c.current && !(s.created < c.since)) {
        say(`a session under the previous cookie ${c.name} was created after the move to ${names.session}; it was ignored (planted?)`);
        continue;
      }
      const cookies = c.current ? [] : [cookie(names.session, token, (s.expires - now()) / 1000), cookie(c.name, '', 0, { domain: c.domain })];
      return { user: s.user, expires: s.expires, cookies };
    }
    return null;
  }

  const page = (res, status, html) => {
    res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...SECURITY_HEADERS, 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'" });
    res.end(html);
  };
  const signinLink = (next) => (next && next !== '/' ? `/signin?next=${encodeURIComponent(next)}` : '/signin');
  const expired = (res, next) => page(res, 400, noticePage({ title, text: strings.expired, link: signinLink(next), linkText: strings.signIn, strings, colors }));
  const unavailable = (res, next) => page(res, 503, noticePage({ title: strings.unavailableTitle, text: strings.unavailable, link: signinLink(next), linkText: strings.tryAgain, strings, colors }));

  // ── the login routes ──

  function signinRoute(req, res, url) {
    req.resume();
    if (req.method !== 'GET' && req.method !== 'HEAD') return sendJson(res, 405, { error: 'GET only' }, { allow: 'GET' });
    const t = now();
    const current = readCookie(req, names.login);
    const token = isToken(current) ? current : newToken(); // two tabs signing in at once share it
    const verifier = newToken();
    const state = newToken();
    const next = safeNext(url.searchParams.get('next'), RESERVED);
    const d = database();
    const hash = sha256(token);
    d.prepare('DELETE FROM pending WHERE expires <= ?').run(t);
    d.prepare('DELETE FROM pending WHERE hash = ? AND rowid NOT IN (SELECT rowid FROM pending WHERE hash = ? ORDER BY expires DESC LIMIT ?)')
      .run(hash, hash, PENDING_PER_BROWSER - 1);
    const kept = d.prepare('SELECT count(*) AS n FROM pending').get().n;
    if (kept >= PENDING_MAX) d.prepare('DELETE FROM pending WHERE rowid IN (SELECT rowid FROM pending ORDER BY expires LIMIT ?)').run(kept - PENDING_MAX + 1);
    d.prepare('INSERT INTO pending (hash, state, verifier, next, expires) VALUES (?, ?, ?, ?, ?)').run(hash, state, verifier, next, t + PENDING_LIFETIME);
    const authorize = new URL('/sso/authorize', config.hub.origin);
    for (const [k, v] of Object.entries({ client_id: id, redirect_uri: back, code_challenge: challengeOf(verifier), code_challenge_method: 'S256', state })) {
      authorize.searchParams.set(k, v);
    }
    return redirect(res, authorize.href, [
      cookie(names.login, token, PENDING_LIFETIME / 1000),
      cookie(names.next, encodeURIComponent(next), next === '/' ? 0 : PENDING_LIFETIME / 1000),
    ]);
  }

  async function backRoute(req, res, url) {
    req.resume();
    if (req.method !== 'GET') return sendJson(res, 405, { error: 'GET only' }, { allow: 'GET' });
    const token = readCookie(req, names.login);
    const states = url.searchParams.getAll('state');
    const codes = url.searchParams.getAll('code');
    let row = null;
    if (isToken(token) && states.length === 1) {
      const d = database();
      d.exec('BEGIN IMMEDIATE');
      try {
        row = d.prepare('SELECT * FROM pending WHERE hash = ? AND state = ? AND expires > ?').get(sha256(token), states[0], now()) || null;
        if (row) d.prepare('DELETE FROM pending WHERE hash = ? AND state = ?').run(sha256(token), states[0]);
        d.exec('COMMIT');
      } catch (err) {
        try { d.exec('ROLLBACK'); } catch { /* already ended */ }
        throw err;
      }
    }
    if (!row) {
      // F5, the back button, an expired sign-in: someone already in goes to the page; the rest start over once
      let next = '/';
      try { next = safeNext(decodeURIComponent(readCookie(req, names.next) || ''), RESERVED); } catch { /* a mangled cookie: the root */ }
      let inside = null;
      try { inside = await session(req); } catch { /* the hub is down: start over */ }
      if (inside) return redirect(res, next, [cookie(names.next, '', 0), ...inside.cookies]);
      if (readCookie(req, names.again) === null) return redirect(res, signinLink(next), [cookie(names.again, '1', 60)]);
      return expired(res, next);
    }
    if (codes.length !== 1 || !isToken(codes[0])) return expired(res, row.next);
    let answer;
    try {
      answer = await call('token', { code: codes[0], verifier: row.verifier, state: row.state, redirect_uri: back });
    } catch (err) {
      if (err.code === 'TUNNEL_SSO_HUB_DOWN') return unavailable(res, row.next);
      if (err.status) return expired(res, row.next);
      throw err;
    }
    if (!isToken(answer.token) || typeof answer.user !== 'string') return expired(res, row.next);
    checked.set(sha256(answer.token), { session: { user: answer.user, expires: Number(answer.expires), created: now() }, at: now() });
    // the login cookie stays: another tab may be signing in with it. The next cookie goes if it was this sign-in's.
    const cookies = [cookie(names.session, answer.token, (Number(answer.expires) - now()) / 1000), cookie(names.again, '', 0)];
    if (readCookie(req, names.next) === encodeURIComponent(row.next)) cookies.push(cookie(names.next, '', 0));
    return redirect(res, row.next, cookies);
  }

  async function signoutRoute(req, res) {
    req.resume();
    if (req.method !== 'POST') return sendJson(res, 405, { error: 'POST only' }, { allow: 'POST' });
    const h = req.headers;
    if (h['sec-fetch-site'] === 'cross-site' || (h.origin !== undefined && h.origin !== origin)) return sendJson(res, 403, { error: strings.otherSite });
    const form = h['sec-fetch-mode'] === 'navigate' || h['sec-fetch-dest'] === 'document'
      || /^(application\/x-www-form-urlencoded|multipart\/form-data)\b/i.test(String(h['content-type'] || ''));
    for (const c of candidates) {
      const token = readCookie(req, c.name);
      if (!isToken(token)) continue;
      try {
        await call('signout', { token });
        checked.delete(sha256(token));
      } catch (err) {
        if (err.code !== 'TUNNEL_SSO_HUB_DOWN') { checked.delete(sha256(token)); say(`sign-out: ${err.message}`); continue; }
        // the session lives at the hub: saying "signed out" here while it stays open there would be a lie, and the
        // earlier answer stands, so the person goes on using the app until the hub is back
        say(`sign-out did not reach the hub: ${err.message}`);
        if (!form) return sendJson(res, 503, { error: strings.signoutFailed });
        return page(res, 503, noticePage({ title: strings.unavailableTitle, text: strings.signoutFailed, strings, colors }));
      }
    }
    const cookies = candidates.map((c) => cookie(c.name, '', 0, { domain: c.domain }));
    if (form) return redirect(res, '/', cookies);
    return sendJson(res, 200, { ok: true }, { 'set-cookie': cookies });
  }

  /** Answers the login routes (`/signin`, `/sso/back`, `/signout`); false for anything else. */
  async function routes(req, res, url = new URL(req.url, 'http://host.invalid')) {
    switch (url.pathname) {
      case '/signin': signinRoute(req, res, url); return true;
      case '/sso/back': await backRoute(req, res, url); return true;
      case '/signout': await signoutRoute(req, res); return true;
      default: return false;
    }
  }

  /** Logs a request with an account in the access log, as `protect` does. */
  function track(req, res, user, url = new URL(req.url, 'http://host.invalid')) {
    if (!usage || !user) return;
    usage.track({ installation: config.name, app: id, user, req, res, page: isPage(req), path: url.pathname + (config.usage.query ? url.search : '') });
  }

  const side = {
    routes, session, track, strings, log: say,
    origins: originsOf(config),
    allowed: (user) => allowedAt(config, id, user),
    notAllowed: (req, res, user) => {
      req.resume();
      say(config.accounts.includes(user) ? `${user} cannot open ${id}: not in its accounts`
        : `${user} cannot open ${id}: the account is not in this process's configuration (added after it started? restart it)`);
      return page(res, 403, noticePage({ title, text: fill(strings.notAllowed, { user, app: title }), strings, colors }));
    },
    unavailable: (req, res, url) => { req.resume(); return isPage(req) ? unavailable(res, safeNext(url.pathname + url.search, RESERVED)) : sendJson(res, 503, { error: 'the sign-in service did not answer' }); },
  };

  return {
    config,
    id,
    origin,
    /** Wraps a `node:http` handler: every page and call of this app behind the installation's login. */
    protect: (handler, options) => makeProtect(side, handler, options),
    routes,
    session,
    track,
    /** The cookie this app's session lives in. */
    cookieName: names.session,
    /** Ends the calls to the hub in progress, closes the app's database and its handle on the access log. */
    close() {
      stop.abort();
      if (usage) usage.close();
      if (db) { db.close(); db = null; }
      checked.clear();
    },
  };
}

module.exports = { app, PENDING_LIFETIME, CHECK_CACHE_MS, GRACE_MS, RETRIES };
