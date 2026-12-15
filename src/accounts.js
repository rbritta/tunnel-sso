'use strict';
// Accounts, passwords, root sessions and the brute-force counters. Sections 3 and 4 of docs/spec.md.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { USER } = require('./config');
const { newToken, isToken, sha256, writeFileAtomic } = require('./util');

const SCRYPT = { N: 65536, r: 8, p: 1, keylen: 64 };
const MAXMEM = 256 * 1024 * 1024;
const PASSWORD_MIN = 8;
const PASSWORD_MAX = 256;
const ROOT_LIFETIME = 365 * 24 * 3600 * 1000;

const LIMITS = {
  ip: { errors: 5, windowMs: 15 * 60000, lockMs: 15 * 60000 },
  user: { windowMs: 15 * 60000 },
  everyone: { errors: 30, windowMs: 60 * 60000 },
  delay: { stepMs: 400, maxMs: 2000 },
  scrypt: { running: 2, waiting: 20 },
};

// ── passwords ────────────────────────────────────────────────────────────────

let running = 0;
const queue = [];

/** scrypt with at most two at once (each takes 64 MB) and a short line; a full line fails with `busy`. */
function scrypt(password, salt, { N, r, p, keylen }) {
  return new Promise((resolve, reject) => {
    const start = () => {
      running++;
      crypto.scrypt(String(password).normalize('NFC'), salt, keylen, { N, r, p, maxmem: MAXMEM }, (err, key) => {
        running--;
        if (queue.length) queue.shift()();
        if (err) reject(err); else resolve(key);
      });
    };
    if (running < LIMITS.scrypt.running) start();
    else if (queue.length >= LIMITS.scrypt.waiting) reject(Object.assign(new Error('too many sign-ins at once'), { busy: true }));
    else queue.push(start);
  });
}

/** `scrypt$N$r$p$salt$key`, salt and key in base64url: the parameters travel with the hash, so they can grow. */
async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, SCRYPT);
  return ['scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString('base64url'), key.toString('base64url')].join('$');
}

let decoy = null;

/** Compares in constant time. With no stored hash, it pays the same scrypt against a decoy and answers false. */
async function verifyPassword(password, stored) {
  if (!stored) {
    if (!decoy) decoy = hashPassword(newToken()).catch((err) => { decoy = null; throw err; });
    await verifyPassword(password, await decoy);
    return false;
  }
  const [kind, N, r, p, salt, key] = String(stored).split('$');
  if (kind !== 'scrypt' || !salt || !key) return false;
  const expected = Buffer.from(key, 'base64url');
  const got = await scrypt(password, Buffer.from(salt, 'base64url'), { N: Number(N), r: Number(r), p: Number(p), keylen: expected.length });
  return got.length === expected.length && crypto.timingSafeEqual(got, expected);
}

function checkUser(user) {
  if (typeof user !== 'string' || !USER.test(user)) throw new Error(`"${user}" is not a valid user name (a-z, 0-9, dot, dash, underscore; up to 64)`);
}

function checkPassword(password) {
  const n = String(password ?? '').length;
  if (n < PASSWORD_MIN || n > PASSWORD_MAX) throw new Error(`a password has ${PASSWORD_MIN} to ${PASSWORD_MAX} characters`);
}

// ── the accounts file ────────────────────────────────────────────────────────

/**
 * `accounts.json`: users and root sessions. Read again whenever the file changed (the CLI writes it while the hub
 * runs), written whole or not at all, mode 0600. Expired sessions and sessions of removed users leave on write.
 */
function accountsFile(file, { now = Date.now } = {}) {
  let cache = null;
  let stamp = null;

  function read() {
    let st = null;
    try { st = fs.statSync(file); } catch { /* not created yet */ }
    const current = st ? `${st.mtimeMs}:${st.size}:${st.ino}` : 'none';
    if (cache && stamp === current) return cache;
    let data = { version: 1, users: {}, sessions: [] };
    if (st) {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      data = {
        version: 1,
        users: parsed.users && typeof parsed.users === 'object' ? parsed.users : {},
        sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
      };
    }
    data.byHash = new Map(data.sessions.map((s) => [s.hash, s]));
    cache = data;
    stamp = current;
    return data;
  }

  function write(data) {
    const t = now();
    const clean = {
      version: 1,
      users: data.users,
      sessions: data.sessions.filter((s) => s.expires > t && data.users[s.user]),
    };
    writeFileAtomic(file, `${JSON.stringify(clean, null, 1)}\n`);
    cache = null;
    return read();
  }

  /** Reads, lets `change` edit, writes. */
  function update(change) {
    const data = read();
    const copy = { users: { ...data.users }, sessions: [...data.sessions] };
    const result = change(copy);
    write(copy);
    return result;
  }

  return { file, read, write, update };
}

/**
 * The accounts of one installation. `allowed(user)` says who may sign in at all (the configuration's `accounts`):
 * a user in the file but not there has no valid session.
 */
function accountStore(dir, { allowed = () => true, now = Date.now } = {}) {
  const file = accountsFile(path.join(dir, 'accounts.json'), { now });

  /** The root session of a token, if it is still good: it exists, has not expired, its user exists and may sign in. */
  function rootOf(token) {
    if (!isToken(token)) return null;
    const data = file.read();
    const s = data.byHash.get(sha256(token));
    if (!s || !(s.expires > now()) || !data.users[s.user] || !allowed(s.user)) return null;
    return s;
  }

  /** The same check by hash, for the hub's codes and app sessions, which keep only the root's hash. */
  function rootByHash(hash) {
    const data = file.read();
    const s = data.byHash.get(hash);
    if (!s || !(s.expires > now()) || !data.users[s.user] || !allowed(s.user)) return null;
    return s;
  }

  function openRoot(user, { device = null, ip = null } = {}) {
    const token = newToken();
    const session = { hash: sha256(token), user, device, ip, created: now(), expires: now() + ROOT_LIFETIME };
    file.update((d) => { d.sessions.push(session); });
    return { token, session };
  }

  /** Ends root sessions by hash; returns how many ended. */
  function endRoots(hashes) {
    const set = new Set(hashes);
    if (!file.read().sessions.some((s) => set.has(s.hash))) return 0;
    return file.update((d) => {
      const before = d.sessions.length;
      d.sessions = d.sessions.filter((s) => !set.has(s.hash));
      return before - d.sessions.length;
    });
  }

  /** Ends every root session, or one user's; returns the hashes that ended. */
  function revoke(user) {
    const ended = file.read().sessions.filter((s) => user === undefined || s.user === user).map((s) => s.hash);
    if (ended.length) endRoots(ended);
    return ended;
  }

  /** Sets a password, creating the user if needed, and ends that user's root sessions. */
  async function setPassword(user, password) {
    checkUser(user);
    checkPassword(password);
    const hash = await hashPassword(password);
    const t = new Date(now()).toISOString();
    file.update((d) => {
      const before = d.users[user];
      d.users[user] = { password: hash, created: before ? before.created : t, changed: t };
      d.sessions = d.sessions.filter((s) => s.user !== user);
    });
  }

  function removeUser(user) {
    return file.update((d) => {
      const had = !!d.users[user];
      delete d.users[user];
      d.sessions = d.sessions.filter((s) => s.user !== user);
      return had;
    });
  }

  const users = () => Object.keys(file.read().users).sort();
  const passwordOf = (user) => (USER.test(String(user)) ? (file.read().users[user] || {}).password || null : null);
  const sessions = () => file.read().sessions.filter((s) => s.expires > now() && file.read().users[s.user]);

  return { file, rootOf, rootByHash, openRoot, endRoots, revoke, setPassword, removeUser, users, passwordOf, sessions };
}

// ── brute force ──────────────────────────────────────────────────────────────

/**
 * The counters of wrong passwords, per IP and per user, and the recent errors of everyone. Only an IP is ever
 * locked; a user never is (anyone could lock the family out). Saved on every change, loaded at start.
 */
function lockStore(file, { now = Date.now, log = (line) => console.error(line) } = {}) {
  const byIp = new Map();
  const byUser = new Map();
  let everyone = [];
  try {
    const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
    for (const [k, v] of saved.ip || []) byIp.set(k, v);
    for (const [k, v] of saved.user || []) byUser.set(k, v);
    everyone = Array.isArray(saved.everyone) ? saved.everyone.filter(Number.isFinite) : [];
  } catch { /* no counters yet */ }

  function save(t = now()) {
    const live = (map, windowMs) => [...map].filter(([, v]) => t - v.since < windowMs || (v.until || 0) > t);
    const data = { ip: live(byIp, LIMITS.ip.windowMs), user: live(byUser, LIMITS.user.windowMs), everyone: everyone.filter((x) => t - x < LIMITS.everyone.windowMs) };
    try { writeFileAtomic(file, JSON.stringify(data)); } catch (err) { log(`tunnel-sso: the brute-force counters were not saved: ${err.message}`); }
  }

  const recent = (map, key, windowMs, t) => {
    const v = map.get(key);
    return v && t - v.since < windowMs ? v.n : 0;
  };

  /** When the IP's lock ends (ms), or 0 when it is not locked. */
  function lockedUntil(ip, t = now()) {
    const v = byIp.get(ip);
    return v && v.until && v.until > t ? v.until : 0;
  }

  /** How long a wrong answer waits: grows with the recent errors of that IP or that user; in a storm, the cap. */
  function delay(ip, user, t = now()) {
    if (everyone.filter((x) => t - x < LIMITS.everyone.windowMs).length >= LIMITS.everyone.errors) return LIMITS.delay.maxMs;
    const n = Math.max(recent(byIp, ip, LIMITS.ip.windowMs, t), user ? recent(byUser, user, LIMITS.user.windowMs, t) : 0);
    return Math.min(LIMITS.delay.maxMs, n * LIMITS.delay.stepMs);
  }

  function count(map, key, windowMs, t) {
    const v = map.get(key);
    if (!v || t - v.since >= windowMs) { const fresh = { n: 1, since: t }; map.set(key, fresh); return fresh; }
    v.n++;
    return v;
  }

  function prune(map, windowMs, t) {
    if (map.size <= 5000) return;
    for (const [k, v] of map) if (t - v.since >= windowMs && !((v.until || 0) > t)) map.delete(k);
  }

  function failed(ip, user, t = now()) {
    const v = count(byIp, ip, LIMITS.ip.windowMs, t);
    if (v.n >= LIMITS.ip.errors && !(v.until > t)) v.until = t + LIMITS.ip.lockMs;
    if (user) count(byUser, user, LIMITS.user.windowMs, t);
    everyone = everyone.filter((x) => t - x < LIMITS.everyone.windowMs);
    everyone.push(t);
    if (everyone.length === LIMITS.everyone.errors) log(`tunnel-sso: ${LIMITS.everyone.errors} wrong passwords in the last hour; every wrong answer now waits ${LIMITS.delay.maxMs / 1000} s`);
    if (everyone.length > LIMITS.everyone.errors * 4) everyone = everyone.slice(-LIMITS.everyone.errors * 4);
    prune(byIp, LIMITS.ip.windowMs, t);
    prune(byUser, LIMITS.user.windowMs, t);
    save(t);
  }

  function succeeded(ip, user) {
    byIp.delete(ip);
    byUser.delete(user);
    save();
  }

  return { lockedUntil, delay, failed, succeeded };
}

module.exports = {
  SCRYPT, LIMITS, PASSWORD_MIN, PASSWORD_MAX, ROOT_LIFETIME,
  hashPassword, verifyPassword, checkUser, checkPassword, accountsFile, accountStore, lockStore,
};
