'use strict';
// Accounts, passwords, root sessions and the brute-force counters. Sections 3 and 4 of docs/spec.md.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { USER } = require('./config');
const { newToken, isToken, sha256, writeFileAtomic } = require('./util');

const SCRYPT = { N: 131072, r: 8, p: 1, keylen: 64 };
const MAXMEM = 256 * 1024 * 1024;
const PASSWORD_MIN = 8;
const PASSWORD_MAX = 256;
const ROOT_LIFETIME = 365 * 24 * 3600 * 1000;

const LIMITS = {
  ip: { errors: 5, windowMs: 15 * 60000, lockMs: 15 * 60000 },
  user: { windowMs: 15 * 60000 },
  device: { errors: 10, windowMs: 15 * 60000, lockMs: 15 * 60000 },
  everyone: { errors: 30, windowMs: 60 * 60000 },
  delay: { stepMs: 400, maxMs: 2000 },
  scrypt: { running: 2, waiting: 20 },
};

// ── passwords ────────────────────────────────────────────────────────────────

let running = 0;
const queue = [];

/**
 * scrypt with at most two at once (each takes 128 MB) and a short line; a full line fails with `busy`. A `priority`
 * call (a device the user signed in from before) goes to the front and is never refused.
 */
function scrypt(password, salt, { N, r, p, keylen }, { priority = false } = {}) {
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
    else if (priority) queue.unshift(start);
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

/** The hash an unknown user is checked against. The hub prepares it at start, so no attempt pays for making it. */
function prepareDecoy() {
  if (!decoy) decoy = hashPassword(newToken()).catch((err) => { decoy = null; throw err; });
  return decoy;
}

/** Compares in constant time. With no stored hash, it pays the same scrypt against a decoy and answers false. */
async function verifyPassword(password, stored, options = {}) {
  if (!stored) {
    await verifyPassword(password, await prepareDecoy(), options);
    return false;
  }
  const [kind, N, r, p, salt, key] = String(stored).split('$');
  if (kind !== 'scrypt' || !salt || !key) return false;
  const expected = Buffer.from(key, 'base64url');
  const got = await scrypt(password, Buffer.from(salt, 'base64url'), { N: Number(N), r: Number(r), p: Number(p), keylen: expected.length }, options);
  return got.length === expected.length && crypto.timingSafeEqual(got, expected);
}

/** True when a stored hash was made with weaker parameters than today's: the next right sign-in hashes it again. */
function isOutdated(stored) {
  const [kind, N, r, p] = String(stored || '').split('$');
  return kind !== 'scrypt' || Number(N) < SCRYPT.N || Number(r) < SCRYPT.r || Number(p) < SCRYPT.p;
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

  function openRoot(user, { device = null, ip = null, created = now(), expires = now() + ROOT_LIFETIME } = {}) {
    const token = newToken();
    const session = { hash: sha256(token), user, device, ip, created, expires };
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

  /** Makes a root session end at `t` (a replaced token's short overlap). */
  function endRootAt(hash, t) {
    file.update((d) => { d.sessions = d.sessions.map((x) => (x.hash === hash ? { ...x, expires: Math.min(x.expires, t) } : x)); });
  }

  /**
   * Ends every root session, or one user's, and the trust of their devices (the device cookie carries the time of
   * the last revocation and of the last password); returns the hashes that ended.
   */
  function revoke(user) {
    const t = now();
    let ended = [];
    file.update((d) => {
      ended = d.sessions.filter((s) => user === undefined || s.user === user).map((s) => s.hash);
      d.sessions = d.sessions.filter((s) => !ended.includes(s.hash));
      for (const u of Object.keys(d.users)) if (user === undefined || u === user) d.users[u] = { ...d.users[u], revoked: t };
    });
    return ended;
  }

  /** What a device cookie of `user` is bound to: it stops counting once the password changes or the user is revoked. */
  const epochOf = (user) => { const u = file.read().users[user]; return u ? `${u.changed || 0}:${u.revoked || 0}` : null; };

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

  /** Replaces a user's hash with one of today's parameters, keeping the sessions (after a right sign-in). */
  async function rehash(user, password) {
    const hash = await hashPassword(password);
    file.update((d) => { if (d.users[user]) d.users[user] = { ...d.users[user], password: hash }; });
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

  return { file, rootOf, rootByHash, openRoot, endRoots, endRootAt, revoke, epochOf, setPassword, rehash, removeUser, users, passwordOf, sessions };
}

// ── brute force ──────────────────────────────────────────────────────────────

/**
 * The counters of wrong passwords and the attempts in progress. Section 3.1 of docs/spec.md.
 *
 * An attempt starts with `begin`, which is synchronous: two requests cannot both pass the checks before either is
 * counted. Without a trusted device, one attempt at a time per address (an IPv6 /64 counts as one) and per user
 * name, and five wrong answers lock the address; a wrong answer holds its turn through its delay, so hanging up
 * does not skip it. A device the user signed in from before (the device cookie) has its own turn and its own
 * counter, skips the address lock and the line, and stops counting as trusted after ten wrong answers. Only an
 * address or a device is ever locked, never a user. Saved on every change; read again when the file changes (the
 * CLI's `unlock`).
 */
function lockStore(file, { now = Date.now, log = (line) => console.error(line) } = {}) {
  let byIp = new Map();
  let byUser = new Map();
  let byDevice = new Map();
  let everyone = [];
  let stamp = null;
  const inFlight = new Set();

  const stampOf = () => { try { const st = fs.statSync(file); return `${st.mtimeMs}:${st.size}:${st.ino}`; } catch { return 'none'; } };

  function load() {
    const current = stampOf();
    if (current === stamp) return;
    stamp = current;
    byIp = new Map(); byUser = new Map(); byDevice = new Map(); everyone = [];
    try {
      const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
      for (const [k, v] of saved.ip || []) byIp.set(k, v);
      for (const [k, v] of saved.user || []) byUser.set(k, v);
      for (const [k, v] of saved.device || []) byDevice.set(k, v);
      everyone = Array.isArray(saved.everyone) ? saved.everyone.filter(Number.isFinite) : [];
    } catch { /* no counters yet */ }
  }

  function save(t = now()) {
    const live = (map, windowMs) => [...map].filter(([, v]) => t - v.since < windowMs || (v.until || 0) > t);
    const data = {
      ip: live(byIp, LIMITS.ip.windowMs), user: live(byUser, LIMITS.user.windowMs), device: live(byDevice, LIMITS.device.windowMs),
      everyone: everyone.filter((x) => t - x < LIMITS.everyone.windowMs),
    };
    try { writeFileAtomic(file, JSON.stringify(data)); stamp = stampOf(); } catch (err) { log(`tunnel-sso: the brute-force counters were not saved: ${err.message}`); }
  }

  const recent = (map, key, windowMs, t) => {
    const v = map.get(key);
    return v && t - v.since < windowMs ? v.n : 0;
  };
  const lockedIn = (map, key, t) => { const v = map.get(key); return v && v.until && v.until > t ? v.until : 0; };

  /** When the address's lock ends (ms), or 0 when it is not locked: what the tests read, the hub asks begin(). */
  function lockedUntil(ip, t = now()) {
    load();
    return lockedIn(byIp, ip, t);
  }

  /**
   * Starts an attempt: `{ locked: until }`, `{ busy: true }` (another attempt of that address, user or device is in
   * progress), or a turn `{ trusted, release() }` to pass to `failed` or `succeeded`.
   */
  function begin({ ip, user, device = null }) {
    load();
    const t = now();
    const trusted = !!device && !lockedIn(byDevice, device, t);
    if (!trusted) { const until = lockedIn(byIp, ip, t); if (until) return { locked: until }; }
    const keys = trusted ? [`device ${device}`] : [`ip ${ip}`, `user ${user}`];
    if (keys.some((k) => inFlight.has(k))) return { busy: true };
    for (const k of keys) inFlight.add(k);
    let held = true;
    return {
      ip, user, device, trusted,
      release() { if (held) { held = false; for (const k of keys) inFlight.delete(k); } },
    };
  }

  /** How long a wrong answer waits: grows with the recent errors of that address or user (or device); in a storm, the cap. */
  function delay(turn, t = now()) {
    const step = (n) => Math.min(LIMITS.delay.maxMs, n * LIMITS.delay.stepMs);
    if (turn.trusted) return step(recent(byDevice, turn.device, LIMITS.device.windowMs, t));
    if (everyone.filter((x) => t - x < LIMITS.everyone.windowMs).length >= LIMITS.everyone.errors) return LIMITS.delay.maxMs;
    return step(Math.max(recent(byIp, turn.ip, LIMITS.ip.windowMs, t), recent(byUser, turn.user, LIMITS.user.windowMs, t)));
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

  /** Counts a wrong answer and returns how long it waits before its turn ends (`release` after that). */
  function failed(turn, t = now()) {
    load(); // the CLI may have unlocked while this attempt was in its scrypt: count on what the file says now
    const wait = delay(turn, t);
    if (turn.trusted) {
      const v = count(byDevice, turn.device, LIMITS.device.windowMs, t);
      if (v.n >= LIMITS.device.errors && !(v.until > t)) v.until = t + LIMITS.device.lockMs;
    } else {
      const v = count(byIp, turn.ip, LIMITS.ip.windowMs, t);
      if (v.n >= LIMITS.ip.errors && !(v.until > t)) v.until = t + LIMITS.ip.lockMs;
      count(byUser, turn.user, LIMITS.user.windowMs, t);
      everyone = everyone.filter((x) => t - x < LIMITS.everyone.windowMs);
      everyone.push(t);
      if (everyone.length === LIMITS.everyone.errors) log(`tunnel-sso: ${LIMITS.everyone.errors} wrong passwords in the last hour; every wrong answer from a device not signed in before now waits ${LIMITS.delay.maxMs / 1000} s`);
      if (everyone.length > LIMITS.everyone.errors * 4) everyone = everyone.slice(-LIMITS.everyone.errors * 4);
    }
    prune(byIp, LIMITS.ip.windowMs, t);
    prune(byUser, LIMITS.user.windowMs, t);
    prune(byDevice, LIMITS.device.windowMs, t);
    save(t);
    return wait;
  }

  /** A right answer clears the user's (and the device's) counter; the address keeps its errors until they age out. */
  function succeeded(turn) {
    load();
    byUser.delete(turn.user);
    if (turn.device) byDevice.delete(turn.device);
    save();
    turn.release();
  }

  /**
   * Lifts the lock of one address (its key), or clears every counter: addresses, devices, users and the hour's
   * count behind the storm delay. Returns how many locks were lifted.
   */
  function unlock(ip = null) {
    load();
    let n = 0;
    for (const map of ip === null ? [byIp, byDevice, byUser] : [byIp]) {
      for (const [k, v] of map) {
        if (ip !== null && k !== ip) continue;
        if (v.until && v.until > now()) n++;
        map.delete(k);
      }
    }
    if (ip === null) everyone = [];
    save();
    return n;
  }

  load();
  return { lockedUntil, begin, delay, failed, succeeded, unlock };
}

module.exports = {
  SCRYPT, LIMITS, PASSWORD_MIN, PASSWORD_MAX, ROOT_LIFETIME,
  hashPassword, verifyPassword, prepareDecoy, isOutdated, checkUser, checkPassword, accountsFile, accountStore, lockStore,
};
