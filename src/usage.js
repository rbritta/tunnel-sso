'use strict';
// The access log: who opened which app, when, from which device, and the pages; writes audited apart. One SQLite
// file shared by every process that logs. Section 7 of docs/spec.md.

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { clientIp, deviceOf } = require('./request');
const { currentState } = require('./context');
const { rateLimitedLogger } = require('./util');

const PAUSE_MS = 30 * 60000; // silence that closes a visit
const REWRITE_MS = 60000;    // the open visit's row is rewritten at most this often
const PATH_MAX = 300;
const SCHEMA_VERSION = 1;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS visit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  installation TEXT NOT NULL, app TEXT NOT NULL, user TEXT NOT NULL,
  device TEXT, ip TEXT,
  first TEXT NOT NULL, last TEXT NOT NULL,
  requests INTEGER NOT NULL DEFAULT 0, pages INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS page (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  visit INTEGER NOT NULL, at TEXT NOT NULL, path TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS write (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL, installation TEXT NOT NULL, app TEXT NOT NULL, user TEXT NOT NULL,
  method TEXT NOT NULL, path TEXT NOT NULL, status INTEGER, ms INTEGER,
  ip TEXT, device TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS visit_app_user_last ON visit (app, user, last);
CREATE INDEX IF NOT EXISTS visit_user_last ON visit (user, last);
CREATE INDEX IF NOT EXISTS page_visit ON page (visit);
CREATE INDEX IF NOT EXISTS write_at ON write (at);
CREATE INDEX IF NOT EXISTS write_user_at ON write (user, at);
`;

const iso = (ms) => new Date(ms).toISOString();

/** Opens (and creates) a log file with its schema. */
function openLog(file) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec('PRAGMA busy_timeout = 3000; PRAGMA journal_mode = WAL;');
  db.exec(SCHEMA);
  const version = db.prepare("SELECT value FROM meta WHERE key = 'version'").get();
  if (!version) db.prepare("INSERT INTO meta (key, value) VALUES ('version', ?)").run(String(SCHEMA_VERSION));
  else if (Number(version.value) > SCHEMA_VERSION) throw new Error(`${file} was written by a newer tunnel-sso (log version ${version.value})`);
  return db;
}

const loggers = new Map();
let exitHooked = false;

/**
 * The logger of one file, shared by every installation of the process that points at it. It never throws into a
 * request: an error prints at most one line a minute and the request goes on.
 */
function loggerFor(file, { now = Date.now, log } = {}) {
  const key = path.resolve(file);
  if (loggers.has(key)) return loggers.get(key);
  const warn = rateLimitedLogger(log);
  const seen = new WeakSet();
  const open = new Map(); // installation\0app\0user\0device -> the open visit
  let db = null;
  let statements = null;

  function prepare() {
    if (db) return statements;
    db = openLog(key);
    statements = {
      lastOf: db.prepare('SELECT id, last, requests, pages FROM visit WHERE installation = ? AND app = ? AND user = ? AND device IS ? ORDER BY id DESC LIMIT 1'),
      insertVisit: db.prepare('INSERT INTO visit (installation, app, user, device, ip, first, last, requests, pages) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0)'),
      updateVisit: db.prepare('UPDATE visit SET last = ?, requests = ?, pages = ?, ip = ? WHERE id = ?'),
      insertPage: db.prepare('INSERT INTO page (visit, at, path) VALUES (?, ?, ?)'),
      insertWrite: db.prepare('INSERT INTO write (at, installation, app, user, method, path, status, ms, ip, device, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'),
    };
    return statements;
  }

  function flush(visit) {
    prepare().updateVisit.run(iso(visit.last), visit.requests, visit.pages, visit.ip, visit.id);
    visit.writtenAt = visit.last;
    visit.dirty = false;
  }

  /**
   * Counts one request of `user` at `app`: opens, continues or closes the visit, adds a page row for a page, and,
   * for a write, a write row when the response finishes. A request counts once, however often it is tracked.
   */
  function track({ installation, app, user, req, res, page = false, path: where = null }) {
    if (!req || seen.has(req)) return;
    seen.add(req);
    try {
      const s = prepare();
      const t = now();
      const device = deviceOf(req.headers && req.headers['user-agent']);
      const ip = clientIp(req);
      const k = `${installation}\0${app}\0${user}\0${device}`;
      let visit = open.get(k);
      if (!visit) {
        const row = s.lastOf.get(installation, app, user, device);
        if (row && t - Date.parse(row.last) < PAUSE_MS) {
          visit = { id: row.id, last: Date.parse(row.last), requests: row.requests, pages: row.pages, ip, writtenAt: Date.parse(row.last), dirty: false };
        }
      }
      if (visit && t - visit.last >= PAUSE_MS) {
        if (visit.dirty) flush(visit);
        visit = null;
      }
      if (!visit) {
        const r = s.insertVisit.run(installation, app, user, device, ip, iso(t), iso(t));
        visit = { id: Number(r.lastInsertRowid), last: t, requests: 0, pages: 0, ip, writtenAt: t, dirty: false };
      }
      open.set(k, visit);
      visit.requests++;
      visit.last = t;
      visit.ip = ip;
      visit.dirty = true;
      if (page) visit.pages++;
      if (page || t - visit.writtenAt >= REWRITE_MS) flush(visit);
      if (page && where) s.insertPage.run(visit.id, iso(t), String(where).slice(0, PATH_MAX));

      if (res && req.method !== 'GET' && req.method !== 'HEAD') {
        const state = currentState();
        res.once('finish', () => {
          try {
            const detail = state && state.detail ? JSON.stringify(state.detail) : null;
            s.insertWrite.run(iso(t), installation, app, user, req.method, String(where || req.url || '').slice(0, PATH_MAX),
              res.statusCode, Math.max(0, now() - t), ip, device, detail);
          } catch (err) {
            warn('write', `tunnel-sso: a write row was not logged: ${err.message}`);
          }
        });
      }
    } catch (err) {
      warn('visit', `tunnel-sso: a visit was not logged (${key}): ${err.message}`);
    }
  }

  /** Writes the counts kept in memory. Runs at process exit, too. */
  function flushAll() {
    for (const visit of open.values()) {
      if (!visit.dirty) continue;
      try { flush(visit); } catch (err) { warn('flush', `tunnel-sso: a visit was not saved: ${err.message}`); }
    }
  }

  function close() {
    flushAll();
    open.clear();
    if (db) { try { db.close(); } catch { /* already closed */ } }
    db = null;
    statements = null;
    loggers.delete(key);
  }

  const logger = { file: key, track, flushAll, close };
  loggers.set(key, logger);
  if (!exitHooked) {
    exitHooked = true;
    process.once('exit', () => { for (const l of loggers.values()) l.flushAll(); });
  }
  return logger;
}

// ── reading ──────────────────────────────────────────────────────────────────

function openForReading(file) {
  if (!fs.existsSync(file)) return null;
  const db = new DatabaseSync(file, { readOnly: true });
  db.exec('PRAGMA busy_timeout = 3000;');
  return db;
}

function withLog(file, fn, empty) {
  const db = openForReading(file);
  if (!db) return empty;
  try { return fn(db); } finally { db.close(); }
}

const since = (days, now) => iso(now - Math.max(0, Number(days) || 0) * 86400000);

/** The last visit of each user to each app: `{ installation, app, user, last, device, ip }`. */
function last({ db: file, installation = null } = {}) {
  return withLog(file, (db) => db.prepare(`
    SELECT v.installation, v.app, v.user, v.last, v.device, v.ip FROM visit v
    JOIN (SELECT installation, app, user, MAX(id) AS id FROM visit GROUP BY installation, app, user) m ON v.id = m.id
    WHERE (? IS NULL OR v.installation = ?)
    ORDER BY v.installation, v.app, v.user`).all(installation, installation), []);
}

/** Visits, newest first, each with its first `pages` pages: filter by `user`, `app`, `installation` and `days`. */
function visits({ db: file, user = null, app = null, installation = null, days = 30, limit = 200, pages = 6, now = Date.now() } = {}) {
  return withLog(file, (db) => {
    const rows = db.prepare(`
      SELECT * FROM visit WHERE last >= ? AND (? IS NULL OR user = ?) AND (? IS NULL OR app = ?) AND (? IS NULL OR installation = ?)
      ORDER BY last DESC LIMIT ?`).all(since(days, now), user, user, app, app, installation, installation, limit);
    const pageRows = db.prepare('SELECT at, path FROM page WHERE visit = ? ORDER BY id LIMIT ?');
    return rows.map((v) => ({ ...v, pageList: pageRows.all(v.id, pages) }));
  }, []);
}

/** Writes, newest first: filter by `user`, `app`, `installation` and `days`. */
function writes({ db: file, user = null, app = null, installation = null, days = 30, limit = 200, now = Date.now() } = {}) {
  return withLog(file, (db) => db.prepare(`
    SELECT * FROM write WHERE at >= ? AND (? IS NULL OR user = ?) AND (? IS NULL OR app = ?) AND (? IS NULL OR installation = ?)
    ORDER BY at DESC, id DESC LIMIT ?`).all(since(days, now), user, user, app, app, installation, installation, limit)
    .map((w) => ({ ...w, detail: w.detail ? JSON.parse(w.detail) : null })), []);
}

module.exports = { PAUSE_MS, REWRITE_MS, SCHEMA_VERSION, openLog, loggerFor, last, visits, writes };
