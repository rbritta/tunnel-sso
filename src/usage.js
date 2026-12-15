'use strict';
// The access log: who opened which app, when, from which device, and the pages; writes audited apart. One SQLite
// file shared by every process that logs. Section 7 of docs/spec.md.

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { clientIp, deviceOf } = require('./request');
const { currentState } = require('./context');
const { rateLimitedLogger, privateFile } = require('./util');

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
const BUSY_MS = 50;        // how long a request may wait for another process's lock on the file
const RETRY_MS = 1000;     // after that, the rows wait in memory and are tried again this often
const QUEUE_MAX = 10000;   // rows kept in memory while the file is locked; the oldest go first

/** The version a log file says it has: null for a new file. Reads only. */
function versionOf(db) {
  if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").get()) return null;
  const row = db.prepare("SELECT value FROM meta WHERE key = 'version'").get();
  return row ? Number(row.value) : null;
}

function refuseNewer(file, version) {
  if (version !== null && version > SCHEMA_VERSION) {
    throw new Error(`${file} was written by a newer tunnel-sso (log version ${version}; this one knows ${SCHEMA_VERSION})`);
  }
}

/** Opens (and creates) a log file with its schema. A file of a newer version is refused before anything changes it. */
function openLog(file) {
  privateFile(file);
  const db = new DatabaseSync(file);
  try {
    db.exec(`PRAGMA busy_timeout = ${BUSY_MS};`);
    refuseNewer(file, versionOf(db));
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec(SCHEMA);
    db.prepare("INSERT OR IGNORE INTO meta (key, value) VALUES ('version', ?)").run(String(SCHEMA_VERSION));
  } catch (err) {
    db.close();
    throw err;
  }
  return db;
}

/** SQLite's "the file is locked by someone else" (SQLITE_BUSY or SQLITE_LOCKED, with any extended code). */
const isBusy = (err) => !!err && ([5, 6].includes(Number(err.errcode) & 0xff) || /database is locked|database table is locked/i.test(String(err.message)));

const shared = new Map(); // resolved file -> the logger of that file
let hooked = false;

/** Writes what every logger keeps in memory. At exit, and on SIGTERM and SIGINT (pm2 stops a process with them). */
function flushEverything() {
  for (const l of shared.values()) l.flush({ waitMs: 2000 });
}

function hookExit() {
  if (hooked) return;
  hooked = true;
  process.once('exit', flushEverything);
  for (const signal of ['SIGTERM', 'SIGINT']) {
    // first in line, so the app's own listeners (a graceful shutdown) are still there to be counted, and run after
    process.prependListener(signal, function onSignal() {
      flushEverything();
      // a listener stops Node's own exit on the signal: when this is the only one, it steps aside and sends it again
      if (process.listenerCount(signal) === 1) {
        process.removeListener(signal, onSignal);
        process.kill(process.pid, signal);
      }
    });
  }
}

/**
 * The logger of one file, shared by every installation of the process that points at it. It never throws into a
 * request and never makes one wait for another process's lock: rows go to the file in order, and while it is
 * locked they wait in memory. An error prints at most one line a minute.
 */
function fileLogger(key) {
  const seen = new WeakSet();
  const open = new Map(); // installation\0app\0user\0device -> the open visit
  const queue = [];       // rows on their way to the file: { run(statements), fail(err) }
  let db = null;
  let statements = null;
  let timer = null;
  let refs = 0;
  let ended = false; // closed: a row that still arrives (a write that ends after close) must not reopen the file
  const limits = new Map(); // one line a minute about this file, whichever installation hit the error

  function statementsOf(d) {
    return {
      lastOf: d.prepare('SELECT id, last, requests, pages FROM visit WHERE installation = ? AND app = ? AND user = ? AND device IS ? ORDER BY id DESC LIMIT 1'),
      insertVisit: d.prepare('INSERT INTO visit (installation, app, user, device, ip, first, last, requests, pages) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'),
      updateVisit: d.prepare('UPDATE visit SET last = ?, requests = ?, pages = ?, ip = ? WHERE id = ?'),
      insertPage: d.prepare('INSERT INTO page (visit, at, path) VALUES (?, ?, ?)'),
      insertWrite: d.prepare('INSERT INTO write (at, installation, app, user, method, path, status, ms, ip, device, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'),
    };
  }

  function prepare() {
    if (db) return statements;
    const d = openLog(key);
    statements = statementsOf(d);
    db = d;
    return statements;
  }

  /** After close: one row through a connection opened and closed on the spot, so the file is never held again. */
  function writeAlone(row) {
    let d = null;
    try {
      d = openLog(key);
      d.exec('PRAGMA busy_timeout = 2000;');
      row.run(statementsOf(d));
    } catch (err) {
      row.fail(err);
    } finally {
      try { if (d) d.close(); } catch { /* closing anyway */ }
    }
  }

  /** Runs the rows in order; at a lock, stops and tries again in a second. True when nothing is left. */
  function drain() {
    while (queue.length) {
      const row = queue[0];
      try {
        row.run(prepare());
      } catch (err) {
        if (isBusy(err)) { retryLater(); return false; }
        row.fail(err);
      }
      queue.shift();
    }
    return true;
  }

  function retryLater() {
    if (timer) return;
    timer = setTimeout(() => { timer = null; drain(); }, RETRY_MS);
    timer.unref();
  }

  function enqueue(row, warn) {
    if (ended) { writeAlone(row); return; }
    if (queue.length >= QUEUE_MAX) {
      queue.shift();
      warn('full', `tunnel-sso: ${key} stayed locked; the oldest rows kept in memory were dropped`);
    }
    queue.push(row);
    if (!timer) drain(); // while a retry is pending, the row waits its turn without touching the file
  }

  const saveVisit = (visit, warn) => {
    visit.writtenAt = visit.last;
    visit.dirty = false;
    enqueue({
      run: (s) => { if (visit.id !== null) s.updateVisit.run(iso(visit.last), visit.requests, visit.pages, visit.ip, visit.id); },
      fail: (err) => warn('failed', `tunnel-sso: a visit was not logged (${key}): ${err.message}`),
    }, warn);
  };

  /**
   * Counts one request of `user` at `app`: opens, continues or closes the visit, adds a page row for a page, and,
   * for a write, a write row when the response ends (with no status when the client left first). A request counts
   * once, however often it is tracked.
   */
  function track({ installation, app, user, req, res, page = false, path: where = null }, { now, warn }) {
    if (!req || seen.has(req)) return;
    seen.add(req);
    try {
      const t = now();
      const device = deviceOf(req.headers && req.headers['user-agent']);
      const ip = clientIp(req);
      const k = `${installation}\0${app}\0${user}\0${device}`;
      let visit = open.get(k);
      if (!visit && !queue.length) {
        let row = null;
        try { row = prepare().lastOf.get(installation, app, user, device); } catch { /* a new visit, then */ }
        if (row && t - Date.parse(row.last) < PAUSE_MS) {
          visit = { id: row.id, last: Date.parse(row.last), requests: row.requests, pages: row.pages, ip, writtenAt: Date.parse(row.last), dirty: false };
        }
      }
      if (visit && t - visit.last >= PAUSE_MS) {
        if (visit.dirty) saveVisit(visit, warn);
        visit = null;
      }
      if (!visit) {
        const fresh = { id: null, last: t, requests: 0, pages: 0, ip, writtenAt: t, dirty: false };
        visit = fresh;
        enqueue({
          run: (s) => { fresh.id = Number(s.insertVisit.run(installation, app, user, device, fresh.ip, iso(t), iso(fresh.last), fresh.requests, fresh.pages).lastInsertRowid); },
          fail: (err) => {
            if (open.get(k) === fresh) open.delete(k);
            warn('failed', `tunnel-sso: a visit was not logged (${key}): ${err.message}`);
          },
        }, warn);
      }
      open.set(k, visit);
      visit.requests++;
      visit.last = t;
      visit.ip = ip;
      visit.dirty = true;
      if (page) visit.pages++;
      if (page || t - visit.writtenAt >= REWRITE_MS) saveVisit(visit, warn);
      if (page && where) {
        const v = visit;
        const at = iso(t);
        const text = String(where).slice(0, PATH_MAX);
        enqueue({
          run: (s) => { if (v.id !== null) s.insertPage.run(v.id, at, text); },
          fail: (err) => warn('failed', `tunnel-sso: a page was not logged (${key}): ${err.message}`),
        }, warn);
      }

      if (res && req.method !== 'GET' && req.method !== 'HEAD') {
        const state = currentState();
        res.once('close', () => {
          const status = res.writableFinished === false ? null : res.statusCode;
          const ms = Math.max(0, now() - t);
          let detail = null;
          if (state && state.detail) {
            try {
              detail = JSON.stringify(state.detail, (_, v) => (typeof v === 'bigint' ? String(v) : v));
            } catch (err) {
              warn('detail', `tunnel-sso: the detail of a write could not be written as JSON (${err.message}); the row goes without it`);
            }
          }
          enqueue({
            run: (s) => s.insertWrite.run(iso(t), installation, app, user, req.method, String(where || req.url || '').slice(0, PATH_MAX), status, ms, ip, device, detail),
            fail: (err) => warn('failed', `tunnel-sso: a write row was not logged (${key}): ${err.message}`),
          }, warn);
        });
      }
    } catch (err) {
      warn('failed', `tunnel-sso: a visit was not logged (${key}): ${err.message}`);
    }
  }

  /** Writes the counts kept in memory and the rows waiting for a lock, waiting up to `waitMs` for the lock. */
  function flush({ waitMs = 0, warn = rateLimitedLogger(undefined, limits) } = {}) {
    for (const visit of open.values()) if (visit.dirty) saveVisit(visit, warn);
    if (!queue.length) return;
    try {
      if (waitMs) { prepare(); db.exec(`PRAGMA busy_timeout = ${waitMs};`); }
    } catch { /* drain says why */ }
    if (timer) { clearTimeout(timer); timer = null; }
    const done = drain();
    try { if (db) db.exec(`PRAGMA busy_timeout = ${BUSY_MS};`); } catch { /* closing anyway */ }
    if (!done && waitMs) warn('lost', `tunnel-sso: ${queue.length} row(s) of ${key} were not written: the file stayed locked`);
  }

  function close() {
    flush({ waitMs: 2000 });
    if (timer) { clearTimeout(timer); timer = null; }
    queue.length = 0;
    open.clear();
    if (db) { try { db.close(); } catch { /* already closed */ } }
    db = null;
    statements = null;
    ended = true;
  }

  return {
    track, flush, close, limits,
    acquire: () => { refs++; },
    release: () => { refs--; return refs <= 0; },
  };
}

/**
 * A handle on the log in `file`. Handles of one file share its logger; `close()` writes what the handle's
 * installation kept in memory, and the last handle to close closes the file.
 */
function loggerFor(file, { now = Date.now, log } = {}) {
  const key = path.resolve(file);
  let l = shared.get(key);
  if (!l) { l = fileLogger(key); shared.set(key, l); }
  l.acquire();
  hookExit();
  const warn = rateLimitedLogger(log, l.limits);
  let closed = false;
  return {
    file: key,
    track: (entry) => { if (!closed) l.track(entry, { now, warn }); },
    flush: () => l.flush({ warn }),
    close() {
      if (closed) return;
      closed = true;
      if (l.release()) { l.close(); shared.delete(key); } else l.flush({ warn });
    },
  };
}

// ── reading ──────────────────────────────────────────────────────────────────

function openForReading(file) {
  if (!fs.existsSync(file)) return null;
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    db.exec('PRAGMA busy_timeout = 3000;');
    refuseNewer(file, versionOf(db));
  } catch (err) {
    db.close();
    throw err;
  }
  return db;
}

function withLog(file, fn, empty) {
  const db = openForReading(file);
  if (!db) return empty;
  try { return fn(db); } finally { db.close(); }
}

const since = (days, now) => iso(now - Math.max(0, Number(days) || 0) * 86400000);

/**
 * The last visit of each user to each app, by its last request (a visit on one device can outlast a later one on
 * another): `{ installation, app, user, last, device, ip }`.
 */
function last({ db: file, installation = null } = {}) {
  return withLog(file, (db) => db.prepare(`
    SELECT installation, app, user, last, device, ip FROM (
      SELECT installation, app, user, last, device, ip,
        ROW_NUMBER() OVER (PARTITION BY installation, app, user ORDER BY last DESC, id DESC) AS n
      FROM visit WHERE (? IS NULL OR installation = ?)
    ) WHERE n = 1
    ORDER BY installation, app, user`).all(installation, installation), []);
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

module.exports = { PAUSE_MS, REWRITE_MS, SCHEMA_VERSION, RETRY_MS, openLog, loggerFor, flushEverything, last, visits, writes };
