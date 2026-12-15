'use strict';
// Section 7: visits opened, extended and closed; pages; one count per request; writes; a log that cannot be written.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const { tempDir, clock, browser } = require('./helpers');
const { family, PASSWORDS } = require('./setup');
const usage = require('../src/usage');

const fakeReq = (url = '/', { method = 'GET', ua = 'Mozilla/5.0 (iPhone)', page = true } = {}) => ({
  method, url, headers: { 'user-agent': ua, 'cf-connecting-ip': '203.0.113.7', ...(page ? { 'sec-fetch-dest': 'document' } : { 'sec-fetch-dest': 'empty', accept: 'application/json' }) }, socket: { remoteAddress: '127.0.0.1' },
});

test('a visit opens, grows with each request, and a new one starts after 30 minutes of silence', () => {
  const now = clock();
  const db = path.join(tempDir(), 'usage.db');
  const log = usage.loggerFor(db, { now, log: () => {} });
  try {
    const t = (url, page = true) => log.track({ installation: 'family', app: 'recipes', user: 'ana', req: fakeReq(url, { page }), page, path: url });
    t('/');
    now.advance(5 * 60000);
    t('/data', false);
    now.advance(20 * 60000);
    t('/soup');
    now.advance(31 * 60000);
    t('/');
    log.flush();
    const rows = usage.visits({ db, days: 1, now: now() });
    assert.equal(rows.length, 2);
    const [second, first] = rows;
    assert.deepEqual([first.requests, first.pages, second.requests, second.pages], [3, 2, 1, 1]);
    assert.deepEqual(first.pageList.map((p) => p.path), ['/', '/soup']);
    assert.equal(first.device, 'iPhone');
    assert.equal(first.ip, '203.0.113.7');
    assert.match(first.first, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/, 'UTC with milliseconds');
  } finally { log.close(); }
});

test('one count per request, however often it is tracked; devices and apps are separate visits', () => {
  const now = clock();
  const db = path.join(tempDir(), 'usage.db');
  const log = usage.loggerFor(db, { now, log: () => {} });
  try {
    const req = fakeReq('/');
    log.track({ installation: 'family', app: 'recipes', user: 'ana', req, page: true, path: '/' });
    log.track({ installation: 'family', app: 'recipes', user: 'ana', req, page: true, path: '/' });
    log.track({ installation: 'family', app: 'recipes', user: 'ana', req: fakeReq('/', { ua: 'Mozilla/5.0 (Windows NT 10.0)' }), page: true, path: '/' });
    log.track({ installation: 'family', app: 'budget', user: 'ana', req: fakeReq('/'), page: true, path: '/' });
    log.flush();
    const rows = usage.visits({ db, days: 1, now: now() });
    assert.equal(rows.length, 3);
    assert.ok(rows.every((r) => r.requests === 1));
    const last = usage.last({ db });
    assert.deepEqual(last.map((r) => `${r.app}/${r.user}`).sort(), ['budget/ana', 'recipes/ana']);
  } finally { log.close(); }
});

test('the row of an open visit is rewritten at most once a minute; a page writes at once', () => {
  const now = clock();
  const db = path.join(tempDir(), 'usage.db');
  const log = usage.loggerFor(db, { now, log: () => {} });
  try {
    const t = (page) => log.track({ installation: 'family', app: 'recipes', user: 'ana', req: fakeReq('/x', { page }), page, path: '/x' });
    t(true);
    for (let i = 0; i < 5; i++) { now.advance(5000); t(false); }
    assert.equal(usage.visits({ db, days: 1, now: now() })[0].requests, 1, 'the polls wait in memory');
    now.advance(40000);
    t(false);
    assert.equal(usage.visits({ db, days: 1, now: now() })[0].requests, 7, 'a minute later they are written');
    now.advance(1000);
    t(true);
    assert.equal(usage.visits({ db, days: 1, now: now() })[0].requests, 8, 'a page at once');
  } finally { log.close(); }
});

test('after a restart, the process continues a visit that ended less than 30 minutes ago', () => {
  const now = clock();
  const db = path.join(tempDir(), 'usage.db');
  let log = usage.loggerFor(db, { now, log: () => {} });
  log.track({ installation: 'family', app: 'recipes', user: 'ana', req: fakeReq('/'), page: true, path: '/' });
  log.close();
  now.advance(10 * 60000);
  log = usage.loggerFor(db, { now, log: () => {} });
  log.track({ installation: 'family', app: 'recipes', user: 'ana', req: fakeReq('/b'), page: true, path: '/b' });
  log.close();
  const rows = usage.visits({ db, days: 1, now: now() });
  assert.equal(rows.length, 1);
  assert.equal(rows[0].requests, 2);
});

test('a write row when the response ends, with status, duration and detail; a client that left gets no status', () => {
  const now = clock();
  const db = path.join(tempDir(), 'usage.db');
  const log = usage.loggerFor(db, { now, log: () => {} });
  try {
    const res = Object.assign(new EventEmitter(), { statusCode: 201, writableFinished: true });
    log.track({ installation: 'family', app: 'recipes', user: 'ana', req: fakeReq('/save', { method: 'POST', page: false }), res, page: false, path: '/save?x=1' });
    now.advance(42);
    res.emit('close');
    const left = Object.assign(new EventEmitter(), { statusCode: 200, writableFinished: false });
    log.track({ installation: 'family', app: 'recipes', user: 'ana', req: fakeReq('/save', { method: 'POST', page: false }), res: left, page: false, path: '/save' });
    left.emit('close');
    const [gone, w] = usage.writes({ db, days: 1, now: now() });
    assert.equal(w.method, 'POST');
    assert.equal(w.path, '/save?x=1');
    assert.equal(w.status, 201);
    assert.equal(w.ms, 42);
    assert.equal(w.detail, null);
    assert.equal(gone.status, null, 'the write is still audited');
  } finally { log.close(); }
});

test('a log that cannot be written never fails the request, and says so at most once a minute', async () => {
  const dir = tempDir();
  const blocked = path.join(dir, 'not-a-file');
  fs.mkdirSync(blocked);
  const f = await family({ usage: { db: blocked } });
  try {
    const b = browser();
    const r = await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
    assert.equal(r.status, 200);
    assert.equal((await b.open(`${f.origin('recipes')}/`)).status, 200);
    assert.equal((await b.request(`${f.origin('recipes')}/`)).status, 200);
    const lines = f.logLines.filter((l) => /was not logged/.test(l));
    assert.ok(lines.length >= 1 && lines.length <= 2, `${lines.length} line(s)`);
  } finally { await f.stop(); }
});

test('a log written by a newer version is refused before anything changes it, and the readers refuse it too', () => {
  const db = path.join(tempDir(), 'usage.db');
  const { DatabaseSync } = require('node:sqlite');
  const newer = new DatabaseSync(db);
  newer.exec("PRAGMA journal_mode = DELETE; CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT INTO meta VALUES ('version', '2'); CREATE TABLE visit (id INTEGER PRIMARY KEY, other TEXT);");
  newer.close();
  const before = fs.readFileSync(db);
  assert.throws(() => usage.openLog(db), /newer tunnel-sso \(log version 2; this one knows 1\)/);
  assert.ok(fs.readFileSync(db).equals(before), 'never altered');
  assert.equal(fs.existsSync(`${db}-wal`), false, 'not even switched to WAL');
  assert.throws(() => usage.last({ db }), /newer tunnel-sso/);
  assert.throws(() => usage.visits({ db }), /newer tunnel-sso/);
});

test('the last visit is the one with the latest request, whatever the device', () => {
  const now = clock();
  const db = path.join(tempDir(), 'usage.db');
  const log = usage.loggerFor(db, { now, log: () => {} });
  try {
    const t = (ua) => log.track({ installation: 'family', app: 'recipes', user: 'ana', req: fakeReq('/', { ua }), page: true, path: '/' });
    t('Mozilla/5.0 (iPhone)'); // 09:00 on the phone
    now.advance(5 * 60000);
    t('Mozilla/5.0 (Windows NT 10.0)'); // 09:05 on the PC, once
    for (let i = 0; i < 10; i++) { now.advance(5 * 60000); t('Mozilla/5.0 (iPhone)'); } // the phone goes on to 09:55
    log.flush();
    const [row] = usage.last({ db });
    assert.equal(row.device, 'iPhone');
    assert.equal(row.last, new Date(now()).toISOString());
  } finally { log.close(); }
});

test('a file locked by another process never makes a request wait: the rows wait in memory and go in order', async () => {
  const now = clock();
  const db = path.join(tempDir(), 'usage.db');
  const log = usage.loggerFor(db, { now, log: () => {} });
  const { DatabaseSync } = require('node:sqlite');
  try {
    const t = (url) => log.track({ installation: 'family', app: 'recipes', user: 'ana', req: fakeReq(url), page: true, path: url });
    t('/first');
    const other = new DatabaseSync(db);
    other.exec('BEGIN IMMEDIATE'); // another process holds the write lock
    const started = performance.now();
    for (let i = 0; i < 20; i++) { now.advance(1000); t(`/p${i}`); }
    assert.ok(performance.now() - started < 500, `${Math.round(performance.now() - started)} ms for 20 requests`);
    other.exec('COMMIT');
    other.close();
    await new Promise((r) => setTimeout(r, usage.RETRY_MS + 300));
    const [visit] = usage.visits({ db, days: 1, now: now(), pages: 50 });
    assert.equal(visit.pages, 21);
    assert.deepEqual(visit.pageList.map((p) => p.path), ['/first', ...Array.from({ length: 20 }, (_, i) => `/p${i}`)]);
  } finally { log.close(); }
});

test('close() writes what was kept in memory and lets the file go; a handle closes only its share', () => {
  const now = clock();
  const dir = tempDir();
  const db = path.join(dir, 'usage.db');
  const a = usage.loggerFor(db, { now, log: () => {} });
  const b = usage.loggerFor(db, { now, log: () => {} });
  a.track({ installation: 'family', app: 'recipes', user: 'ana', req: fakeReq('/'), page: true, path: '/' });
  now.advance(5000);
  a.track({ installation: 'family', app: 'recipes', user: 'ana', req: fakeReq('/data', { page: false }), page: false, path: '/data' });
  a.close();
  assert.equal(usage.visits({ db, days: 1, now: now() })[0].requests, 2, 'the poll kept in memory was written');
  b.track({ installation: 'family', app: 'budget', user: 'ana', req: fakeReq('/'), page: true, path: '/' });
  a.track({ installation: 'family', app: 'budget', user: 'bob', req: fakeReq('/'), page: true, path: '/' }); // closed: ignored
  b.close();
  assert.deepEqual(usage.last({ db }).map((r) => `${r.app}/${r.user}`), ['budget/ana', 'recipes/ana']);
  fs.rmSync(dir, { recursive: true, force: true }); // nothing holds the file any more (on Windows too)
  assert.equal(fs.existsSync(dir), false);
});

test('the log keeps the path without the query string unless usage.query is true; the file is 0600', async () => {
  for (const query of [false, true]) {
    const dir = tempDir();
    const f = await family({ dir, usage: { db: path.join(dir, 'usage.db'), query } });
    try {
      const b = browser();
      await b.signIn(f.origin('diet'), 'ana', PASSWORDS.ana);
      await b.open(`${f.origin('recipes')}/search?q=private`);
      await b.request(`${f.origin('recipes')}/save?draft=1`, { method: 'POST', navigate: false, site: 'same-origin', headers: { origin: f.origin('recipes'), 'content-type': 'application/json' }, body: '{}' });
      await new Promise((r) => setTimeout(r, 50));
      const [visit] = usage.visits({ db: f.config.usage.db, app: 'recipes', days: 1 });
      const [write] = usage.writes({ db: f.config.usage.db, days: 1 });
      assert.deepEqual([visit.pageList.map((p) => p.path), write.path], query ? [['/search?q=private'], '/save?draft=1'] : [['/search'], '/save']);
      if (process.platform !== 'win32') {
        for (const file of ['usage.db', 'hub.db', 'apps/recipes/client.db']) assert.equal(fs.statSync(path.join(dir, file)).mode & 0o777, 0o600, file);
      }
    } finally { await f.stop(); }
  }
});

test('a detail with a BigInt is written with it as text; one that is not JSON goes without the detail, with a warning', () => {
  const { runAs, detail } = require('../src/context');
  const now = clock();
  const db = path.join(tempDir(), 'usage.db');
  const lines = [];
  const log = usage.loggerFor(db, { now, log: (line) => lines.push(line) });
  try {
    for (const fields of [{ id: 12n }, (() => { const loop = { a: 1 }; loop.self = loop; return { loop }; })()]) {
      const req = fakeReq('/save', { method: 'POST', page: false });
      const res = Object.assign(new EventEmitter(), { statusCode: 200, writableFinished: true });
      runAs(req, 'ana', () => {
        log.track({ installation: 'family', app: 'recipes', user: 'ana', req, res, page: false, path: '/save' });
        detail(fields);
      });
      now.advance(1000);
      res.emit('close');
    }
    log.flush();
    const rows = usage.writes({ db, days: 1, now: now() });
    assert.deepEqual(rows.map((w) => w.detail), [null, { id: '12' }], 'newest first');
    assert.equal(rows.length, 2, 'the row without its detail is still there');
    assert.ok(lines.some((l) => /the detail of a write could not be written as JSON/.test(l)));
  } finally { log.close(); }
});

test('SIGTERM writes what was kept in memory; the process ends as it would have, unless the app listens too', async () => {
  const { spawnSync } = require('node:child_process');
  const script = (appListens) => `
    const usage = require(${JSON.stringify(path.join(__dirname, '..', 'src', 'usage.js'))});
    const log = usage.loggerFor(process.argv[1], { log: () => {} });
    const req = (dest) => ({ method: 'GET', url: '/', headers: { 'user-agent': 'Windows NT', 'sec-fetch-dest': dest }, socket: { remoteAddress: '127.0.0.1' } });
    log.track({ installation: 'family', app: 'recipes', user: 'ana', req: req('document'), page: true, path: '/' });
    log.track({ installation: 'family', app: 'recipes', user: 'ana', req: req('empty'), page: false, path: '/poll' }); // kept in memory
    ${appListens ? "process.on('SIGTERM', () => { process.stdout.write('the app shut down'); process.exit(0); });" : ''}
    process.emit('SIGTERM'); // what the signal does, on every platform
    setTimeout(() => { process.stdout.write('still running'); process.exit(3); }, 2000);
  `;
  for (const appListens of [false, true]) {
    const db = path.join(tempDir(), 'usage.db');
    const r = spawnSync(process.execPath, ['-e', script(appListens), db], { encoding: 'utf8', timeout: 20000 });
    assert.equal(usage.visits({ db, days: 1 })[0].requests, 2, `the poll was written (app listens: ${appListens})`);
    if (appListens) assert.deepEqual([r.status, r.stdout], [0, 'the app shut down']);
    else assert.ok(r.status !== 0 && r.stdout === '', `ended by the signal (${r.status} ${r.signal} ${r.stdout})`);
  }
});
