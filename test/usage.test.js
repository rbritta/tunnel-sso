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
    log.flushAll();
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
    log.flushAll();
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

test('a write row when the response finishes, with status, duration and detail', () => {
  const now = clock();
  const db = path.join(tempDir(), 'usage.db');
  const log = usage.loggerFor(db, { now, log: () => {} });
  try {
    const res = new EventEmitter();
    res.statusCode = 201;
    log.track({ installation: 'family', app: 'recipes', user: 'ana', req: fakeReq('/save', { method: 'POST', page: false }), res, page: false, path: '/save?x=1' });
    now.advance(42);
    res.emit('finish');
    const [w] = usage.writes({ db, days: 1, now: now() });
    assert.equal(w.method, 'POST');
    assert.equal(w.path, '/save?x=1');
    assert.equal(w.status, 201);
    assert.equal(w.ms, 42);
    assert.equal(w.detail, null);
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

test('a log written by a newer version is refused', () => {
  const db = path.join(tempDir(), 'usage.db');
  usage.openLog(db).exec("UPDATE meta SET value = '99' WHERE key = 'version'");
  assert.throws(() => usage.openLog(db), /newer tunnel-sso/);
});
