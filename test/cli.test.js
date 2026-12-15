'use strict';
// Section 8: the command line, run in process with its output captured.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Readable } = require('node:stream');
const { tempDir, clock, listen } = require('./helpers');
const { main, when } = require('../src/cli');
const usage = require('../src/usage');
const { accountStore } = require('../src/accounts');
const sso = require('../src');

async function run(argv, { stdin = 'correct horse battery\n', ...rest } = {}) {
  const out = [];
  const err = [];
  const code = await main(argv, { out: (line) => out.push(line), err: (line) => err.push(line), stdin: Readable.from([stdin]), ...rest });
  return { code, out: out.join('\n'), err: err.join('\n') };
}

function installation() {
  const dir = tempDir();
  return { dir, init: () => run(['init', dir, '--name', 'family', '--hub', 'diet=https://diet.example.com', '--internal', 'http://127.0.0.1:3100', '--title', 'Family']) };
}

test('init, app add, password, accounts: an installation from nothing', async () => {
  const { dir, init } = installation();
  assert.equal((await init()).code, 0);
  assert.equal((await init()).code, 1, 'never over an existing one');
  const added = await run(['app', 'add', dir, 'recipes', 'https://recipes.example.com', '--title', 'Recipes']);
  assert.equal(added.code, 0, added.err);
  assert.match(fs.readFileSync(path.join(dir, 'apps', 'recipes', 'secret'), 'utf8'), /^[A-Za-z0-9_-]{43}\n$/);
  if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(dir, 'apps', 'recipes', 'secret')).mode & 0o777, 0o600);
  assert.equal((await run(['app', 'add', dir, 'recipes', 'https://other.example.com'])).code, 1, 'an app id twice');
  assert.equal((await run(['app', 'add', dir, 'budget', 'http://budget.example.com'])).code, 1, 'an origin the hub would refuse is never saved');

  const pw = await run(['password', dir, 'ana']);
  assert.equal(pw.code, 0, pw.err);
  assert.match(pw.out, /not in accounts yet/);
  assert.equal((await run(['accounts', dir, '--add', 'ana'])).code, 0);
  const listed = await run(['accounts', dir]);
  assert.match(listed.out, /ana\s+may sign in, has a password/);
  assert.equal((await run(['password', dir, 'bob'], { stdin: 'short\n' })).code, 1, 'a short password');

  const config = JSON.parse(fs.readFileSync(path.join(dir, 'tunnel-sso.json'), 'utf8'));
  assert.deepEqual(config.accounts, ['ana']);
  assert.deepEqual(config.apps.recipes, { origin: 'https://recipes.example.com', title: 'Recipes' });
  assert.doesNotThrow(() => sso.app({ dir, id: 'recipes', log: () => {} }).close());
});

test('sessions, revoke, accounts --remove, app remove', async () => {
  const { dir, init } = installation();
  await init();
  await run(['app', 'add', dir, 'recipes', 'https://recipes.example.com']);
  await run(['accounts', dir, '--add', 'ana']);
  await run(['password', dir, 'ana']);
  const store = accountStore(dir);
  store.openRoot('ana', { device: 'iPhone', ip: '203.0.113.7' });
  store.openRoot('ana', { device: 'Windows', ip: '203.0.113.8' });
  const s = await run(['sessions', dir]);
  assert.match(s.out, /ana\s+iPhone\s+203\.0\.113\.7/);
  assert.match((await run(['revoke', dir, 'ana'])).out, /2 session\(s\) ended for ana/);
  assert.match((await run(['sessions', dir])).out, /nobody is signed in/);
  assert.match((await run(['accounts', dir, '--remove', 'ana'])).out, /ana removed/);
  assert.deepEqual(accountStore(dir).users(), []);
  assert.equal((await run(['app', 'remove', dir, 'recipes'])).code, 0);
  assert.equal(fs.existsSync(path.join(dir, 'apps', 'recipes')), false);
  assert.equal((await run(['app', 'remove', dir, 'recipes'])).code, 1);
});

test('usage: the last visit table, the visit list, writes and JSON', async () => {
  const now = clock(new Date(2026, 11, 14, 9, 30).getTime());
  const db = path.join(tempDir(), 'usage.db');
  const log = usage.loggerFor(db, { now, log: () => {} });
  const req = (url, ua) => ({ method: 'GET', url, headers: { 'user-agent': ua, 'sec-fetch-dest': 'document' }, socket: { remoteAddress: '127.0.0.1' } });
  log.track({ installation: 'family', app: 'recipes', user: 'ana', req: req('/', 'iPhone'), page: true, path: '/' });
  now.advance(60000);
  log.track({ installation: 'family', app: 'recipes', user: 'ana', req: req('/soup', 'iPhone'), page: true, path: '/soup' });
  log.track({ installation: 'family', app: 'budget', user: 'bob', req: req('/', 'Windows NT'), page: true, path: '/' });
  log.close();
  const table = await run(['usage', '--db', db], { now: now() });
  assert.equal(table.code, 0, table.err);
  assert.equal(table.out, [
    'app      ana                   bob',
    'budget   -                     today 09:31 · Windows',
    'recipes  today 09:31 · iPhone  -',
  ].join('\n'));
  const list = await run(['usage', '--db', db, '--user', 'ana', '--days', '7'], { now: now() });
  assert.match(list.out, /^today 09:30 to 09:31 {2}recipes {2}ana {2}iPhone {2}2 request\(s\), 2 page\(s\)\n {4}09:30 \/\n {4}09:31 \/soup$/);
  const json = JSON.parse((await run(['usage', '--db', db, '--json'], { now: now() })).out);
  assert.equal(json.length, 2);
  assert.match((await run(['usage', '--db', db, '--writes'], { now: now() })).out, /no writes/);
  assert.equal((await run(['usage'])).code, 2);
  const typo = await run(['usage', '--db', db, '--uesr', 'ana']);
  assert.equal(typo.code, 2);
  assert.match(typo.err, /unknown option --uesr \(did you mean --user\?\)/);
});

test('when(): today, yesterday, this year, another year', () => {
  const now = new Date(2026, 11, 14, 12, 0).getTime();
  assert.equal(when(new Date(2026, 11, 14, 8, 5).toISOString(), now), 'today 08:05');
  assert.equal(when(new Date(2026, 11, 13, 21, 40).toISOString(), now), 'yesterday 21:40');
  assert.equal(when(new Date(2026, 2, 3, 7, 0).toISOString(), now), 'Mar 3 07:00');
  assert.equal(when(new Date(2025, 11, 31, 7, 0).toISOString(), now), 'Dec 31 2025');
});

test('cloudflared prints the ingress and the DNS commands, and runs nothing', async () => {
  const { dir, init } = installation();
  await init();
  await run(['app', 'add', dir, 'recipes', 'https://recipes.example.com']);
  const r = await run(['cloudflared', dir, '--tunnel', 'home']);
  assert.match(r.out, /- hostname: diet\.example\.com\n {4}service: http:\/\/127\.0\.0\.1:3100/);
  assert.match(r.out, /cloudflared tunnel route dns home recipes\.example\.com/);
});

test('doctor: the config, the secrets, the hub answering, the ingress, and nothing listening off loopback', async () => {
  const server = await listen();
  server.set((req, res) => { res.statusCode = 200; res.end('ok'); });
  const dir = tempDir();
  try {
    await run(['init', dir, '--name', 'family', '--hub', 'diet=https://diet.example.com', '--internal', server.origin]);
    await run(['app', 'add', dir, 'recipes', 'https://recipes.example.com']);
    const yml = path.join(dir, 'config.yml');
    fs.writeFileSync(yml, `tunnel: x\ningress:\n  - hostname: diet.example.com\n    service: ${server.origin}\n  - hostname: recipes.example.com\n    service: http://192.168.0.10:3101\n  - service: http_status:404\n`);
    const r = await run(['doctor', dir, '--cloudflared', yml]);
    assert.equal(r.code, 1);
    assert.match(r.out, /^ok {3}tunnel-sso\.json is valid \(1 app\(s\)\)/m);
    assert.match(r.out, /^ok {3}the hub answers at/m);
    assert.match(r.out, /^FIX {2}recipes: recipes\.example\.com -> http:\/\/192\.168\.0\.10:3101 \(should be http:\/\/ on loopback\)/m);
    fs.writeFileSync(yml, `ingress:\n  - hostname: diet.example.com\n    service: ${server.origin}\n  - hostname: "recipes.example.com"\n    service: http://127.0.0.1:1\n`);
    const fixed = await run(['doctor', dir, '--cloudflared', yml]);
    assert.equal(fixed.code, 0, fixed.out);
    fs.rmSync(path.join(dir, 'apps', 'recipes', 'secret'));
    assert.match((await run(['doctor', dir])).out, /^FIX {2}the secret of recipes is missing/m);
  } finally { await server.close(); }
});

test('an unknown command suggests the closest one and exits 2', async () => {
  const r = await run(['sesions']);
  assert.equal(r.code, 2);
  assert.match(r.err, /did you mean "sessions"/);
  assert.match((await run([])).out, /tunnel-sso init <dir>/);
});
