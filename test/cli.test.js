'use strict';
// Section 8: the command line, run in process with its output captured.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Readable } = require('node:stream');
const { tempDir, clock, listen, whoami } = require('./helpers');
const { main, when } = require('../src/cli');
const usage = require('../src/usage');
const { accountStore, lockStore } = require('../src/accounts');
const { openHubDb } = require('../src/hub');
const { newToken } = require('../src/util');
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
  assert.equal((await run(['password', dir, 'bob'], { stdin: 'bobs own passphrase\r\nbobs own passphrase\r\n' })).code, 0, 'the same line twice');
  const two = await run(['password', dir, 'bob'], { stdin: 'bobs own passphrase\nsomething else\n' });
  assert.equal(two.code, 1);
  assert.match(two.err, /the two lines of stdin differ/);
  assert.match((await run(['password', dir, 'bob'], { stdin: 'a long one\na long one\na long one\n' })).err, /more than two lines/);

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
  const phone = store.openRoot('ana', { device: 'iPhone', ip: '203.0.113.7' }).session;
  store.openRoot('ana', { device: 'Windows', ip: '203.0.113.8' });
  // the hub's side: an app session that came from the phone's root
  const appSessions = (app) => { const db = openHubDb(dir); try { return db.prepare('SELECT count(*) AS n FROM app_session WHERE app = ?').get(app).n; } finally { db.close(); } };
  const appSession = (root, app) => {
    const db = openHubDb(dir);
    try { db.prepare('INSERT INTO app_session (hash, root, user, app, expires, created) VALUES (?, ?, ?, ?, ?, ?)').run(newToken(), root, 'ana', app, Date.now() + 60000, Date.now()); } finally { db.close(); }
  };
  appSession(phone.hash, 'recipes');
  assert.equal(appSessions('recipes'), 1);
  const s = await run(['sessions', dir]);
  assert.match(s.out, /ana\s+iPhone\s+203\.0\.113\.7/);
  assert.match((await run(['revoke', dir, 'ana'])).out, /2 session\(s\) ended for ana/);
  assert.match((await run(['sessions', dir])).out, /nobody is signed in/);
  assert.equal(appSessions('recipes'), 0, "the app sessions of the revoked roots end with them");
  const stranger = await run(['revoke', dir, 'anna']);
  assert.equal(stranger.code, 1, 'revoking someone who is not there is not a success');
  assert.match(stranger.err, /"anna" is not an account here \(did you mean "ana"\?\)/);
  for (const command of ['sessions', 'revoke']) {
    const wrong = await run([command, path.join(dir, 'famliy')]);
    assert.equal(wrong.code, 1, `${command} in a folder with no installation`);
    assert.match(wrong.err, /does not exist: run "tunnel-sso init" first/);
  }
  const typo = await run(['accounts', dir, '--remove', 'anna']);
  assert.equal(typo.code, 1, 'removing someone who is not there is not a success');
  assert.match(typo.err, /"anna" is not an account here \(did you mean "ana"\?\)/);
  assert.match((await run(['accounts', dir, '--remove', 'ana'])).out, /ana removed/);
  assert.deepEqual(accountStore(dir).users(), []);
  assert.equal((await run(['app', 'remove', dir, 'constructor'])).code, 1, 'nothing from the prototype');
  assert.equal((await run(['app', 'add', dir, 'constructor', 'https://constructor.example.com'])).code, 0);

  // app remove ends the app's sessions first, whatever happens to its folder
  appSession(accountStore(dir).openRoot('bob').session.hash, 'recipes');
  assert.equal(appSessions('recipes'), 1);

  // a folder held open (Windows, the app running): the rest is done, and running it again finishes
  const real = fs.rmSync;
  fs.rmSync = () => { throw Object.assign(new Error('busy'), { code: 'EPERM' }); };
  let held;
  try { held = await run(['app', 'remove', dir, 'recipes']); } finally { fs.rmSync = real; }
  assert.equal(held.code, 0);
  assert.match(held.out, /could not be deleted \(EPERM\), so recipes stays in the configuration/);
  assert.equal(appSessions('recipes'), 0, 'its sessions are gone already');
  assert.ok(JSON.parse(fs.readFileSync(path.join(dir, 'tunnel-sso.json'), 'utf8')).apps.recipes, 'listed until its folder goes');
  assert.equal((await run(['app', 'remove', dir, 'recipes'])).code, 0, 'again: the folder goes');
  assert.equal(fs.existsSync(path.join(dir, 'apps', 'recipes')), false);
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'tunnel-sso.json'), 'utf8')).apps.recipes, undefined);
  assert.equal((await run(['app', 'remove', dir, 'recipes'])).code, 1, 'and then there is nothing to remove');

  // a secret left behind by an app of the same id is never reused
  const secret = path.join(dir, 'apps', 'photos', 'secret');
  fs.mkdirSync(path.dirname(secret), { recursive: true });
  fs.writeFileSync(secret, 'a'.repeat(43));
  const again = await run(['app', 'add', dir, 'photos', 'https://photos.example.com']);
  assert.match(again.out, /the secret an earlier app left there was replaced/);
  assert.notEqual(fs.readFileSync(secret, 'utf8').trim(), 'a'.repeat(43));
});

test('http:// origins only with --insecure, and only on loopback or *.localhost names', async () => {
  const dir = tempDir();
  const init = (extra) => run(['init', dir, '--name', 'demo', '--hub', 'diet=http://diet.localhost:41100', '--internal', 'http://127.0.0.1:41100', ...extra]);
  const refused = await init([]);
  assert.equal(refused.code, 1);
  assert.match(refused.err, /only for a demo or a test \(insecureOrigins: true, or --insecure in the CLI\)/);
  assert.equal((await init(['--insecure'])).code, 0);
  assert.equal((await run(['app', 'add', dir, 'recipes', 'http://recipes.localhost:41101'])).code, 1);
  assert.equal((await run(['app', 'add', dir, 'recipes', 'http://recipes.localhost:41101', '--insecure'])).code, 0);
  assert.equal((await run(['accounts', dir, '--add', 'ana'])).code, 0, 'a command that adds no origin keeps the ones there');
  assert.throws(() => sso.app({ dir, id: 'recipes', log: () => {} }), /only for a demo or a test/, 'the app refuses them unless told');
  assert.doesNotThrow(() => sso.app({ dir, id: 'recipes', insecureOrigins: true, log: () => {} }).close());
  assert.match((await run(['doctor', dir])).out, /^FIX {2}hub\.origin: .* only for a demo or a test/m, 'doctor checks as the hub runs');
});

test('unlock lifts the lock of one address, or of all', async () => {
  const { dir, init } = installation();
  await init();
  const locks = lockStore(path.join(dir, 'accounts.locks.json'), { log: () => {} });
  for (const ip of ['203.0.113.7', '2001:db8:1:2::/64']) {
    for (let i = 0; i < 5; i++) { const t = locks.begin({ ip, user: `guess${i}` }); locks.failed(t); t.release(); }
  }
  assert.match((await run(['unlock', dir, '203.0.113.7'])).out, /^lifted the lock on 203\.0\.113\.7/);
  assert.equal(locks.lockedUntil('203.0.113.7'), 0);
  assert.match((await run(['unlock', dir, '2001:db8:1:2::99'])).out, /on 2001:db8:1:2::\/64/, 'an IPv6 address unlocks its /64');
  const saved = () => JSON.parse(fs.readFileSync(path.join(dir, 'accounts.locks.json'), 'utf8'));
  assert.ok(saved().user.length && saved().everyone.length, 'the users and the hour still count');
  assert.match((await run(['unlock', dir])).out, /^0 lock\(s\) lifted, and every counter cleared/);
  assert.deepEqual([saved().ip, saved().user, saved().device, saved().everyone], [[], [], [], []]);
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
  assert.match((await run(['usage', '--db', db, '--user', 'anna'], { now: now() })).out, /no visits in that period \(did you mean "ana"\?\)/);
  assert.match(list.out, /^today 09:30 to 09:31 {2}recipes {2}ana {2}iPhone {2}2 request\(s\), 2 page\(s\)\n {4}09:30 \/\n {4}09:31 \/soup$/);
  const json = JSON.parse((await run(['usage', '--db', db, '--json'], { now: now() })).out);
  assert.equal(json.length, 2);
  assert.match((await run(['usage', '--db', db, '--writes'], { now: now() })).out, /no writes/);
  assert.equal((await run(['usage'])).code, 2);
  const dir = tempDir();
  await run(['init', dir, '--name', 'family', '--hub', 'diet=https://diet.example.com', '--internal', 'http://127.0.0.1:3100']);
  const config = JSON.parse(fs.readFileSync(path.join(dir, 'tunnel-sso.json'), 'utf8'));
  fs.writeFileSync(path.join(dir, 'tunnel-sso.json'), JSON.stringify({ ...config, usage: { db } }));
  assert.equal((await run(['usage', dir], { now: now() })).out, table.out, 'the directory as the first argument, as in the other commands');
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

test('doctor: the config, the secrets, the hub and each app asking for sign-in, the ingress, nothing off loopback', async () => {
  const hubServer = await listen();
  const appServer = await listen();
  const dir = tempDir();
  const log = () => {};
  let hub;
  let app;
  try {
    await run(['init', dir, '--name', 'family', '--hub', 'diet=https://diet.example.com', '--internal', hubServer.origin]);
    await run(['app', 'add', dir, 'recipes', 'https://recipes.example.com']);
    hub = sso.hub({ dir, log });
    app = sso.app({ dir, id: 'recipes', log });
    hubServer.set(hub.protect(whoami));
    appServer.set(app.protect(whoami));
    const yml = path.join(dir, 'config.yml');
    fs.writeFileSync(yml, `tunnel: x\ningress:\n  - hostname: diet.example.com\n    service: ${hubServer.origin}\n  - hostname: recipes.example.com\n    service: http://192.168.0.10:3101\n  - service: http_status:404\n`);
    const doctor = (argv, addresses = []) => run(['doctor', dir, ...argv], { addresses });
    const r = await doctor(['--cloudflared', yml]);
    assert.equal(r.code, 1);
    assert.match(r.out, /^ok {3}tunnel-sso\.json is valid \(1 app\(s\)\)/m);
    assert.match(r.out, /^ok {3}the hub answers at/m);
    assert.match(r.out, /^ok {3}the hub's own pages ask for sign-in/m);
    assert.match(r.out, /^FIX {2}recipes: recipes\.example\.com -> http:\/\/192\.168\.0\.10:3101 \(should be http:\/\/ on loopback\)/m);

    fs.writeFileSync(yml, `ingress:\n  - hostname: diet.example.com\n    service: ${hubServer.origin}\n  - hostname: "recipes.example.com"\n    service: ${appServer.origin}\n`);
    const fixed = await doctor(['--cloudflared', yml]);
    assert.equal(fixed.code, 0, fixed.out);
    assert.match(fixed.out, /^ok {3}recipes asks for sign-in and sends it to the hub/m);
    assert.match(fixed.out, new RegExp(`^ok {3}port ${new URL(appServer.origin).port} answers on loopback only`, 'm'));
    assert.match((await doctor([])).out, /^skip {2}the apps: give --cloudflared/m);
    if (process.platform === 'win32') assert.match(fixed.out, /^skip {2}who may read the secrets/m);
    else assert.match(fixed.out, /^ok {3}the secret of recipes has mode 600/m);

    // a port the network reaches: here loopback stands in for a network address, so the test stays on the machine
    const exposed = await doctor(['--cloudflared', yml], ['127.0.0.1']);
    assert.equal(exposed.code, 1);
    assert.match(exposed.out, new RegExp(`^FIX {2}port ${new URL(appServer.origin).port} answers on 127\\.0\\.0\\.1: listen on 127\\.0\\.0\\.1 only`, 'm'));

    appServer.set(whoami); // the app forgot protect()
    const open = await doctor(['--cloudflared', yml]);
    assert.equal(open.code, 1);
    assert.match(open.out, /^FIX {2}recipes: recipes\.example\.com\/tunnel-sso-doctor answers 200 through the tunnel, not a redirect to \/signin: is its handler wrapped in app\.protect\(\)\?/m);

    hubServer.set((req, res) => { res.statusCode = 200; res.end('ok'); }); // something else on the hub's port
    assert.match((await doctor([])).out, /^FIX {2}something answers at .*\/signin with 200, not the hub's sign-in page/m);

    fs.rmSync(path.join(dir, 'apps', 'recipes', 'secret'));
    assert.match((await doctor([])).out, /^FIX {2}the secret of recipes is missing/m);

    await hubServer.close(); // the hub is down: its port is not "loopback only", there is nothing there
    const down = await doctor([]);
    assert.match(down.out, /^FIX {2}the hub does not answer at/m);
    assert.match(down.out, /^skip {2}port \d+: nothing answers there on loopback/m);
    assert.doesNotMatch(down.out, /answers on loopback only/);
  } finally {
    if (app) app.close();
    if (hub) hub.close();
    await hubServer.close();
    await appServer.close();
  }
});

test('an unknown command suggests the closest one and exits 2', async () => {
  const r = await run(['sesions']);
  assert.equal(r.code, 2);
  assert.match(r.err, /did you mean "sessions"/);
  assert.match((await run([])).out, /tunnel-sso init <dir>/);
});
