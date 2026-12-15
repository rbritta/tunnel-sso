'use strict';
// One installation on this machine: a hub inside the "diet" app and two more apps, "recipes" and "budget" (budget
// only for ana). Two ways to run it:
//
//   node examples/demo.js          serves http://diet.localhost:4100, recipes.localhost:4101, budget.localhost:4102
//                                  for a browser (Chrome or Edge: *.localhost reaches this machine and keeps
//                                  Secure cookies without HTTPS)
//   node examples/demo.js --walk   walks through the flows with a scripted browser and prints what happened
//
// Everything lives in a temporary directory that is deleted on exit. A *.localhost name is not one of the machine's
// own names, so the browser is treated like a visitor from the tunnel and has to sign in.

// node:sqlite still prints an ExperimentalWarning on some Node versions: noise in a demo.
const emitWarning = process.emitWarning;
process.emitWarning = (warning, ...rest) => (/SQLite is an experimental/.test(String(warning && warning.message ? warning.message : warning)) ? undefined : emitWarning.call(process, warning, ...rest));

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const sso = require('..');

const PASSWORDS = { ana: 'ana-demo-passphrase', bob: 'bob-demo-passphrase' };
const walk = process.argv.includes('--walk');

/** The installation, written as `tunnel-sso init` and `app add` would: the configuration and a secret per app. */
function install(dir, origins, internal) {
  fs.writeFileSync(path.join(dir, 'tunnel-sso.json'), JSON.stringify({
    name: 'family',
    title: 'Family',
    accounts: ['ana', 'bob'],
    hub: { id: 'diet', origin: origins.diet, internal },
    apps: { recipes: { origin: origins.recipes, title: 'Recipes' }, budget: { origin: origins.budget, accounts: ['ana'], title: 'Budget' } },
  }, null, 2));
  for (const id of ['recipes', 'budget']) {
    fs.mkdirSync(path.join(dir, 'apps', id), { recursive: true });
    fs.writeFileSync(path.join(dir, 'apps', id, 'secret'), `${crypto.randomBytes(32).toString('base64url')}\n`, { mode: 0o600 });
  }
}

/** A tiny app: its name in its own color, who is signed in, links to the others, a sign-out button. */
const COLORS = { diet: '#16a34a', recipes: '#ea580c', budget: '#2563eb' };
const title = (name) => name[0].toUpperCase() + name.slice(1);
const page = (name, origins) => (req, res) => {
  if (req.url === '/state') {
    res.setHeader('content-type', 'application/json');
    return res.end(JSON.stringify({ app: name, account: req.account }));
  }
  if (req.method === 'POST') { sso.detail({ note: 'saved' }); res.statusCode = 204; return res.end(); }
  const who = req.account.user || 'the machine itself';
  const links = Object.entries(origins).filter(([n]) => n !== name)
    .map(([n, o]) => `<a href="${o}/" style="color:${COLORS[n]};font-weight:600;text-decoration:none">Open ${title(n)}</a>`).join(' &nbsp; ');
  res.setHeader('content-type', 'text/html; charset=utf-8');
  return res.end(`<!doctype html><meta charset="utf-8"><title>${title(name)}</title>
<body style="margin:0;font:18px system-ui,sans-serif;background:#f8fafc;color:#0f172a">
<header style="background:${COLORS[name]};color:#fff;padding:18px 32px;font-size:26px;font-weight:700">${title(name)}</header>
<main style="padding:28px 32px"><p style="font-size:22px;margin:0 0 24px">Signed in as <b>${who}</b></p><p>${links}</p>
<form method="post" action="/signout"><button style="font:inherit;font-size:15px;padding:6px 14px">Sign out</button></form></main>`);
};

async function serve(handler, port) {
  const server = http.createServer(handler);
  await new Promise((resolve, reject) => {
    server.once('error', (err) => reject(err.code === 'EADDRINUSE'
      ? new Error(`port ${port} is taken: stop what runs there, or try node examples/demo.js --walk, which uses free ports`)
      : err));
    server.listen(port, '127.0.0.1', resolve);
  });
  return server;
}

// ── the scripted browser of --walk ───────────────────────────────────────────

function scriptedBrowser({ ip, userAgent }) {
  const jar = new Map();
  const cookies = (origin) => jar.get(origin) || jar.set(origin, new Map()).get(origin);
  async function request(url, { method = 'GET', headers = {}, body, site = 'none', dest = 'document', tunnel = true } = {}) {
    const u = new URL(url);
    const h = {
      'user-agent': userAgent, 'sec-fetch-site': site, 'sec-fetch-dest': dest, 'sec-fetch-mode': dest === 'document' ? 'navigate' : 'no-cors',
      ...(tunnel ? { 'cf-ray': 'demo', 'cf-connecting-ip': ip } : {}), ...headers,
    };
    const c = [...cookies(u.origin)].map(([k, v]) => `${k}=${v}`).join('; ');
    if (c) h.cookie = c;
    const res = await fetch(u, { method, headers: h, body, redirect: 'manual' });
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(';');
      const [k, v] = [pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1)];
      if (/Max-Age=0\b/.test(line)) cookies(u.origin).delete(k); else cookies(u.origin).set(k, v);
    }
    return { status: res.status, location: res.headers.get('location'), text: await res.text(), url: u };
  }
  async function open(url, options) {
    const hops = [await request(url, options)];
    while (hops.at(-1).status === 303) {
      const prev = hops.at(-1);
      const next = new URL(prev.location, prev.url);
      hops.push(await request(next.href, { site: next.origin === prev.url.origin ? 'same-origin' : 'cross-site' }));
    }
    return hops;
  }
  return { request, open };
}

async function runWalk(origins, dir, now) {
  const say = (line) => console.log(line);
  const name = (u) => { const o = Object.entries(origins).find(([, x]) => x === u.origin); return `${o ? o[0] : u.origin}${u.pathname}`; };
  const trail = (hops) => hops.map((h) => `${name(h.url)} ${h.status}`).join(' -> ');
  const ana = scriptedBrowser({ ip: '203.0.113.7', userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)' });
  const bob = scriptedBrowser({ ip: '198.51.100.4', userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' });

  say('An installation "family": the hub inside diet, and two apps, recipes and budget (budget only for ana).');
  say('');
  let hops = await ana.open(`${origins.recipes}/menu`);
  say(`1. ana opens recipes/menu, signed out:\n   ${trail(hops)}`);
  const form = hops.at(-1);
  const next = form.url.searchParams.get('next');
  const posted = await ana.request(`${origins.diet}/signin`, { method: 'POST', site: 'same-origin', headers: { origin: origins.diet, 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ user: 'ana', password: PASSWORDS.ana, next }).toString() });
  hops = [posted, ...(await ana.open(new URL(posted.location, origins.diet).href, { site: 'same-origin' }))];
  say(`2. ana types her password once, at the hub:\n   ${trail(hops)}`);
  hops = await ana.open(`${origins.budget}/`);
  const state = await ana.request(`${origins.budget}/state`);
  say(`3. ana opens budget: no form this time\n   ${trail(hops)}\n   budget sees ${JSON.stringify(JSON.parse(state.text).account)}`);
  const b1 = await bob.open(`${origins.recipes}/`);
  const b2 = await bob.request(`${origins.diet}/signin`, { method: 'POST', site: 'same-origin', headers: { origin: origins.diet, 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ user: 'bob', password: PASSWORDS.bob, next: b1.at(-1).url.searchParams.get('next') }).toString() });
  const b3 = await bob.open(new URL(b2.location, origins.diet).href, { site: 'same-origin' });
  hops = await bob.open(`${origins.budget}/`);
  say(`4. bob signs in from recipes (${name(b3.at(-1).url)} ${b3.at(-1).status}), then tries budget, which is ana's only:\n   ${trail(hops)}: "${(hops.at(-1).text.match(/<p>([^<]*)<\/p>/) || [])[1]}"`);
  const script = await ana.request(`${origins.recipes}/state`, { site: 'same-site', dest: 'script' });
  say(`5. a page on a sibling subdomain includes recipes/state as a script, with ana's cookie: ${script.status}`);
  const post = await ana.request(`${origins.recipes}/save`, { method: 'POST', site: 'cross-site', headers: { origin: 'https://elsewhere.example', 'content-type': 'application/x-www-form-urlencoded' }, body: 'x=1' });
  const ownPost = await ana.request(`${origins.recipes}/save`, { method: 'POST', site: 'same-origin', headers: { origin: origins.recipes, 'content-type': 'application/x-www-form-urlencoded' }, body: 'x=1' });
  say(`6. a form on another site posts to recipes/save: ${post.status}; the same form on recipes: ${ownPost.status}`);
  const curl = scriptedBrowser({ userAgent: 'curl/8.11' });
  const machine = await curl.request(`${origins.recipes}/state`, { tunnel: false, dest: 'empty' });
  say(`7. the machine itself, not through the tunnel, asks recipes/state: ${machine.status} ${JSON.stringify(JSON.parse(machine.text).account)}`);
  const out = await ana.request(`${origins.recipes}/signout`, { method: 'POST', site: 'same-origin', headers: { origin: origins.recipes, 'content-type': 'application/x-www-form-urlencoded' } });
  const hubAfter = await ana.request(`${origins.diet}/`);
  say(`8. ana signs out at recipes (${out.status}); the hub signs her out too: diet/ ${hubAfter.status} -> ${hubAfter.location}`);
  now.advance(61000);
  const budgetAfter = await ana.request(`${origins.budget}/`);
  say(`   and budget, at its next check a minute later: budget/ ${budgetAfter.status} -> ${budgetAfter.location}`);
  say('');
  say('$ tunnel-sso usage');
  const usage = spawnSync(process.execPath, [path.join(__dirname, '..', 'bin', 'tunnel-sso.js'), 'usage', dir], { encoding: 'utf8' });
  say((usage.stdout + usage.stderr).trimEnd());
}

async function mainDemo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tunnel-sso-demo-'));
  const servers = [];
  const parts = []; // the hub and the apps: closed before the folder goes, or Windows keeps their files
  const cleanup = () => {
    for (const part of parts.splice(0)) part.close();
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
  };
  process.on('exit', cleanup);
  try {
    const today = new Date();
    let t = new Date(today.getFullYear(), today.getMonth(), today.getDate(), 9, 0, 0).getTime(); // the walk happens today at 9
    const now = walk ? Object.assign(() => t, { advance: (ms) => { t += ms; } }) : Date.now;
    const ports = walk ? [0, 0, 0] : [4100, 4101, 4102];
    const names = ['diet', 'recipes', 'budget'];
    for (const port of ports) servers.push(await serve(() => {}, port));
    const port = (i) => servers[i].address().port;
    const origins = Object.fromEntries(names.map((n, i) => [n, walk ? `http://127.0.0.1:${port(i)}` : `http://${n}.localhost:${port(i)}`]));
    install(dir, origins, `http://127.0.0.1:${port(0)}`);
    // insecureOrigins: the demo's origins are http:// on *.localhost and 127.0.0.1; a real installation is https://
    const options = { dir, insecureOrigins: true, now, log: walk ? () => {} : undefined };
    const hub = sso.hub(options);
    parts.push(hub);
    for (const [user, password] of Object.entries(PASSWORDS)) await hub.accounts.setPassword(user, password);
    servers[0].removeAllListeners('request');
    servers[0].on('request', hub.protect(page('diet', origins)));
    for (const [i, id] of [[1, 'recipes'], [2, 'budget']]) {
      const app = sso.app({ ...options, id });
      parts.push(app);
      servers[i].removeAllListeners('request');
      servers[i].on('request', app.protect(page(id, origins)));
    }
    if (walk) {
      await runWalk(origins, dir, now);
      return;
    }
    console.log(`Open ${origins.recipes}/ in Chrome or Edge.`);
    console.log(`Users: ana / ${PASSWORDS.ana} (all apps), bob / ${PASSWORDS.bob} (not budget).`);
    console.log(`Then: npx tunnel-sso usage ${dir}`);
    console.log('Ctrl+C to stop; the installation is deleted on exit.');
    process.on('SIGINT', () => process.exit(0));
    await new Promise(() => {});
  } finally {
    if (walk) {
      for (const s of servers) { s.closeAllConnections(); s.close(); }
      cleanup();
    }
  }
}

mainDemo().catch((err) => { console.error(err.message.startsWith('port ') ? `demo: ${err.message}` : err); process.exit(1); });
