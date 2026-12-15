'use strict';
// The command line: create an installation, add apps, set passwords, see who is signed in and who used what, and
// check the setup. Section 8 of docs/spec.md. Exit codes: 0 ok, 1 a check failed or a command was refused, 2 usage.

const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { CONFIG_FILE, ID, checkConfig, loadConfig } = require('./config');
const { accountStore, checkUser, checkPassword } = require('./accounts');
const { openHubDb } = require('./hub');
const usage = require('./usage');
const { newToken, isToken, writeFileAtomic, closest } = require('./util');

const COMMANDS = ['init', 'app', 'password', 'accounts', 'sessions', 'revoke', 'usage', 'cloudflared', 'doctor', 'help'];

const HELP = `tunnel-sso: one login for the web apps behind your Cloudflare Tunnel

  tunnel-sso init <dir> --name <name> --hub <id>=<origin> --internal <url> [--title <text>]
  tunnel-sso app add <dir> <id> <origin> [--accounts a,b] [--title <text>]
  tunnel-sso app remove <dir> <id>
  tunnel-sso password <dir> <user>          the password comes from stdin (asked twice on a terminal)
  tunnel-sso accounts <dir> [--add <user>] [--remove <user>]
  tunnel-sso sessions <dir>
  tunnel-sso revoke <dir> [<user>]
  tunnel-sso usage (--dir <dir> | --db <file>) [--user <u>] [--app <id>] [--days 30] [--writes] [--json]
  tunnel-sso cloudflared <dir> [--tunnel <name>]
  tunnel-sso doctor <dir> [--cloudflared <config.yml>]
`;

class UsageError extends Error {}
class Refused extends Error {}

/** Splits arguments into positionals and `--flags` (each flag known, with or without a value). */
function parse(args, flags) {
  const positional = [];
  const options = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith('--')) { positional.push(a); continue; }
    const name = a.slice(2);
    if (!(name in flags)) {
      const near = closest(name, Object.keys(flags));
      throw new UsageError(`unknown option --${name}${near ? ` (did you mean --${near}?)` : ''}`);
    }
    if (flags[name] === 'boolean') options[name] = true;
    else {
      if (i + 1 >= args.length) throw new UsageError(`--${name} needs a value`);
      options[name] = args[++i];
    }
  }
  return { positional, options };
}

const need = (value, what) => { if (!value) throw new UsageError(`missing ${what}`); return value; };
const list = (s) => (s ? String(s).split(',').map((x) => x.trim()).filter(Boolean) : undefined);

function readRaw(dir) {
  const file = path.join(dir, CONFIG_FILE);
  if (!fs.existsSync(file)) throw new Refused(`${file} does not exist: run "tunnel-sso init" first`);
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

/** Checks the edited configuration before saving it: the CLI never writes one the hub would refuse. */
function saveRaw(dir, raw) {
  checkConfig(raw, { dir, insecureOrigins: true });
  writeFileAtomic(path.join(dir, CONFIG_FILE), `${JSON.stringify(raw, null, 2)}\n`, 0o644);
}

function writeSecret(dir, id) {
  const file = path.join(dir, 'apps', id, 'secret');
  if (fs.existsSync(file)) return false;
  writeFileAtomic(file, `${newToken()}\n`, 0o600);
  return true;
}

// ── commands ─────────────────────────────────────────────────────────────────

function init(args, out) {
  const { positional: [dir], options } = parse(args, { name: 'value', hub: 'value', internal: 'value', title: 'value', accounts: 'value' });
  need(dir, '<dir>');
  const name = need(options.name, '--name');
  const hubSpec = need(options.hub, '--hub <id>=<origin>');
  const eq = hubSpec.indexOf('=');
  if (eq < 1) throw new UsageError('--hub takes <id>=<origin>, like --hub diet=https://diet.example.com');
  const raw = {
    name,
    ...(options.title ? { title: options.title } : {}),
    accounts: list(options.accounts) || [],
    hub: { id: hubSpec.slice(0, eq), origin: hubSpec.slice(eq + 1), internal: need(options.internal, '--internal <url>') },
    apps: {},
  };
  if (fs.existsSync(path.join(dir, CONFIG_FILE))) throw new Refused(`${path.join(dir, CONFIG_FILE)} already exists`);
  fs.mkdirSync(dir, { recursive: true });
  saveRaw(dir, raw);
  out(`created ${path.join(dir, CONFIG_FILE)}\nnext, for each account: tunnel-sso accounts ${dir} --add <user>, then tunnel-sso password ${dir} <user>\nand for each app: tunnel-sso app add ${dir} <id> <origin>`);
}

function appCommand(args, out) {
  const [sub, ...rest] = args;
  if (sub === 'add') {
    const { positional: [dir, id, origin], options } = parse(rest, { accounts: 'value', title: 'value' });
    need(dir, '<dir>'); need(id, '<id>'); need(origin, '<origin>');
    if (!ID.test(id)) throw new UsageError(`"${id}" is not a valid app id (a-z, 0-9, dash; up to 32)`);
    const raw = readRaw(dir);
    raw.apps = raw.apps || {};
    if (raw.apps[id]) throw new Refused(`app "${id}" already exists`);
    raw.apps[id] = { origin, ...(list(options.accounts) ? { accounts: list(options.accounts) } : {}), ...(options.title ? { title: options.title } : {}) };
    saveRaw(dir, raw);
    writeSecret(dir, id);
    return out(`added ${id} (${origin}); its secret is ${path.join(dir, 'apps', id, 'secret')}\nrestart the hub so it knows the app`);
  }
  if (sub === 'remove') {
    const { positional: [dir, id] } = parse(rest, {});
    need(dir, '<dir>'); need(id, '<id>');
    const raw = readRaw(dir);
    if (!raw.apps || !raw.apps[id]) throw new Refused(`app "${id}" is not in the installation`);
    delete raw.apps[id];
    saveRaw(dir, raw);
    fs.rmSync(path.join(dir, 'apps', id), { recursive: true, force: true });
    const db = openHubDb(dir);
    try { db.prepare('DELETE FROM app_session WHERE app = ?').run(id); db.prepare('DELETE FROM code WHERE app = ?').run(id); } finally { db.close(); }
    return out(`removed ${id}, its secret and its sessions; restart the hub`);
  }
  throw new UsageError(`app takes add or remove${sub ? `, not "${sub}"` : ''}`);
}

/** The password: from a terminal, typed twice without echo; otherwise the first line of stdin. */
async function readPassword(stdin, out) {
  if (!stdin.isTTY) {
    let text = '';
    for await (const chunk of stdin) text += chunk;
    return text.replace(/\r?\n$/, '');
  }
  const ask = (prompt) => new Promise((resolve, reject) => {
    out(prompt, { newline: false });
    let typed = '';
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    const onData = (ch) => {
      for (const c of ch) {
        if (c === '\r' || c === '\n') { done(); return resolve(typed); }
        if (c === '\u0003') { done(); return reject(new Refused('cancelled')); }
        if (c === '\u007f' || c === '\b') typed = typed.slice(0, -1);
        else typed += c;
      }
    };
    const done = () => { stdin.setRawMode(false); stdin.pause(); stdin.off('data', onData); out(''); };
    stdin.on('data', onData);
  });
  const first = await ask('Password: ');
  const second = await ask('Again: ');
  if (first !== second) throw new Refused('the two passwords differ');
  return first;
}

async function password(args, out, { stdin }) {
  const { positional: [dir, user] } = parse(args, {});
  need(dir, '<dir>'); need(user, '<user>');
  checkUser(user);
  const config = loadConfig(dir, { insecureOrigins: true });
  const secret = await readPassword(stdin, out);
  checkPassword(secret);
  const accounts = accountStore(dir);
  await accounts.setPassword(user, secret);
  endOrphans(dir, accounts);
  out(`password of ${user} saved; ${user}'s sessions ended`);
  if (!config.accounts.includes(user)) out(`note: ${user} is not in accounts yet, so cannot sign in: tunnel-sso accounts ${dir} --add ${user}`);
}

/** App sessions whose root session is gone. */
function endOrphans(dir, accounts) {
  if (!fs.existsSync(path.join(dir, 'hub.db'))) return;
  const db = openHubDb(dir);
  try {
    db.prepare('DELETE FROM app_session WHERE root NOT IN (SELECT value FROM json_each(?))').run(JSON.stringify(accounts.sessions().map((s) => s.hash)));
  } finally { db.close(); }
}

function accountsCommand(args, out) {
  const { positional: [dir], options } = parse(args, { add: 'value', remove: 'value' });
  need(dir, '<dir>');
  const raw = readRaw(dir);
  raw.accounts = raw.accounts || [];
  const accounts = accountStore(dir);
  if (options.add) {
    checkUser(options.add);
    if (!raw.accounts.includes(options.add)) { raw.accounts.push(options.add); saveRaw(dir, raw); }
    out(`${options.add} added; restart the hub and the apps so they know it${accounts.users().includes(options.add) ? '' : `, and set a password: tunnel-sso password ${dir} ${options.add}`}`);
  }
  if (options.remove) {
    raw.accounts = raw.accounts.filter((u) => u !== options.remove);
    for (const a of Object.values(raw.apps || {})) if (Array.isArray(a.accounts)) a.accounts = a.accounts.filter((u) => u !== options.remove);
    saveRaw(dir, raw);
    accounts.removeUser(options.remove);
    endOrphans(dir, accounts);
    out(`${options.remove} removed, with its password and sessions`);
  }
  if (!options.add && !options.remove) {
    const users = new Set([...raw.accounts, ...accounts.users()]);
    if (!users.size) return out('no accounts yet');
    for (const u of [...users].sort()) {
      const notes = [raw.accounts.includes(u) ? 'may sign in' : 'not in accounts', accounts.users().includes(u) ? 'has a password' : 'no password'];
      out(`${u.padEnd(20)} ${notes.join(', ')}`);
    }
  }
}

const stamp = (ms) => new Date(ms).toISOString().slice(0, 16).replace('T', ' ');

function sessions(args, out) {
  const { positional: [dir] } = parse(args, {});
  need(dir, '<dir>');
  const list = accountStore(dir).sessions().sort((a, b) => b.created - a.created);
  if (!list.length) return out('nobody is signed in');
  out(`${'user'.padEnd(16)}${'device'.padEnd(10)}${'ip'.padEnd(40)}since (UTC)`);
  for (const s of list) out(`${s.user.padEnd(16)}${String(s.device || '-').padEnd(10)}${String(s.ip || '-').padEnd(40)}${stamp(s.created)}`);
}

function revoke(args, out) {
  const { positional: [dir, user] } = parse(args, {});
  need(dir, '<dir>');
  const accounts = accountStore(dir);
  const ended = accounts.revoke(user);
  endOrphans(dir, accounts);
  out(`${ended.length} session(s) ended${user ? ` for ${user}` : ''}; apps notice within a minute`);
}

// ── usage ────────────────────────────────────────────────────────────────────

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const pad = (n) => String(n).padStart(2, '0');

/** `today 08:12`, `yesterday 21:40`, `Dec 14 09:05`, `Dec 14 2025`: local time. */
function when(isoText, now = Date.now()) {
  const d = new Date(isoText);
  const today = new Date(now);
  const day = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  const diff = Math.round((day(today) - day(d)) / 86400000);
  if (diff === 0) return `today ${hm}`;
  if (diff === 1) return `yesterday ${hm}`;
  if (d.getFullYear() === today.getFullYear()) return `${MONTHS[d.getMonth()]} ${d.getDate()} ${hm}`;
  return `${MONTHS[d.getMonth()]} ${d.getDate()} ${d.getFullYear()}`;
}

function table(rows) {
  const widths = rows[0].map((_, i) => Math.max(...rows.map((r) => String(r[i]).length)));
  return rows.map((r) => r.map((c, i) => (i === r.length - 1 ? String(c) : String(c).padEnd(widths[i] + 2))).join('').trimEnd()).join('\n');
}

/** The last visit of each user to each app, one row per app and one column per user. */
function lastTable(rows, now = Date.now()) {
  if (!rows.length) return 'no visits logged yet';
  const twoInstallations = new Set(rows.map((r) => r.installation)).size > 1;
  const label = (r) => (twoInstallations ? `${r.installation}/${r.app}` : r.app);
  const apps = [...new Set(rows.map(label))].sort();
  const users = [...new Set(rows.map((r) => r.user))].sort();
  const cell = new Map(rows.map((r) => [`${label(r)}\0${r.user}`, r]));
  return table([['app', ...users], ...apps.map((a) => [a, ...users.map((u) => {
    const r = cell.get(`${a}\0${u}`);
    return r ? `${when(r.last, now)} · ${r.device || '?'}` : '-';
  })])]);
}

function visitList(rows, now = Date.now()) {
  if (!rows.length) return 'no visits in that period';
  return rows.map((v) => {
    const end = new Date(v.last);
    const head = `${when(v.first, now)} to ${pad(end.getHours())}:${pad(end.getMinutes())}  ${v.app}  ${v.user}  ${v.device || '?'}  ${v.requests} request(s), ${v.pages} page(s)`;
    const pages = v.pageList.map((p) => { const t = new Date(p.at); return `${pad(t.getHours())}:${pad(t.getMinutes())} ${p.path}`; });
    return pages.length ? `${head}\n    ${pages.join('\n    ')}` : head;
  }).join('\n');
}

function writeList(rows, now = Date.now()) {
  if (!rows.length) return 'no writes in that period';
  return table(rows.map((w) => [when(w.at, now), w.app, w.user, w.method, w.path, String(w.status ?? '-'), w.detail ? JSON.stringify(w.detail) : '']));
}

function usageCommand(args, out, { now = Date.now() } = {}) {
  const { options } = parse(args, { dir: 'value', db: 'value', user: 'value', account: 'value', app: 'value', days: 'value', writes: 'boolean', json: 'boolean' });
  let db = options.db;
  if (!db && options.dir) {
    const config = loadConfig(options.dir, { insecureOrigins: true });
    if (!config.usage) throw new Refused('this installation does not log usage ("usage": false)');
    db = config.usage.db;
  }
  if (!db) throw new UsageError('usage needs --dir <installation> or --db <file>');
  const user = options.user || options.account || null;
  const days = options.days === undefined ? 30 : Number(options.days);
  if (!Number.isFinite(days) || days < 0) throw new UsageError('--days takes a number of days');
  const filtered = user || options.app || options.days !== undefined;
  if (options.writes) {
    const rows = usage.writes({ db, user, app: options.app || null, days, now });
    return out(options.json ? JSON.stringify(rows, null, 2) : writeList(rows, now));
  }
  if (!filtered) {
    const rows = usage.last({ db });
    return out(options.json ? JSON.stringify(rows, null, 2) : lastTable(rows, now));
  }
  const rows = usage.visits({ db, user, app: options.app || null, days, now });
  return out(options.json ? JSON.stringify(rows, null, 2) : visitList(rows, now));
}

// ── cloudflared and doctor ───────────────────────────────────────────────────

function cloudflared(args, out) {
  const { positional: [dir], options } = parse(args, { tunnel: 'value' });
  need(dir, '<dir>');
  const config = loadConfig(dir, { insecureOrigins: true });
  const tunnel = options.tunnel || '<tunnel>';
  const host = (origin) => new URL(origin).host;
  out('# ingress lines for the cloudflared config.yml, before the final catch-all rule:');
  out(`  - hostname: ${host(config.hub.origin)}\n    service: ${config.hub.internal}`);
  for (const [id, a] of Object.entries(config.apps)) out(`  - hostname: ${host(a.origin)}\n    service: http://127.0.0.1:<port of ${id}>`);
  out('# DNS records, once per hostname:');
  for (const origin of [config.hub.origin, ...Object.values(config.apps).map((a) => a.origin)]) out(`cloudflared tunnel route dns ${tunnel} ${host(origin)}`);
}

/** `hostname -> service` pairs from a cloudflared config.yml, read line by line (no YAML library). */
function ingressOf(text) {
  const pairs = new Map();
  let hostname = null;
  for (const line of String(text).split(/\r?\n/)) {
    const h = line.match(/^\s*-?\s*hostname:\s*["']?([^"'\s#]+)/);
    if (h) { hostname = h[1].toLowerCase(); continue; }
    const s = line.match(/^\s*-?\s*service:\s*["']?([^"'\s#]+)/);
    if (s && hostname) { pairs.set(hostname, s[1]); hostname = null; }
  }
  return pairs;
}

const tryConnect = (host, port, ms = 700) => new Promise((resolve) => {
  const socket = net.connect({ host, port });
  const end = (open) => { socket.destroy(); resolve(open); };
  socket.setTimeout(ms, () => end(false));
  socket.once('connect', () => end(true));
  socket.once('error', () => end(false));
});

async function doctor(args, out, { fetchImpl = globalThis.fetch } = {}) {
  const { positional: [dir], options } = parse(args, { cloudflared: 'value' });
  need(dir, '<dir>');
  let failed = 0;
  const report = (ok, text) => { if (!ok) failed++; out(`${ok ? 'ok  ' : 'FIX '} ${text}`); };
  let config;
  try { config = loadConfig(dir); report(true, `${CONFIG_FILE} is valid (${Object.keys(config.apps).length} app(s))`); } catch (err) {
    report(false, err.message);
    throw new Refused(`${failed} check(s) failed`);
  }
  for (const id of Object.keys(config.apps)) {
    const file = path.join(dir, 'apps', id, 'secret');
    let text = null;
    try { text = fs.readFileSync(file, 'utf8').trim(); } catch { /* reported below */ }
    if (!isToken(text)) { report(false, `the secret of ${id} is missing or malformed: tunnel-sso app remove, then app add`); continue; }
    const mode = fs.statSync(file).mode & 0o777;
    report(process.platform === 'win32' || (mode & 0o077) === 0, `the secret of ${id} ${process.platform === 'win32' ? 'exists' : `has mode ${mode.toString(8)} (0600 expected)`}`);
  }
  try {
    const r = await fetchImpl(`${config.hub.internal}/signin`, { redirect: 'manual', signal: AbortSignal.timeout(3000) });
    await r.body?.cancel();
    report(r.status === 200, r.status === 200 ? `the hub answers at ${config.hub.internal}`
      : `something answers at ${config.hub.internal}/signin with ${r.status}, not the hub's sign-in page: is the hub app running there?`);
  } catch (err) {
    report(false, `the hub does not answer at ${config.hub.internal}: ${err.cause ? err.cause.code || err.cause.message : err.message}`);
  }
  const ports = new Set([Number(new URL(config.hub.internal).port || 80)]);
  if (options.cloudflared) {
    const ingress = ingressOf(fs.readFileSync(options.cloudflared, 'utf8'));
    for (const [id, origin] of [[config.hub.id, config.hub.origin], ...Object.entries(config.apps).map(([id, a]) => [id, a.origin])]) {
      const service = ingress.get(new URL(origin).hostname);
      if (!service) { report(false, `${id}: no ingress for ${new URL(origin).hostname} in ${options.cloudflared}`); continue; }
      let u = null;
      try { u = new URL(service); } catch { /* reported below */ }
      const loopback = u && ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname) && u.protocol === 'http:';
      report(!!loopback, `${id}: ${new URL(origin).hostname} -> ${service}${loopback ? '' : ' (should be http:// on loopback)'}`);
      if (loopback) ports.add(Number(u.port || 80));
    }
  }
  const addresses = Object.values(os.networkInterfaces()).flat().filter((i) => i && !i.internal && i.family === 'IPv4').map((i) => i.address);
  const probes = await Promise.all([...ports].map(async (port) => {
    const answers = await Promise.all(addresses.map((address) => tryConnect(address, port)));
    return { port, open: addresses.filter((_, i) => answers[i]) };
  }));
  for (const { port, open } of probes) {
    report(!open.length, open.length ? `port ${port} answers on ${open.join(', ')}: listen on 127.0.0.1 only, or the network reaches the app around the tunnel` : `port ${port} answers on loopback only`);
  }
  if (failed) throw new Refused(`${failed} check(s) failed`);
}

// ── entry ────────────────────────────────────────────────────────────────────

async function main(argv, { out = (line, o = {}) => process.stdout.write(`${line}${o.newline === false ? '' : '\n'}`), err = (line) => process.stderr.write(`${line}\n`), stdin = process.stdin, now, fetchImpl } = {}) {
  const [command, ...args] = argv;
  try {
    switch (command) {
      case 'init': init(args, out); break;
      case 'app': appCommand(args, out); break;
      case 'password': await password(args, out, { stdin }); break;
      case 'accounts': accountsCommand(args, out); break;
      case 'sessions': sessions(args, out); break;
      case 'revoke': revoke(args, out); break;
      case 'usage': usageCommand(args, out, { now }); break;
      case 'cloudflared': cloudflared(args, out); break;
      case 'doctor': await doctor(args, out, { fetchImpl }); break;
      case undefined: case 'help': case '--help': case '-h': out(HELP.trimEnd()); break;
      default: {
        const near = closest(command, COMMANDS);
        throw new UsageError(`unknown command "${command}"${near ? ` (did you mean "${near}"?)` : ''}`);
      }
    }
    return 0;
  } catch (e) {
    if (e instanceof UsageError) { err(`tunnel-sso: ${e.message}\n\n${HELP.trimEnd()}`); return 2; }
    err(`tunnel-sso: ${e.message}`);
    return 1;
  }
}

module.exports = { main, when, lastTable, visitList, ingressOf, HELP };
