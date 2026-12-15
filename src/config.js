'use strict';
// The installation's configuration: tunnel-sso.json, checked at start. A typo must fail loudly, never switch a
// rule off. Section 1 of docs/spec.md.

const fs = require('node:fs');
const path = require('node:path');
const { closest } = require('./util');
const { LOOPBACK_HOSTS } = require('./request');

const CONFIG_FILE = 'tunnel-sso.json';
const ID = /^[a-z0-9-]{1,32}$/;
const USER = /^[a-z0-9._-]{1,64}$/;
const COOKIE_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;
const TOP = ['name', 'title', 'icon', 'accounts', 'hub', 'apps', 'usage', 'cookies'];
const USAGE = ['db', 'query'];
const HUB = ['id', 'origin', 'internal', 'title'];
const APP = ['origin', 'accounts', 'title'];
const COOKIES = ['hub', 'app', 'previous'];
const PREVIOUS = ['hub', 'app'];

class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
    this.code = 'TUNNEL_SSO_CONFIG';
  }
}

const fail = (message) => { throw new ConfigError(message); };

function onlyKnown(object, known, where) {
  if (!object || typeof object !== 'object' || Array.isArray(object)) fail(`${where} must be an object`);
  for (const key of Object.keys(object)) {
    if (!known.includes(key)) {
      const near = closest(key, known);
      fail(`${where}: unknown field "${key}"${near ? ` (did you mean "${near}"?)` : ''}; known fields: ${known.join(', ')}`);
    }
  }
}

/**
 * An origin the installation may use: `https://host[:port]` with nothing after it. With `insecure`, also
 * `http://` on a loopback name or a `*.localhost` name, for tests and the demo.
 */
function checkOrigin(value, where, insecure) {
  let u;
  try { u = new URL(String(value)); } catch { fail(`${where}: "${value}" is not a URL`); }
  if (u.origin !== String(value)) {
    const plain = u.pathname === '/' && !u.search && !u.hash && !u.username && !u.password && /^https?:$/.test(u.protocol);
    fail(plain ? `${where}: "${value}" must be an origin, written as the browser writes it: ${u.origin}`
      : `${where}: "${value}" must be an origin, like https://app.example.com, with no path or slash at the end`);
  }
  if (u.protocol === 'https:') return u.origin;
  const loopback = LOOPBACK_HOSTS.includes(u.hostname) || u.hostname.endsWith('.localhost');
  if (u.protocol === 'http:' && insecure && loopback) return u.origin;
  if (u.protocol === 'http:' && loopback) fail(`${where}: "${value}" must be https://; http:// on a loopback or *.localhost name is only for a demo or a test (insecureOrigins: true, or --insecure in the CLI)`);
  return fail(`${where}: "${value}" must be https://${insecure ? ' (or http:// on a loopback or *.localhost name)' : ''}`);
}

function checkInternal(value) {
  let u;
  try { u = new URL(String(value)); } catch { fail(`hub.internal: "${value}" is not a URL`); }
  if (u.protocol !== 'http:' || !LOOPBACK_HOSTS.includes(u.hostname) || (u.pathname !== '/' && u.pathname !== '')) {
    fail(`hub.internal: "${value}" must be http:// on 127.0.0.1, localhost or [::1], with no path: apps reach the hub over loopback only`);
  }
  return u.origin;
}

function checkAccounts(list, where, known) {
  if (!Array.isArray(list)) fail(`${where} must be a list of user names`);
  const seen = new Set();
  for (const user of list) {
    if (typeof user !== 'string' || !USER.test(user)) fail(`${where}: "${user}" is not a valid user name (a-z, 0-9, dot, dash, underscore)`);
    if (seen.has(user)) fail(`${where}: "${user}" appears twice`);
    if (known && !known.includes(user)) {
      const near = closest(user, known);
      fail(`${where}: "${user}" is not in accounts${near ? ` (did you mean "${near}"?)` : ''}`);
    }
    seen.add(user);
  }
  return [...list];
}

function checkCookieName(value, where, { current }) {
  if (typeof value === 'object' && value !== null && !current) {
    onlyKnown(value, ['name', 'domain'], where);
    checkCookieName(value.name, `${where}.name`, { current: false });
    if (value.domain !== undefined && !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(String(value.domain))) fail(`${where}.domain: "${value.domain}" is not a domain`);
    return { name: value.name, domain: value.domain || null };
  }
  if (typeof value !== 'string' || !COOKIE_NAME.test(value.split('{app}').join('app'))) fail(`${where}: "${value}" is not a valid cookie name`);
  if (current && !value.startsWith('__Host-')) fail(`${where}: "${value}" must start with __Host- (this host only, HTTPS only, no Domain)`);
  return current ? value : { name: value, domain: null };
}

/**
 * Checks a configuration object and returns it normalized, with defaults filled in. `dir` resolves relative paths;
 * `insecureOrigins` allows http:// origins on loopback and *.localhost names (tests and the demo).
 */
function checkConfig(raw, { dir = '.', insecureOrigins = false } = {}) {
  onlyKnown(raw, TOP, 'tunnel-sso.json');
  const name = raw.name;
  if (typeof name !== 'string' || !ID.test(name)) fail(`name: "${name}" must be 1 to 32 characters of a-z, 0-9 and dash`);
  const accounts = checkAccounts(raw.accounts ?? [], 'accounts');

  onlyKnown(raw.hub, HUB, 'hub');
  const hubId = raw.hub.id;
  if (typeof hubId !== 'string' || !ID.test(hubId)) fail(`hub.id: "${hubId}" must be 1 to 32 characters of a-z, 0-9 and dash`);
  const hub = {
    id: hubId,
    origin: checkOrigin(raw.hub.origin, 'hub.origin', insecureOrigins),
    internal: checkInternal(raw.hub.internal),
    title: raw.hub.title === undefined ? null : String(raw.hub.title),
  };

  const apps = {};
  const origins = new Map([[hub.origin, `hub "${hub.id}"`]]);
  if (raw.apps !== undefined) {
    if (!raw.apps || typeof raw.apps !== 'object' || Array.isArray(raw.apps)) fail('apps must be an object of app id to { origin }');
    for (const [id, app] of Object.entries(raw.apps)) {
      if (!ID.test(id)) fail(`apps: "${id}" must be 1 to 32 characters of a-z, 0-9 and dash`);
      if (id === hub.id) fail(`apps.${id}: the hub's app is configured in hub, not in apps`);
      onlyKnown(app, APP, `apps.${id}`);
      const origin = checkOrigin(app.origin, `apps.${id}.origin`, insecureOrigins);
      if (origins.has(origin)) fail(`apps.${id}.origin: ${origin} is already the origin of ${origins.get(origin)}`);
      origins.set(origin, `app "${id}"`);
      apps[id] = {
        origin,
        accounts: app.accounts === undefined ? null : checkAccounts(app.accounts, `apps.${id}.accounts`, accounts),
        title: app.title === undefined ? null : String(app.title),
      };
    }
  }

  let usage = { db: path.resolve(dir, 'usage.db'), query: false };
  if (raw.usage === false) usage = null;
  else if (raw.usage !== undefined) {
    onlyKnown(raw.usage, USAGE, 'usage');
    if (raw.usage.db !== undefined && (typeof raw.usage.db !== 'string' || !raw.usage.db)) fail('usage.db must be a file path');
    if (raw.usage.query !== undefined && typeof raw.usage.query !== 'boolean') fail('usage.query must be true or false');
    usage = { db: path.resolve(dir, raw.usage.db ?? 'usage.db'), query: raw.usage.query === true };
  }

  const c = raw.cookies ?? {};
  onlyKnown(c, COOKIES, 'cookies');
  const cookies = {
    hub: checkCookieName(c.hub ?? `__Host-${name}-hub`, 'cookies.hub', { current: true }),
    app: checkCookieName(c.app ?? `__Host-{app}-${name}`, 'cookies.app', { current: true }),
    previous: { hub: [], app: [] },
  };
  if (!cookies.app.includes('{app}')) fail(`cookies.app: "${cookies.app}" must contain {app}, which becomes each app's id`);
  if (c.previous !== undefined) {
    onlyKnown(c.previous, PREVIOUS, 'cookies.previous');
    for (const kind of PREVIOUS) {
      const list = c.previous[kind] ?? [];
      if (!Array.isArray(list)) fail(`cookies.previous.${kind} must be a list`);
      cookies.previous[kind] = list.map((entry, i) => checkCookieName(entry, `cookies.previous.${kind}[${i}]`, { current: false }));
      if (kind === 'app' && cookies.previous.app.some((p) => !p.name.includes('{app}'))) fail('cookies.previous.app: every name must contain {app}');
    }
  }

  // a session cookie with the name of a cookie the login uses would be overwritten by it: the sign-in loops
  const device = `__Host-${name}-device`;
  if (cookies.hub === device) fail(`cookies.hub: "${device}" is already the hub's device cookie; pick another name`);
  const taken = new Map([[cookies.hub, 'cookies.hub'], [device, 'the hub\'s device cookie']]);
  for (const id of Object.keys(apps)) {
    for (const kind of ['login', 'next', 'again']) taken.set(`__Host-${id}-${kind}`, `the sign-in cookie of app "${id}"`);
  }
  const clash = (cookieName, where) => { if (taken.has(cookieName)) fail(`${where}: "${cookieName}" is already ${taken.get(cookieName)}; pick another name`); };
  for (const id of Object.keys(apps)) clash(appCookieName(cookies.app, id), 'cookies.app');
  for (const p of cookies.previous.hub) clash(p.name, 'cookies.previous.hub');
  for (const id of Object.keys(apps)) {
    for (const p of cookies.previous.app) {
      const n = appCookieName(p.name, id);
      if (n === appCookieName(cookies.app, id) || taken.has(n)) fail(`cookies.previous.app: "${p.name}" names a cookie in use for app "${id}" (${n})`);
    }
  }

  return {
    name,
    title: raw.title === undefined ? name : String(raw.title),
    icon: raw.icon === undefined ? null : String(raw.icon),
    accounts,
    hub,
    apps,
    usage,
    cookies,
  };
}

/**
 * The first key that appears twice in one object of a JSON text, as a dotted path; null when none does.
 * `JSON.parse` keeps the last one silently, and a repeated app would replace the first one's allow list.
 */
function repeatedKey(text) {
  const stack = []; // per open object or array: { keys: Set | null, path, key }
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const top = stack[stack.length - 1];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      if (top && top.keys && expectKey) {
        const key = JSON.parse(text.slice(i, j + 1));
        const where = top.path ? `${top.path}.${key}` : key;
        if (top.keys.has(key)) return where;
        top.keys.add(key);
        top.key = key;
        expectKey = false;
      }
      i = j;
    } else if (c === '{' || c === '[') {
      const parent = top ? (top.keys ? (top.path ? `${top.path}.${top.key}` : top.key) : `${top.path}[]`) : '';
      stack.push({ keys: c === '{' ? new Set() : null, path: parent, key: null });
      expectKey = c === '{';
    } else if (c === '}' || c === ']') {
      stack.pop();
    } else if (c === ',') {
      expectKey = !!(top && top.keys);
    }
  }
  return null;
}

const isPlainObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

/** `overrides` laid over `raw` field by field: objects merge, anything else (a list, a value, false) replaces. */
function merge(raw, overrides) {
  if (!isPlainObject(raw) || !isPlainObject(overrides)) return overrides;
  const out = { ...raw };
  for (const [key, value] of Object.entries(overrides)) out[key] = isPlainObject(value) && isPlainObject(raw[key]) ? merge(raw[key], value) : value;
  return out;
}

/** Reads `<dir>/tunnel-sso.json`, lays `overrides` over it field by field, and checks the result. */
function loadConfig(dir, { config: overrides, insecureOrigins = false } = {}) {
  const file = path.join(dir, CONFIG_FILE);
  let text;
  let raw;
  try {
    text = fs.readFileSync(file, 'utf8');
    raw = JSON.parse(text);
  } catch (err) {
    if (err.code === 'ENOENT') fail(`${file} does not exist: create the installation with "tunnel-sso init"`);
    fail(`${file} is not valid JSON: ${err.message}`);
  }
  const twice = repeatedKey(text);
  if (twice) fail(`${file}: "${twice}" appears twice; JSON would keep only the last one`);
  if (overrides) raw = merge(raw, overrides);
  return checkConfig(raw, { dir, insecureOrigins });
}

/** Who may use `appId`: the app's allow list, else every account of the installation. */
const allowedAt = (config, appId, user) => {
  if (!config.accounts.includes(user)) return false;
  const app = config.apps[appId];
  return !app || !app.accounts || app.accounts.includes(user);
};

/** Every origin of the installation: the hub's and each app's. */
const originsOf = (config) => [config.hub.origin, ...Object.values(config.apps).map((a) => a.origin)];

const appCookieName = (template, appId) => template.split('{app}').join(appId);

module.exports = { CONFIG_FILE, ID, USER, ConfigError, checkConfig, loadConfig, repeatedKey, allowedAt, originsOf, appCookieName };
