'use strict';
// The installation's configuration: tunnel-sso.json, checked at start. A typo must fail loudly, never switch a
// rule off. Section 1 of docs/spec.md.

const fs = require('node:fs');
const path = require('node:path');
const { closest } = require('./util');

const CONFIG_FILE = 'tunnel-sso.json';
const ID = /^[a-z0-9-]{1,32}$/;
const USER = /^[a-z0-9._-]{1,64}$/;
const COOKIE_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;
const TOP = ['name', 'title', 'icon', 'accounts', 'hub', 'apps', 'usage', 'cookies'];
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
  if (u.origin !== String(value)) fail(`${where}: "${value}" must be an origin, like https://app.example.com, with no path or slash at the end`);
  if (u.protocol === 'https:') return u.origin;
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname) || u.hostname.endsWith('.localhost');
  if (u.protocol === 'http:' && insecure && loopback) return u.origin;
  return fail(`${where}: "${value}" must be https://${insecure ? ' (or http:// on a loopback or *.localhost name)' : ''}`);
}

function checkInternal(value) {
  let u;
  try { u = new URL(String(value)); } catch { fail(`hub.internal: "${value}" is not a URL`); }
  if (u.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname) || (u.pathname !== '/' && u.pathname !== '')) {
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
 * `insecureOrigins` allows http:// loopback origins (also when NODE_ENV is "test").
 */
function checkConfig(raw, { dir = '.', insecureOrigins = process.env.NODE_ENV === 'test' } = {}) {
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

  let usage = { db: path.resolve(dir, 'usage.db') };
  if (raw.usage === false) usage = null;
  else if (raw.usage !== undefined) {
    onlyKnown(raw.usage, ['db'], 'usage');
    if (typeof raw.usage.db !== 'string' || !raw.usage.db) fail('usage.db must be a file path');
    usage = { db: path.resolve(dir, raw.usage.db) };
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

/** Reads `<dir>/tunnel-sso.json`, applies `overrides` (merged one level deep) and checks the result. */
function loadConfig(dir, { config: overrides, insecureOrigins } = {}) {
  const file = path.join(dir, CONFIG_FILE);
  let raw;
  try {
    raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') fail(`${file} does not exist: create the installation with "tunnel-sso init"`);
    fail(`${file} is not valid JSON: ${err.message}`);
  }
  if (overrides) {
    for (const [key, value] of Object.entries(overrides)) {
      raw[key] = value && typeof value === 'object' && !Array.isArray(value) && raw[key] && typeof raw[key] === 'object'
        ? { ...raw[key], ...value } : value;
    }
  }
  return checkConfig(raw, { dir, insecureOrigins: insecureOrigins ?? process.env.NODE_ENV === 'test' });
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

module.exports = { CONFIG_FILE, ID, USER, ConfigError, checkConfig, loadConfig, allowedAt, originsOf, appCookieName };
