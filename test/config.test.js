'use strict';
// Section 1: a configuration error throws at start, names the field, and suggests the closest valid name.

const test = require('node:test');
const assert = require('node:assert/strict');
const { checkConfig, ConfigError } = require('../src/config');

const base = () => ({
  name: 'family',
  accounts: ['ana', 'bob'],
  hub: { id: 'diet', origin: 'https://diet.example.com', internal: 'http://127.0.0.1:3100' },
  apps: { recipes: { origin: 'https://recipes.example.com' }, budget: { origin: 'https://budget.example.com', accounts: ['ana'] } },
});

const refuses = (change, pattern, options = { insecureOrigins: false }) => {
  const c = base();
  change(c);
  assert.throws(() => checkConfig(c, options), (err) => err instanceof ConfigError && pattern.test(err.message), String(pattern));
};

test('a valid configuration comes back normalized, with defaults', () => {
  const c = checkConfig(base(), { dir: '/srv/family', insecureOrigins: false });
  assert.equal(c.title, 'family');
  assert.equal(c.cookies.hub, '__Host-family-hub');
  assert.equal(c.cookies.app, '__Host-{app}-family');
  assert.deepEqual(c.apps.recipes, { origin: 'https://recipes.example.com', accounts: null, title: null });
  assert.match(c.usage.db, /usage\.db$/);
  assert.equal(checkConfig({ ...base(), usage: false }).usage, null);
});

test('typos are named, with the closest valid name', () => {
  refuses((c) => { c.acounts = c.accounts; delete c.accounts; }, /unknown field "acounts" \(did you mean "accounts"\?\)/);
  refuses((c) => { c.hub.orgin = c.hub.origin; }, /hub: unknown field "orgin" \(did you mean "origin"\?\)/);
  refuses((c) => { c.apps.recipes.acounts = ['ana']; }, /apps\.recipes: unknown field "acounts"/);
  refuses((c) => { c.apps.budget.accounts = ['anna']; }, /"anna" is not in accounts \(did you mean "ana"\?\)/);
  refuses((c) => { c.cookies = { previus: {} }; }, /did you mean "previous"/);
});

test('names, ids and accounts', () => {
  refuses((c) => { c.name = 'Family'; }, /name: "Family"/);
  refuses((c) => { c.name = 'x'.repeat(33); }, /name:/);
  refuses((c) => { c.accounts = ['ana', 'ana']; }, /"ana" appears twice/);
  refuses((c) => { c.accounts = ['Ana']; }, /not a valid user name/);
  refuses((c) => { c.apps.Recipes = { origin: 'https://x.example.com' }; }, /apps: "Recipes"/);
  refuses((c) => { c.apps.diet = { origin: 'https://x.example.com' }; }, /the hub's app is configured in hub/);
});

test('origins are https with nothing after them; the same origin twice is refused', () => {
  refuses((c) => { c.hub.origin = 'http://diet.example.com'; }, /must be https/);
  refuses((c) => { c.apps.recipes.origin = 'https://recipes.example.com/'; }, /must be an origin/);
  refuses((c) => { c.apps.recipes.origin = 'https://recipes.example.com/app'; }, /must be an origin/);
  refuses((c) => { c.apps.recipes.origin = 'https://diet.example.com'; }, /already the origin of hub "diet"/);
  refuses((c) => { c.apps.recipes.origin = 'http://127.0.0.1:4000'; }, /must be https/);
  const local = base();
  local.apps.recipes.origin = 'http://recipes.localhost:4101';
  assert.equal(checkConfig(local, { insecureOrigins: true }).apps.recipes.origin, 'http://recipes.localhost:4101', 'insecure origins only when asked');
  const lan = base();
  lan.apps.recipes.origin = 'http://192.168.0.10:4101';
  assert.throws(() => checkConfig(lan, { insecureOrigins: true }), /must be https/, 'and never off loopback');
});

test('the hub is reached over loopback only', () => {
  refuses((c) => { c.hub.internal = 'http://192.168.0.10:3100'; }, /loopback only/);
  refuses((c) => { c.hub.internal = 'https://127.0.0.1:3100'; }, /loopback only/);
  refuses((c) => { c.hub.internal = 'http://127.0.0.1:3100/hub'; }, /loopback only/);
  for (const ok of ['http://127.0.0.1:3100', 'http://localhost:3100', 'http://[::1]:3100']) {
    const c = base();
    c.hub.internal = ok;
    assert.doesNotThrow(() => checkConfig(c, { insecureOrigins: false }), ok);
  }
});

test('cookie names: __Host- for the current ones, {app} in the app template, a Domain only for previous ones', () => {
  refuses((c) => { c.cookies = { hub: 'family-hub' }; }, /must start with __Host-/);
  refuses((c) => { c.cookies = { app: '__Host-session' }; }, /must contain \{app\}/);
  refuses((c) => { c.cookies = { hub: '__Host-a b' }; }, /not a valid cookie name/);
  refuses((c) => { c.cookies = { previous: { app: ['__Host-old'] } }; }, /every name must contain \{app\}/);
  refuses((c) => { c.cookies = { previous: { hub: [{ name: '__Secure-old', domain: 'not a domain' }] } }; }, /is not a domain/);
  const c = base();
  c.cookies = { previous: { hub: ['__Host-old', { name: '__Secure-old', domain: 'example.com' }], app: ['__Host-{app}-old'] } };
  assert.deepEqual(checkConfig(c).cookies.previous.hub, [{ name: '__Host-old', domain: null }, { name: '__Secure-old', domain: 'example.com' }]);
});
