'use strict';
// An installation running on loopback: a hub and apps, each a real node:http server on an ephemeral port.

const path = require('node:path');
const sso = require('../src');
const { accountStore } = require('../src/accounts');
const { tempDir, listen, writeInstallation, whoami } = require('./helpers');

const PASSWORDS = { ana: 'correct horse battery', bob: 'bobs own passphrase' };

/**
 * Starts `family` (hub `diet`, apps from `apps`, each `{ accounts? }`), with passwords for ana and bob. Options go to
 * hub() and app() (`now`, `sleep`...). Returns the servers, the objects and `stop()`.
 */
async function family({ name = 'family', apps = { recipes: {}, budget: { accounts: ['ana'] } }, accounts = ['ana', 'bob'], dir = tempDir(), cookies, usage, options = {}, protectOptions = {}, handler = whoami } = {}) {
  const hubServer = await listen();
  const appServers = {};
  for (const id of Object.keys(apps)) appServers[id] = await listen();
  const started = [hubServer, ...Object.values(appServers)];
  try {
  const config = writeInstallation(dir, {
    name,
    accounts,
    cookies,
    usage: usage === undefined ? { db: path.join(dir, 'usage.db') } : usage,
    hub: { id: 'diet', origin: hubServer.origin, internal: hubServer.origin },
    apps: Object.fromEntries(Object.entries(apps).map(([id, a]) => [id, { origin: appServers[id].origin, ...a }])),
  });
  const store = accountStore(dir);
  for (const user of accounts) if (PASSWORDS[user]) await store.setPassword(user, PASSWORDS[user]);
  const quiet = [];
  const log = (line) => quiet.push(line);
  const hub = sso.hub({ dir, log, insecureOrigins: true, ...options });
  hubServer.set(hub.protect(handler, protectOptions));
  const appObjects = {};
  for (const id of Object.keys(apps)) {
    appObjects[id] = sso.app({ dir, id, log, insecureOrigins: true, sleep: async () => {}, ...options });
    appServers[id].set(appObjects[id].protect(handler, protectOptions));
  }
  return {
    dir,
    config,
    hub,
    apps: appObjects,
    hubServer,
    appServers,
    origin: (id) => (id === 'diet' ? hubServer.origin : appServers[id].origin),
    logLines: quiet,
    async stop() {
      hub.close();
      for (const a of Object.values(appObjects)) a.close();
      await hubServer.close();
      for (const s of Object.values(appServers)) await s.close();
    },
  };
  } catch (err) {
    for (const s of started) await s.close();
    throw err;
  }
}

module.exports = { family, PASSWORDS };
