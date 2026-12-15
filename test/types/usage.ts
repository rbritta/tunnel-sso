// The README's examples and the public API, written against index.d.ts. `npm run test:types` checks that it
// compiles; it never runs. When the README changes an example, change it here too.
import * as http from 'node:http';
import * as sso from '../../index';
import { usage, ConfigError } from '../../index';
import type { Account, App, AppSession, Hub, HubSession, LastVisit, ProtectedRequest, Visit, Write } from '../../index';

declare const console: { log(...args: unknown[]): void };

// README: protect an app
function handler(req: ProtectedRequest, res: http.ServerResponse): void {
  // req.account: { user: 'ana' }, or { user: null, local: true } for the machine itself
  const account: Account = req.account;
  res.end(`hello ${account.user || 'machine'}`);
}

// README: the handler is any (req, res) function, as in the README
const inline = (hub: Hub) => hub.protect((req, res) => { res.end(req.account.user ?? 'nobody'); }, { local: false });

// README: Express (any app callable as (req, res))
declare const expressApp: (req: http.IncomingMessage, res: http.ServerResponse) => void;
function express(app: App): void {
  http.createServer(app.protect(expressApp)).listen(3102, '127.0.0.1');
}

function hubApp(): Hub {
  const hub = sso.hub({ dir: '/srv/tunnel-sso/family' });
  const server = http.createServer(hub.protect(handler, { public: [/^\/icon\.png$/, /^\/manifest\.webmanifest$/] }));
  server.listen(3100, '127.0.0.1');
  return hub;
}

function otherApp(): App {
  const app = sso.app({ dir: '/srv/tunnel-sso/family', id: 'recipes' });
  http.createServer(app.protect(handler)).listen(3101, '127.0.0.1');
  return app;
}

// README: strings and colors
function localized(): Hub {
  return sso.hub({
    dir: '/srv/tunnel-sso/family',
    strings: { lang: 'fr', signIn: 'Connexion', user: 'Utilisateur', password: 'Mot de passe', submit: 'Se connecter' },
    colors: { accent: '#2f9e44' },
  });
}

// README: deep in the code
function deep(): string | null {
  sso.detail({ record: 42, action: 'delete' });
  return sso.currentAccount();
}

// README: who opened what
function report(): void {
  for (const v of usage.visits({ db: '/srv/tunnel-sso/family/usage.db', user: 'ana', days: 7 })) {
    console.log(v.app, v.first, v.last, v.device, v.pageList.map((p) => p.path));
  }
  const last: LastVisit[] = usage.last({ db: '/srv/tunnel-sso/family/usage.db' });
  const writes: Write[] = usage.writes({ db: '/srv/tunnel-sso/family/usage.db', app: 'budget', days: 30 });
  const visits: Visit[] = usage.visits({ db: '/srv/tunnel-sso/family/usage.db', installation: 'family', limit: 10, pages: 3 });
  console.log(last.length, writes.map((w) => w.detail), visits.length);
}

// A server that cannot be wrapped: the pieces of protect.
async function byHand(hub: Hub, app: App, req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  if (await app.routes(req, res)) return;
  const s: AppSession | null = await app.session(req);
  if (s) {
    res.appendHeader('set-cookie', s.cookies);
    app.track(req, res, s.user);
  }
  const root: HubSession | null = await hub.session(req);
  console.log(root && root.device, app.cookieName, sso.isLocal(req), sso.isPage(req));
}

// The hub's accounts, and a config error.
async function admin(hub: Hub): Promise<void> {
  await hub.accounts.setPassword('ana', 'a long passphrase');
  const ended: number = hub.accounts.revoke('bob') + hub.accounts.revoke();
  console.log(hub.accounts.users(), hub.accounts.sessions().map((s) => s.expires), ended);
  try {
    sso.app({ dir: '/srv/tunnel-sso/family', id: 'recipes', config: { apps: { recipes: { origin: 'https://r.example.com' } } }, insecureOrigins: false });
    sso.hub({ dir: '/srv/tunnel-sso/family', config: { hub: { origin: 'https://hub.example.com' }, usage: { query: true } } });
    sso.hub({ dir: '/srv/tunnel-sso/family', config: { cookies: { previous: { hub: [{ name: '__Host-old' }, { name: '__Secure-old', domain: 'example.com' }] } } } });
  } catch (err) {
    if (err instanceof ConfigError) console.log(err.code === 'TUNNEL_SSO_CONFIG', err.message);
  }
  hub.close();
}

export { hubApp, otherApp, inline, express, localized, deep, report, byHand, admin };
