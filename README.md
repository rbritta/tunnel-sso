# tunnel-sso

One login for the small web apps you run at home behind a Cloudflare Tunnel, and a record of who opened which app and when. A Node library with no dependencies: an app adds one line to put its pages behind the login.

> **Status: design.** This repository holds the design ([DESIGN.md](DESIGN.md)) and the specification ([docs/spec.md](docs/spec.md)); the code is being written against them. It is extracted from a private setup where the same rules have protected about twenty-five apps, in two installations, since October 2026.

## Why

Self-hosting a dozen small apps is easy now: each one is a Node process on the home machine, and a Cloudflare Tunnel gives each its own subdomain without opening a port. Logging into them is the part that stays hard.

- **A login per app** means a password page, a session store and brute-force protection written again in each app, and the family typing a password a dozen times.
- **A cookie for the whole domain** (`Domain=example.com`) logs you in once, but every subdomain receives it, including the dev server you started last night and the app a friend runs on your tunnel.
- **An identity provider** (Authelia, Authentik, Keycloak, Cloudflare Access) is built for a reverse proxy and a team: containers, an external identity, an email code, and a login page on another origin. On an iPhone, an app installed on the home screen keeps its own cookies, and a jump to another origin opens a Safari sheet that never comes back to the app.
- **Nobody knows who used what.** Logs say a request arrived; they do not answer "did my partner open the budget app this week?" or "when did I last use the recipes app?".

tunnel-sso is the piece in between: a hub that lives inside one of your apps (the one installed on the phone), its own cookie for every app, and an access log you can ask questions in plain words.

## What it does

- **One password, many apps.** The password is typed only at the hub. Every other app gets its own `__Host-` cookie through an authorization-code exchange with PKCE: already signed in at the hub, opening another app is a redirect, not a form.
- **Installations.** One hub with its accounts and its apps is an installation. Two installations on the same machine share nothing: the family's apps with two accounts, the admin tools with one, and a bug in one cannot open the other.
- **Who opened what.** Every request with an account extends a *visit*: app, account, device, from when to when, and the pages opened. `tunnel-sso usage` answers "last time each account opened each app" and lists the visits of one account or one app. Writes (anything but GET and HEAD) are audited apart, with the status code and whatever detail the app adds.
- **The machine itself is let in.** A request born on the host (a bot, a headless browser, a test) that did not come through the tunnel needs no account, and a web page open on the same machine cannot use that door.
- **Rules for a shared parent domain.** No cookie for the whole domain, no reads by a sibling subdomain (script, fetch, frame), writes only from an app of the same installation, HSTS on every answer.
- **Brute force costs the attacker, not the user.** Five wrong passwords lock that IP for fifteen minutes, never the account; wrong answers wait longer and longer; the locks survive a restart.

## How it looks (planned API)

```js
const http = require('node:http');
const sso = require('tunnel-sso');

// in the app that hosts the hub (the one installed on the phone)
const hub = sso.hub({ dir: '/srv/tunnel-sso/family' });
http.createServer(hub.protect(handler, { public: [/^\/favicon\.png$/, /^\/manifest\.webmanifest$/] })).listen(3100, '127.0.0.1');

// in every other app of the installation
const app = sso.app({ dir: '/srv/tunnel-sso/family', id: 'recipes' });
http.createServer(app.protect(handler)).listen(3101, '127.0.0.1');

function handler(req, res) {
  // req.account: { user: 'ana' }, or { user: null, local: true } for the machine itself
  res.end(`hello ${req.account.user || 'machine'}`);
}
```

```
$ tunnel-sso password /srv/tunnel-sso/family ana        # reads the password from stdin
$ tunnel-sso usage
App        ana                       bob
Budget     today 08:12 · iPhone      -
Recipes    yesterday 21:40 · iPhone  today 07:58 · Windows
$ tunnel-sso usage --account ana --app recipes --days 30
```

## Limits

- **One machine.** Sessions, codes and the access log are SQLite files next to the accounts. Several processes on the same host are fine; several hosts are not.
- **Node apps.** Protection wraps a `node:http` request handler. Apps in other languages wait for the proxy mode on the [roadmap](TODO.md).
- **Passwords only.** No second factor and no passkeys yet; both are on the roadmap.
- **Not an identity provider for other software.** The hub speaks to the apps of its installation over loopback, not OpenID Connect to the world.

[Design](DESIGN.md) · [Specification](docs/spec.md) · [Roadmap](TODO.md) · [License: MIT](LICENSE)
