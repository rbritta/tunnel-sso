# tunnel-sso

[![CI](https://github.com/rbritta/tunnel-sso/actions/workflows/ci.yml/badge.svg)](https://github.com/rbritta/tunnel-sso/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/github/license/rbritta/tunnel-sso)](LICENSE)

One login for the small web apps you run at home behind a Cloudflare Tunnel, and a record of who opened which app and when. A Node library with no dependencies: an app wraps its request handler once and its pages are behind the login.

[Why](#why) · [What it does](#what-it-does) · [Try it](#try-it) · [Install](#install) · [Set up an installation](#set-up-an-installation) · [Protect an app](#protect-an-app) · [Who opened what](#who-opened-what) · [The rules](#the-rules) · [API](#api) · [CLI](#cli) · [Limits](#limits) · [Design](DESIGN.md) · [Specification](docs/spec.md) · [For AI agents](AGENTS.md) · [Roadmap](TODO.md)

## Why

Self-hosting a dozen small apps is easy now: each one is a Node process on the home machine, and a Cloudflare Tunnel gives each its own subdomain without opening a port. Logging into them is the part that stays hard.

- **A login per app** means a password page, a session store and brute-force protection written again in each app, and the family typing a password a dozen times.
- **A cookie for the whole domain** (`Domain=example.com`) logs you in once, but every subdomain receives it, including the dev server you started last night and the app a friend runs on your tunnel.
- **An identity provider** (Authelia, Authentik, Keycloak, Cloudflare Access) is built for a reverse proxy and a team: containers, an external identity, an email code, and a login page on another origin. On an iPhone, an app installed on the home screen keeps its own cookies, and a jump to another origin opens a Safari sheet that never comes back to the app.
- **Nobody knows who used what.** Logs say a request arrived; they do not answer "did my partner open the budget app this week?" or "when did I last use the recipes app?".

tunnel-sso is the piece in between: a hub that lives inside one of your apps (the one installed on the phone), its own cookie for every app, and an access log you can ask in plain words.

## What it does

- **One password, many apps.** The password is typed only at the hub. Every other app gets its own `__Host-` cookie through an authorization code with PKCE: already signed in at the hub, opening another app is two redirects, not a form.
- **Installations.** One hub with its accounts and its apps is an installation. Two installations on the same machine share nothing: the family's apps with two accounts, the admin tools with one, and a bug in one cannot open the other.
- **Who opened what.** Every request with an account extends a *visit*: app, account, device, from when to when, and the pages opened. `tunnel-sso usage` answers "the last time each account opened each app" and lists the visits of one account or one app. Writes (anything but GET and HEAD) are audited apart, with the status code and whatever detail the app adds.
- **The machine itself is let in.** A request born on the host (a bot, a headless browser, a test) that did not come through the tunnel needs no account, and a web page open on the same machine cannot use that door.
- **Rules for a shared parent domain.** No cookie for the whole domain, no reads by a sibling subdomain (script, fetch, frame), writes only from an app of the same installation, HSTS on every answer through the tunnel.
- **Brute force costs the attacker, not the family.** Five wrong passwords lock that IP for fifteen minutes, never the account; wrong answers wait longer and longer; the counters survive a restart.
- **Small.** Zero runtime dependencies, CommonJS, Node 22.13+, SQLite through Node's own `node:sqlite`, types included, a CLI that sets up an installation and checks it.

## Try it

[`examples/demo.js`](examples/demo.js) builds an installation in a temporary folder: a hub inside a "diet" app and two more apps, "recipes" and "budget" (budget only for ana), each its own server on loopback. With `--walk` a scripted browser goes through the flows and prints what happened; requests marked with the headers the Cloudflare edge adds stand for the tunnel.

```sh
git clone https://github.com/rbritta/tunnel-sso.git && cd tunnel-sso && node examples/demo.js --walk
```

<!-- demo:start -->
```
An installation "family": the hub inside diet, and two apps, recipes and budget (budget only for ana).

1. ana opens recipes/menu, signed out:
   recipes/menu 303 -> recipes/signin 303 -> diet/sso/authorize 303 -> diet/signin 200
2. ana types her password once, at the hub:
   diet/signin 303 -> diet/sso/authorize 303 -> recipes/sso/back 303 -> recipes/menu 200
3. ana opens budget: no form this time
   budget/ 303 -> budget/signin 303 -> diet/sso/authorize 303 -> budget/sso/back 303 -> budget/ 200
   budget sees {"user":"ana"}
4. bob signs in from recipes (recipes/ 200), then tries budget, which is ana's only:
   budget/ 303 -> budget/signin 303 -> diet/sso/authorize 403: "The account bob cannot open Budget."
5. a page on a sibling subdomain includes recipes/state as a script, with ana's cookie: 403
6. a form on another site posts to recipes/save: 403; the same form on recipes: 204
7. the machine itself, not through the tunnel, asks recipes/state: 200 {"user":null,"local":true}
8. ana signs out at recipes (303); the hub signs her out too: diet/ 303 -> /signin
   and budget, at its next check a minute later: budget/ 303 -> /signin

$ tunnel-sso usage
app      ana                   bob
budget   today 09:00 · iPhone  -
recipes  today 09:00 · iPhone  today 09:00 · Windows
```
<!-- demo:end -->

Without `--walk`, the demo serves the three apps at `http://diet.localhost:4100`, `http://recipes.localhost:4101` and `http://budget.localhost:4102` for a real browser, and prints the passwords. Use Chrome or Edge: they send `*.localhost` to this machine and keep `Secure` cookies there without HTTPS.

## Install

```sh
npm install github:rbritta/tunnel-sso
```

Node 22.13 or newer. Nothing else is installed: the library has no dependencies.

## Set up an installation

An installation is a folder on the machine that the hub and every app of it can read. The CLI writes it:

```sh
npx tunnel-sso init /srv/tunnel-sso/family --name family --title Family \
  --hub diet=https://diet.example.com --internal http://127.0.0.1:3100
npx tunnel-sso accounts /srv/tunnel-sso/family --add ana
npx tunnel-sso accounts /srv/tunnel-sso/family --add bob
npx tunnel-sso password /srv/tunnel-sso/family ana      # asked twice on a terminal, or read from stdin
npx tunnel-sso password /srv/tunnel-sso/family bob
npx tunnel-sso app add /srv/tunnel-sso/family recipes https://recipes.example.com --title Recipes
npx tunnel-sso app add /srv/tunnel-sso/family budget https://budget.example.com --accounts ana --title Budget
```

`--hub` names the app the hub lives in and its public origin; `--internal` is where the other apps reach it over loopback. `app add` writes the app's secret to `apps/<id>/secret`, mode 0600. The configuration is `tunnel-sso.json` in that folder ([every field](docs/spec.md#1-installation)); a typo in it stops the hub and the apps at start, with the closest valid name, instead of switching a rule off.

Then the tunnel. `tunnel-sso cloudflared` prints the ingress lines and the DNS commands for your config, and runs nothing:

```sh
npx tunnel-sso cloudflared /srv/tunnel-sso/family --tunnel home
npx tunnel-sso doctor /srv/tunnel-sso/family --cloudflared ~/.cloudflared/config.yml
```

`doctor` checks the configuration and the secrets, that the hub answers on loopback, that every app has an ingress pointing at a loopback service, and that no protected port answers on another network interface.

## Protect an app

In the app the hub lives in (the one people install on the phone):

```js
const http = require('node:http');
const sso = require('tunnel-sso');

const hub = sso.hub({ dir: '/srv/tunnel-sso/family' });
const server = http.createServer(hub.protect(handler, { public: [/^\/icon\.png$/, /^\/manifest\.webmanifest$/] }));
server.listen(3100, '127.0.0.1');
```

In every other app of the installation:

```js
const app = sso.app({ dir: '/srv/tunnel-sso/family', id: 'recipes' });
http.createServer(app.protect(handler)).listen(3101, '127.0.0.1');

function handler(req, res) {
  // req.account: { user: 'ana' }, or { user: null, local: true } for the machine itself
  res.end(`hello ${req.account.user || 'machine'}`);
}
```

`protect` answers the login routes (`/signin`, `/signout`, and `/sso/...` for the exchange), checks the session and the rules below, sets `req.account` and calls the handler. A page asked for while signed out goes to the hub and comes back to the same path; a call that is not a page gets `401 { "signin": true }`, so a front end can reload. A sign-out button is a form that posts to `/signout`, in any app; it signs that device out of every app of the installation.

Deep in the code, `sso.currentAccount()` says who the request in progress belongs to, and `sso.detail({ record: 42, action: 'delete' })` adds fields to the access log's row of the write in progress. Both work across `await` and in `req.on('data')`.

The words on the sign-in page and the notices come from `strings` and their colors from `colors`, both options of `hub()` and `app()`:

```js
const hub = sso.hub({
  dir: '/srv/tunnel-sso/family',
  strings: { lang: 'fr', signIn: 'Connexion', user: 'Utilisateur', password: 'Mot de passe', submit: 'Se connecter' },
  colors: { accent: '#2f9e44' },
});
```

## Who opened what

Every app of every installation can write to one access log, `usage.db` (by default in the installation's folder; point several installations at one file with `"usage": { "db": "..." }`).

```sh
npx tunnel-sso usage --dir /srv/tunnel-sso/family                   # the last visit of each account to each app
npx tunnel-sso usage --dir /srv/tunnel-sso/family --user ana --days 7  # ana's visits, each with its first pages
npx tunnel-sso usage --dir /srv/tunnel-sso/family --app budget --writes  # what was written in budget, and by whom
```

A visit is one app, one account and one device, from the first request to the last, closed after 30 minutes of silence. A tab that polls for changes keeps its visit open while it is on screen, which is what "was looking at it" means. The same numbers are in code:

```js
const { usage } = require('tunnel-sso');
for (const v of usage.visits({ db: '/srv/tunnel-sso/family/usage.db', user: 'ana', days: 7 })) {
  console.log(v.app, v.first, v.last, v.device, v.pageList.map((p) => p.path));
}
```

## The rules

| Request | What happens |
| --- | --- |
| Through the tunnel, signed out, a page | 303 to the hub's sign-in, and back to the same path |
| Through the tunnel, signed out, a fetch | `401 { "signin": true }` |
| Signed in, an account the app does not allow | 403 page naming the account and the app |
| Signed in, a script, fetch or frame from another origin (a sibling subdomain) | 403 |
| A write whose `Origin` is not an app of the same installation, or marked `cross-site` | 403 |
| A form on another app of the same installation posting here | allowed |
| Born on the machine: no tunnel headers, a loopback `Host` and a loopback socket | in, as `{ user: null, local: true }` |
| On the machine, but a browser page from elsewhere (`Sec-Fetch-Site: cross-site`, a foreign `Origin`) | 403 |
| Five wrong passwords from one IP in 15 minutes | that IP waits 15 minutes; the account is never locked |

Every cookie is `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`, one per app; the server keeps only a hash of each token. The reasons for each rule are in [DESIGN.md](DESIGN.md), and the exact behavior in the [specification](docs/spec.md).

## API

| Export | What it is |
| --- | --- |
| `hub({ dir, config?, strings?, colors?, log? })` | The hub, in the app it lives in: `protect(handler, { public?, onlyHost? })`, and for servers that cannot be wrapped `routes(req, res)`, `session(req)`, `track(req, res, user)`; `accounts.users()`, `accounts.sessions()`, `accounts.revoke(user?)`, `accounts.setPassword(user, password)`; `close()`. |
| `app({ dir, id, config?, strings?, colors?, log? })` | Any other app: `protect`, `routes`, `session`, `track`, `cookieName`, `close()`. |
| `currentAccount()` | The account of the request in progress, or null. |
| `detail(fields)` | Adds fields to the write row of the request in progress. |
| `isLocal(req)`, `isPage(req)` | The tests `protect` uses: born on this machine; a page a person navigates to. |
| `usage.last({ db })`, `usage.visits({ db, user?, app?, days? })`, `usage.writes({ db, user?, app?, days? })` | Reading the access log. |
| `ConfigError` | What a bad `tunnel-sso.json` throws (`code: 'TUNNEL_SSO_CONFIG'`). |

`config` overrides fields of the file, merged one level deep: tests use it for ephemeral ports. The types are in [`index.d.ts`](index.d.ts).

## CLI

```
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
```

`password`, `revoke` and `accounts --remove` take effect at once: the hub reads `accounts.json` again whenever it changes, and the apps learn at their next check, within a minute. `accounts --add`, `app add` and `app remove` change `tunnel-sso.json`, which is read at start: restart the hub and the apps. Exit codes: 0 ok, 1 a check failed or a command was refused, 2 a usage error (with the closest valid option).

## Limits

- **One machine.** Sessions, codes and the access log are SQLite files next to the accounts. Several processes on the same host are fine; several hosts are not.
- **Node apps.** Protection wraps a `node:http` request handler. Apps in other languages wait for the proxy mode on the [roadmap](TODO.md).
- **Passwords only.** No second factor and no passkeys yet; both are on the roadmap.
- **Accounts by command line.** No admin page and no self-service reset: the owner of the machine sets the passwords.
- **Not an identity provider for other software.** The hub speaks to the apps of its installation over loopback, not OpenID Connect to the world.
- **Trust in the edge.** The client IP and the "came through the tunnel" signal are headers the Cloudflare edge sets. Behind another proxy, the local test needs that proxy to add `X-Forwarded-For`.

## Develop

```sh
npm test               # everything, offline, on loopback
npm run lint           # ESLint, fetched by npx
npm run test:types     # index.d.ts against the README's examples
npm run check:public   # English only, no personal data
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Security problems: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
