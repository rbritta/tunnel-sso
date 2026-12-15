# tunnel-sso

[![CI](https://github.com/rbritta/tunnel-sso/actions/workflows/ci.yml/badge.svg)](https://github.com/rbritta/tunnel-sso/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/github/license/rbritta/tunnel-sso?cacheSeconds=86400)](LICENSE)

One login for the small web apps you run at home behind a Cloudflare Tunnel, and a record of who opened which app and when. A Node library with no dependencies: an app wraps its request handler once and its pages are behind the login.

![ana walks to Recipes, signs in once at the Diet hub, and Recipes and then Budget open for her, each with its own host-only cookie; a tunnel-sso usage receipt shows who opened what](docs/demo.gif)

In use since December 2026 by its author: two installations on one home machine, 24 apps behind them.

[Why](#why) · [What it does](#what-it-does) · [Try it](#try-it) · [Install](#install) · [Set up an installation](#set-up-an-installation) · [Protect an app](#protect-an-app) · [Who opened what](#who-opened-what) · [The rules](#the-rules) · [API](#api) · [CLI](#cli) · [Limits](#limits) · [Design](DESIGN.md) · [Specification](docs/spec.md) · [For AI agents](AGENTS.md) · [Roadmap](TODO.md)

## Why

Self-hosting a dozen small apps is easy now: each one is a Node process on the home machine, and a Cloudflare Tunnel gives each its own subdomain without opening a port. Logging into them is the part that stays hard.

- **A login per app** means a password page, a session store and brute-force protection written again in each app, and the family typing a password a dozen times.
- **A cookie for the whole domain** (`Domain=example.com`) logs you in once, but every subdomain receives it, including the dev server you started last night and the app a friend runs on your tunnel.
- **A forward-auth portal** (Authelia, tinyauth, oauth2-proxy) sits in a reverse proxy, and to sign you in once for every subdomain it keeps its session in a cookie for the parent domain: the same problem, with a login page on its own origin.
- **An identity provider or a gate** (Pomerium, Cloudflare Access, Authentik, Keycloak) can give each app its own session, but brings a proxy, a container or a vendor account, and its login page is on another origin. On an iPhone, an app installed on the home screen keeps its own cookies, and a jump to another origin opens a Safari sheet that never comes back to the app.
- **Nobody knows who used what.** Logs say a request arrived; they do not answer "did my partner open the budget app this week?" or "when did I last use the recipes app?".

tunnel-sso is the piece in between: a hub that lives inside one of your apps (the one installed on the phone), its own cookie for every app, and an access log you can ask in plain words.

## What it does

- **One password, many apps.** The password is typed only at the hub. Every other app gets its own `__Host-` cookie through the OAuth 2.0 authorization code flow with PKCE, the code exchanged over loopback with a secret per app: already signed in at the hub, opening another app is two jumps (to the hub and back, four 303s), not a form.
- **Installations.** One hub with its accounts and its apps is an installation. Two installations on the same machine share nothing: the family's apps with two accounts, the admin tools with one, and a bug in one cannot open the other.
- **Who opened what.** Every request with an account extends a *visit*: app, account, device, from when to when, and the pages opened. `tunnel-sso usage` answers "the last time each account opened each app" and lists the visits of one account or one app. Writes (anything but GET and HEAD) are audited apart, with the status code and whatever detail the app adds.
- **The machine itself is let in.** A request born on the host (a bot, a headless browser, a test) that did not come through the tunnel needs no account. A web page open in a browser on the same machine cannot use that door: the browser says where the request came from (`Sec-Fetch-Site`, `Origin`). An app that needs no such access closes it with `local: false`.
- **Rules for a shared parent domain.** No cookie for the whole domain; no reads by a sibling subdomain (script, fetch, frame), refused by Fetch Metadata; writes only from an app of the same installation, so CSRF is stopped by `Origin` and `Sec-Fetch-Site` with no tokens; HSTS on every answer through the tunnel; and `Cache-Control: private, no-store` on every signed-in answer unless the app says otherwise.
- **Brute force costs the attacker, not the family.** One attempt at a time per address and per name; five wrong passwords lock that address (an IPv6 /64) for fifteen minutes, never the account; wrong answers wait longer and longer. A browser that signed in before keeps a turn of its own, so an attack on the household's address does not lock the family out. The counters survive a restart, and `tunnel-sso unlock` lifts a lock. What this leaves an attacker, and a new phone during an attack, is under [Limits](#limits).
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
npm install tunnel-sso
```

Node 22.13 or newer. Nothing else is installed: the library has no dependencies.

Releases are immutable on GitHub: their tag and their files cannot be changed, and the `.tgz` of each is the file on npm. To pin what you reviewed, install by commit (`github:rbritta/tunnel-sso#<sha>`), or download `tunnel-sso-0.1.0.tgz` from the [release](https://github.com/rbritta/tunnel-sso/releases), check where it was built with `gh attestation verify tunnel-sso-0.1.0.tgz --repo rbritta/tunnel-sso`, and install that file.

The CLI comes with it: run it from the project's folder as `npx tunnel-sso` (npx finds it in `node_modules/.bin`), or as `./node_modules/.bin/tunnel-sso`.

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

What lives in the folder, and who writes it (the hub and the apps run as one user, who owns it):

| File | Written by | Read by |
| --- | --- | --- |
| `tunnel-sso.json` | the CLI | the hub and every app, at start |
| `accounts.json` | the CLI (passwords, revocations) and the hub (sessions) | the hub, whenever it changes |
| `accounts.locks.json` | the hub, and `tunnel-sso unlock` | the hub |
| `device.key` | the hub | the hub |
| `hub.db` | the hub, and `app remove` | the hub |
| `apps/<id>/secret` | `app add` | the hub and that app |
| `apps/<id>/client.db` | that app | that app |
| `usage.db` | every app that logs | `tunnel-sso usage`, `usage.*` in code |

Then the tunnel. `tunnel-sso cloudflared` prints the ingress lines and the DNS commands for your config, and runs nothing:

```sh
npx tunnel-sso cloudflared /srv/tunnel-sso/family --tunnel home
npx tunnel-sso doctor /srv/tunnel-sso/family --cloudflared ~/.cloudflared/config.yml
```

`doctor` checks the configuration and the secrets, that the hub answers on loopback, that every app has an ingress pointing at a loopback service, that the hub and each app, asked the way the tunnel asks, send a stranger to sign in (an app that forgot `protect` fails here), and that no protected port answers on another network interface.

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

An Express app is a handler too, so the whole app goes behind the login the same way:

```js
const express = require('express');
const web = express();
// ... routes, which read req.account
http.createServer(app.protect(web)).listen(3101, '127.0.0.1');
```

`protect` answers the login routes (`/signin`, `/signout`, and `/sso/...` for the exchange), checks the session and the rules below, sets `req.account` and calls the handler. A page asked for while signed out goes to the hub and comes back to the same path; a call that is not a page gets `401 { "signin": true }`, so a front end can reload. A sign-out button is a form that posts to `/signout`, in any app; it signs that device out of every app of the installation. An error the handler throws, or a promise it rejects, becomes a 500 and a log line, never a crash.

The options of `protect`: `public`, paths served with no login (`req.account` is `{ user: null }` there, and `{ user: null, local: true }` for the machine itself); `onlyHost`, for a process that also serves hosts outside the installation, which pass through untouched; `local: false`, to close the machine's door for that handler. WebSocket upgrades do not go through a request handler, so `protect` does not cover them: check `app.session(req)` and the `Origin` in the `upgrade` handler.

**Installed apps and service workers.** A web app installed on the home screen usually has a service worker. It must send `/signin`, `/signout` and everything under `/sso/` to the network, never to its cache, and it must not answer a page from its cache when the network answers with a redirect to sign in. Put the manifest and its icons in `public`: browsers fetch the manifest without cookies.

Deep in the code, `sso.currentAccount()` says who the request in progress belongs to, and `sso.detail({ record: 42, action: 'delete' })` adds fields to the access log's row of the write in progress. Both work across `await` and in `req.on('data')`.

The words on the sign-in page and the notices come from `strings` and their colors from `colors`, both options of `hub()` and `app()`:

```js
const hub = sso.hub({
  dir: '/srv/tunnel-sso/family',
  strings: { lang: 'fr', signIn: 'Connexion', user: 'Utilisateur', password: 'Mot de passe', submit: 'Se connecter' },
  colors: { accent: '#2f9e44' },
});
```

A color is a CSS color (`#2f9e44`, a name, `rgb(...)`, `hsl(...)`, `oklch(...)`); anything else stops `hub()` or `app()` at start with a `ConfigError`. Give every app the same `strings`: the notices of an app (the hub did not answer, an account it does not allow) are its own.

## Who opened what

Every app of every installation can write to one access log, `usage.db` (by default in the installation's folder; point several installations at one file with `"usage": { "db": "..." }`).

```sh
npx tunnel-sso usage /srv/tunnel-sso/family                     # the last visit of each account to each app
npx tunnel-sso usage /srv/tunnel-sso/family --user ana --days 7    # ana's visits, each with its first pages
npx tunnel-sso usage /srv/tunnel-sso/family --app budget --writes  # what was written in budget, and by whom
```

A visit is one app, one account and one device, from the first request to the last, closed after 30 minutes of silence. A tab that polls for changes keeps its visit open while it is on screen, which is what "was looking at it" means. Pages are logged by path; what follows `?` is logged only with `"usage": { "query": true }`, since a query string can carry a search or a token. The same numbers are in code:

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
| On the machine, but a write a browser sent from another page (`Sec-Fetch-Site` other than `same-origin`, a page on another port of `localhost` included), a cross-site request, or a read from another origin | 403 |
| A path with `..` or `.` segments (written, encoded, or once decoded, as in `..%2f`), a backslash, NUL, or starting with `//` | 400, public paths included |
| Signed in, through the tunnel | the answer carries `Cache-Control: private, no-store` unless the app set its own |
| Two sign-in attempts at once from one address, or for one name | the second gets 429, try again in a moment |
| Five wrong passwords from one address in 15 minutes | that address (an IPv6 /64) waits 15 minutes; the account is never locked, and a browser that signed in before still gets in |

Every cookie is `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`, one per app; the server keeps only a hash of each token. The reasons for each rule are in [DESIGN.md](DESIGN.md), and the exact behavior in the [specification](docs/spec.md).

## API

| Export | What it is |
| --- | --- |
| `hub({ dir, config?, strings?, colors?, log?, insecureOrigins? })` | The hub, in the app it lives in: `protect(handler, { public?, onlyHost?, local? })`, and for servers that cannot be wrapped `routes(req, res)`, `session(req)`, `track(req, res, user)`; `accounts.users()`, `accounts.sessions()`, `accounts.revoke(user?)`, `accounts.setPassword(user, password)`; `close()`. |
| `app({ dir, id, config?, strings?, colors?, log?, insecureOrigins? })` | Any other app: `protect`, `routes`, `session`, `track`, `cookieName`, `close()`. |
| `currentAccount()` | The account of the request in progress, or null. |
| `detail(fields)` | Adds fields to the write row of the request in progress. |
| `isLocal(req)`, `isPage(req)` | The tests `protect` uses: born on this machine; a page a person navigates to. |
| `usage.last({ db })`, `usage.visits({ db, user?, app?, days? })`, `usage.writes({ db, user?, app?, days? })` | Reading the access log. |
| `ConfigError` | What a bad `tunnel-sso.json` throws (`code: 'TUNNEL_SSO_CONFIG'`). |

`config` overrides fields of the file, laid over it field by field: tests use it for ephemeral ports. `insecureOrigins: true` accepts `http://` origins on loopback and `*.localhost` names, for a demo or a test. `close()` writes what the access log kept in memory and lets the files go. The types are in [`index.d.ts`](index.d.ts).

## CLI

```
tunnel-sso init <dir> --name <name> --hub <id>=<origin> --internal <url> [--title <text>] [--insecure]
tunnel-sso app add <dir> <id> <origin> [--accounts a,b] [--title <text>] [--insecure]
tunnel-sso app remove <dir> <id>
tunnel-sso password <dir> <user>          the password comes from stdin (asked twice on a terminal)
tunnel-sso accounts <dir> [--add <user>] [--remove <user>]
tunnel-sso sessions <dir>
tunnel-sso revoke <dir> [<user>]
tunnel-sso unlock <dir> [<ip>]            lifts the lock of an address (or all) after too many wrong passwords
tunnel-sso usage [<dir> | --db <file>] [--user <u>] [--app <id>] [--days 30] [--writes] [--json]
tunnel-sso cloudflared <dir> [--tunnel <name>]
tunnel-sso doctor <dir> [--cloudflared <config.yml>] [--insecure]
```

`password`, `revoke`, `accounts --remove` and `unlock` take effect at once: the hub reads `accounts.json` and the lock file again whenever they change, and the apps learn at their next check, within a minute. `accounts --add`, `app add` and `app remove` change `tunnel-sso.json`, which is read at start: restart the hub and the apps (the hub's log says so when it meets an account or an app it does not know yet). Exit codes: 0 ok, 1 a check failed or a command was refused, 2 a usage error (with the closest valid option).

## Limits

- **One machine.** Sessions, codes and the access log are SQLite files next to the accounts. Several processes on the same host are fine; several hosts are not.
- **`node:sqlite` is still experimental in Node.** Node 22 and 24 print an `ExperimentalWarning` when it loads (start the app with `node --disable-warning=ExperimentalWarning` to hide it; the CLI and the demo hide it themselves), and its API may change between Node releases.
- **One version in every process.** The hub and the apps of an installation speak to each other over loopback: upgrade tunnel-sso in all of them together, and restart them all.
- **Phones.** Install the hub's app on the home screen, not the others: an installed web app keeps its own cookies, and a jump to the hub opens a sheet that does not come back. The other apps work best in the browser, where the jump returns.
- **Node apps.** Protection wraps a `node:http` request handler. Apps in other languages wait for the proxy mode on the [roadmap](TODO.md).
- **Passwords only.** No second factor and no passkeys yet; both are on the roadmap.
- **The account is never locked, by choice.** Locking it would let anyone lock the family out. The price: an attacker who spreads over many addresses (an IPv6 /48 holds 65,536 /64s) is held only by the one-at-a-time turn per name and the delays, which still allow tens of thousands of guesses a day against one account. Use long passwords, and consider a Cloudflare rate-limiting rule on `POST /signin` of the hub. While such an attack lasts, a browser that never signed in shares the name's turn with the attacker and may be told to try again in a moment; a browser that signed in before has a turn of its own.
- **Browsers that send Fetch Metadata.** Refusing reads by a sibling subdomain, and a page on the machine using its door, rests on `Sec-Fetch-*` and `Origin`, which current browsers send (Safari since 16.4). An older browser gets neither refusal. Signed-in answers carry no `X-Content-Type-Options`, `Cross-Origin-Resource-Policy` or `X-Frame-Options` by default, since they can break an app: an app that must serve such browsers sets them itself.
- **Accounts by command line.** No admin page and no self-service reset: the owner of the machine sets the passwords.
- **Not an identity provider for other software.** The hub speaks to the apps of its installation over loopback, not OpenID Connect to the world.
- **Trust in the edge.** The client IP and the "came through the tunnel" signal are headers the Cloudflare edge sets. Behind another proxy, the local test needs that proxy to add `X-Forwarded-For`.
- **The machine's door and SSRF.** Any request the machine makes is the machine: an app that fetches URLs a visitor gives it (a link preview, an image proxy: server-side request forgery) must refuse loopback targets, or the other apps close the door with `local: false`. [DESIGN.md](DESIGN.md) has the details.
- **WebSocket upgrades** are not covered by `protect`; a server that accepts them checks the session itself.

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
