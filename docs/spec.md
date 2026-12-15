# Specification

What the code must do, precisely enough to write it and its tests. The reasons are in [DESIGN.md](../DESIGN.md); this file is the contract. Words in **must** are tested.

Runtime: Node 22.13 or later (`node:sqlite` without a flag), CommonJS, no dependencies. Public entry: `require('tunnel-sso')` exporting `hub`, `app`, `usage`, `currentAccount`, `detail`, `isLocal`, `isPage` and `ConfigError`; a `tunnel-sso` binary for the CLI. Types in `index.d.ts`.

## 1. Installation

An installation is one directory:

```
<dir>/                     mode 0700 when tunnel-sso creates it
  tunnel-sso.json          configuration (below), written by the CLI, read by the hub and every app
  accounts.json            users (scrypt hashes) and root sessions (hashes), atomic writes, mode 0600
  accounts.locks.json      brute-force counters, survive restarts, mode 0600
  device.key               the key that signs device cookies (3.1), made by the hub, mode 0600
  hub.db                   authorization codes and app sessions (SQLite, WAL), mode 0600
  apps/<id>/secret         the app's bearer secret: 43 characters of base64url (32 random bytes), mode 0600
  apps/<id>/client.db      that app's pending logins (SQLite, WAL), mode 0600
```

Who writes what: the CLI writes `tunnel-sso.json`, `accounts.json` (passwords, revocations) and the secrets; the hub writes `accounts.json` (sessions), `accounts.locks.json`, `device.key` and `hub.db`; each app writes its `client.db`; every process that logs writes `usage.db`. SQLite gives a database's `-wal` and `-shm` files the database's mode. On Windows the modes do nothing and the folder's permissions decide.

The access log is one more SQLite file, `usage.db`, by default in `<dir>`; several installations **may** point at the same file (section 7). Sharing the file needs every process of those installations to run as one system user, and so gives up the wall between them that separate users make (DESIGN.md): a process of one installation can rewrite the other's log.

`tunnel-sso.json`:

```json
{
  "name": "family",
  "title": "Family",
  "icon": "/icon.png",
  "accounts": ["ana", "bob"],
  "hub": { "id": "diet", "origin": "https://diet.example.com", "internal": "http://127.0.0.1:3100" },
  "apps": {
    "recipes": { "origin": "https://recipes.example.com", "title": "Recipes" },
    "budget":  { "origin": "https://budget.example.com", "accounts": ["ana"], "title": "Budget" }
  },
  "usage": { "db": "/srv/tunnel-sso/usage.db", "query": false },
  "cookies": {
    "hub": "__Host-family-hub",
    "app": "__Host-{app}-family",
    "previous": { "hub": [{ "name": "__Secure-family", "domain": "example.com" }], "app": [] }
  }
}
```

- `name`: `[a-z0-9-]{1,32}`, unique per machine; names the default cookies and appears in the log. `title` (default: `name`) and `icon` (a URL the hub serves) appear on the sign-in page; an app's `title` (default: its id) on its notices.
- `accounts`: who may sign in at this hub at all. A user in `accounts.json` but not here cannot sign in.
- `hub.id`: the app that hosts the hub is also an app of the installation (it has pages of its own); it needs no secret.
- `hub.internal`: where apps reach the hub over loopback. It **must** be `http://` on `127.0.0.1`, `localhost` or `[::1]`; anything else is a configuration error at start.
- `apps.<id>.accounts`: optional allow list for that app, a subset of `accounts`.
- `usage`: `{ "db": <file>, "query": <boolean> }`, the file relative to `<dir>` (default `usage.db`); `false` turns the access log off. `query` (default `false`) also logs what follows `?` in each address; off, the log keeps the path only, since a query string can carry a search or a token.
- `cookies.hub` defaults to `__Host-<name>-hub` and `cookies.app` to `__Host-{app}-<name>`; both **must** start with `__Host-`, and `cookies.app` **must** contain `{app}`, which becomes each app's id. No current or previous name **may** be one the sign-in uses itself (`__Host-<app>-login`, `-next`, `-again`, the hub's device cookie `__Host-<name>-device`) or another current name: the sign-in would overwrite it and loop.
- `cookies.previous`: names read as well as the current ones, for renaming without signing anyone out (section 5.4). An entry is a name, or `{ name, domain }` for a cookie that was set with a `Domain`.
- Every origin **must** be `https://` with no path, written as the browser writes it (lower case, no default port). With `insecureOrigins: true` in code (or `--insecure` in the CLI), `http://` is also allowed on a loopback address or a `*.localhost` name, for tests and the demo; nothing else turns it on.
- Code may override fields: `sso.hub({ dir, config: { hub: { origin } } })`, laid over the file field by field (objects merge; a list, a value or `false` replaces). Tests use this for ephemeral ports.

A configuration error (unknown field, bad name, a field that appears twice in the file, an allow list naming an account not in `accounts`, a cookie name that clashes) **must** throw at start with the field and the closest valid name. A typo must not switch a rule off.

## 2. Requests

### 2.1 Local

`isLocal(req)` is true only when all hold:

1. none of `cf-connecting-ip`, `cf-ray`, `x-forwarded-for`, `x-forwarded-proto` is present;
2. `Host`, without the port, is `127.0.0.1`, `localhost` or `[::1]` (case-insensitive), or absent;
3. `req.socket.remoteAddress` is `127.0.0.1`, `::1` or `::ffff:127.0.0.1`.

A local request that a browser marks as coming from elsewhere **must** be refused with 403 before the handler: `Sec-Fetch-Site: cross-site`, or an `Origin` that is not `http://` plus a loopback name and optional port. A local request that is a read from another origin (2.4) **must** be refused too: a page on `localhost:3100` is same-site with `localhost:3101`, but it is another origin, and it must not read the other app's content. A program on the machine (no `Sec-Fetch-*` headers) passes.

`protect(handler, { local: false })` closes this door for that handler: the machine's requests are judged like any other.

### 2.2 Client IP and device

The IP is `cf-connecting-ip`, else the socket address, truncated to 64 characters. The device is read from `User-Agent`: `iPhone`, `iPad`, `Android`, `Windows`, `Mac`, `Linux`, else `other` (`null` with no user agent).

### 2.3 Page

`isPage(req)` is true for GET and HEAD when `Sec-Fetch-Dest` is `document` (or absent), or `Sec-Fetch-Mode` is `navigate`, or `Accept` contains `text/html` and does not start with `application/json`. The last rule exists because a service worker passes navigations on with `Sec-Fetch-Dest: empty`.

### 2.4 Read from another origin

With a session, a request **must** be refused (403) when `Sec-Fetch-Site` is present and is neither `same-origin` nor `none`, and `Sec-Fetch-Dest` is one of `script`, `worker`, `sharedworker`, `serviceworker`, `empty`, `iframe`, `frame`, `object`, `embed`; except a navigation (`Sec-Fetch-Mode: navigate`) whose destination is not `iframe` or `frame`. Images and top-level links pass.

### 2.5 Write origin

For methods other than GET, HEAD and OPTIONS: refused (403) when `Sec-Fetch-Site` is `cross-site`; allowed with no `Origin`; otherwise `Origin` **must** equal the origin of the hub or of an app of the same installation.

### 2.6 Safe return path

`next` is accepted only if it matches `^/(?![/\\])[\x21-\x5b\x5d-\x7e]*$` (printable ASCII without the backslash: a `Location` header takes nothing else, and a browser percent-encodes the rest), has no dot segment (2.8), is at most 512 characters and is not one of the login routes: at an app `/signin`, `/signout` or anything under `/sso/`; at the hub `/signin` and `/signout` only, because the hub's sign-in returns to `/sso/authorize`. A route matches exactly or followed by `/` or `?` (`/signinfo` is a page). Anything else becomes `/`.

### 2.7 Cookies

All cookies: `Path=/; Secure; HttpOnly; SameSite=Lax`, a `__Host-` name, never `Domain`. A cookie name that appears twice in the `Cookie` header reads as absent. Every response to a request that is not local carries `Strict-Transport-Security: max-age=31536000`, public paths included; only a request that `onlyHost` passes through is left alone.

### 2.8 Path

`protect` decides on the parsed URL and the handler routes on the raw `req.url`, so the two must name the same path. A request target **must** be answered 400 (`strings.badPath`), before anything else and on public paths too, when it does not parse, does not start with exactly one `/`, holds a backslash (or `%5c`), or has a `.` or `..` segment, written or percent-encoded (`%2e`). A browser never sends these.

### 2.9 Caches

A response to a signed-in request that is not local gets `Cache-Control: private, no-store` before the handler runs, so a shared cache (the edge's) never keeps someone's data; the handler may set its own. Public paths are the handler's business.

## 3. Accounts and passwords

- User names: `^[a-z0-9._-]{1,64}$`. Passwords: 8 to 256 characters.
- Hash: scrypt N=131072, r=8, p=1, 64-byte key, 16-byte random salt, the password in Unicode NFC; stored as the string `scrypt$N$r$p$<salt>$<key>` (base64url), so the cost can grow. Comparison with `crypto.timingSafeEqual`. A stored hash with weaker parameters **must** be replaced at the next right sign-in, keeping the sessions.
- An unknown user **must** cost one scrypt with the same parameters before the answer. The hub prepares the decoy hash it is checked against when it starts, so the first unknown user does not pay for making it.
- At most 2 scrypt computations at once (128 MB each); up to 20 wait in line; beyond that the sign-in answers 503 at once. A device signed in before (3.1) goes to the front of the line and is never refused.
- Setting a password (CLI) creates the user if needed and **must** end every root session of that user, and with them their app sessions.

### 3.1 Brute force

- The address of an attempt is the client IP (2.2) as a key: an IPv4 address as it is, `::ffff:a.b.c.d` as the IPv4 address, an IPv6 address as its /64 (one home or one server holds a whole /64).
- One attempt at a time per address and per user name: a second one while the first is in progress answers 429 (`strings.busy`, `Retry-After: 3`). The turn is taken before any `await`, so attempts sent at once cannot all pass the checks before one is counted. A wrong answer holds its turn through its delay, even if the client hangs up.
- Per address: 5 wrong answers within 15 minutes lock that address for 15 minutes (sign-in answers 429 with the minutes left, without computing scrypt).
- Per user: never locked.
- Delay on a wrong answer: 400 ms per recent error of that address or of that user (the larger), capped at 2000 ms; with 30 or more wrong answers in the last hour from attempts without a trusted device, every such wrong answer waits 2000 ms.
- A right answer never waits. It clears the user's counter (and the device's), not the address's: an account holder cannot reset the count of guesses made from the same address.
- The device cookie: after a right password the hub sets `__Host-<name>-device` = `<user>.<nonce>.<mac>` for a year, the nonce 22 random base64url characters and the mac an HMAC-SHA256 of `<user>.<nonce>` under `<dir>/device.key`. It opens nothing. At a later sign-in of that user with a valid device cookie, the attempt is trusted: its turn and its counter are the device's, it skips the address lock and the line, and its scrypt goes first. 10 wrong answers within 15 minutes make that device untrusted for 15 minutes. A household behind one address locked by an attack still gets in from the browsers it used before.
- Counters are saved to `accounts.locks.json` (atomic, mode 0600) on every change, loaded at start, and read again when the file changes, so `tunnel-sso unlock` takes effect at once.

### 3.2 Sign-in page

Served by the hub at `GET /signin`. Headers: `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self' <app origins>; frame-ancestors 'none'; base-uri 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cache-Control: no-store`. No script. Fields: user, password, `next` (hidden). Title and an optional icon from the configuration. `POST /signin` takes `application/x-www-form-urlencoded`, at most 4 KiB.

## 4. Sessions

- A token is 32 random bytes in base64url (43 characters, `^[A-Za-z0-9_-]{43}$`); the server stores only its SHA-256 (hex).
- Root session (hub cookie): user, device, IP, created, expires = created + 365 days. Kept in `accounts.json`.
- App session (app cookie): user, app, the hash of the root it came from, created, expires = the root's expiry. Kept in `hub.db`.
- A root session whose user is gone, or is no longer in `accounts`, is invalid.
- Expired rows are deleted on write paths, never on the request path of a page.

## 5. Flows

### 5.1 Signing in at an app

1. `GET <app>/<path>` with no valid app session and `isPage(req)`: 303 to `/signin?next=<path>`. Not a page: 401 JSON `{ "signin": true, "error": "signed out" }`. A form POST that navigates (`Sec-Fetch-Mode: navigate` or `Sec-Fetch-Dest: document`): 303 to `/signin` (the post cannot be replayed after the jump).
2. `GET <app>/signin?next=`: reuse the login cookie `__Host-<app>-login` if it holds a valid token, else draw one (so two tabs do not cancel each other); draw `verifier` and `state`; insert `(sha256(token), state, verifier, next, now + 15 min)` into `client.db`; set the login cookie (15 min) and `__Host-<app>-next` (the path, 15 min; cleared when `/`); 303 to `<hub>/sso/authorize?client_id&redirect_uri=<app>/sso/back&code_challenge=<S256(verifier)>&code_challenge_method=S256&state`.
3. Hub `GET /sso/authorize`: each parameter exactly once; `client_id` registered; `redirect_uri` equal to the registered one; method `S256`; `state` and challenge valid tokens. Else 400. No root session: 303 to `/signin?next=<this URL>`. Account not allowed for that app: 403 page naming the app. Else insert a code `(sha256(code), root hash, user, app, challenge, state, now + 30 s)`, answer 303 to `redirect_uri?code&state` with `Referrer-Policy: no-referrer`. The root session comes only from the cookie: the local bypass never authorizes.
4. App `GET /sso/back?code&state`: in one SQLite transaction, find and delete the pending row for `(sha256(login cookie), state)` that has not expired. Then `POST <hub internal>/sso/token`. On success set the app cookie with `Max-Age` = seconds to expiry, clear the retry cookie, and the next cookie only if it holds this row's `next` (another tab may have set it since); the login cookie stays for the other tabs' rows. 303 to the row's `next`. The hub down: a 503 page with a link to try again.
5. Hub `POST /sso/token`: loopback only (`isLocal`), `Authorization: Bearer <secret of client_id>` compared in constant time, JSON at most 4 KiB. In one transaction: the code exists and has not expired, belongs to `client_id`, `S256(verifier)` equals the stored challenge, `state` matches, `redirect_uri` matches, the root session is still valid; delete the code; create the app session. Answer `{ token, expires, user }`. Any mismatch: 400 and the code is gone.

### 5.2 Lost transaction

At `/sso/back` with no pending row (F5, back button, expired): if the request already has a valid app session, 303 to the `next` cookie; else, if the retry cookie `__Host-<app>-again` is absent, set it (60 s) and 303 to `/signin?next=<next cookie>`; else a 400 page with a link to sign in again.

### 5.3 Checking an app session

`POST <hub internal>/sso/session { client_id, token }` (loopback, bearer) answers `{ session: { user, expires, created } }` or `{ session: null }`. The app caches a positive answer for 60 s per token hash (at most 500 entries, oldest dropped), and runs one check per token at a time: requests that arrive during a check wait for its answer.

If the hub does not answer (a network error, a 5xx, 5 s without an answer), the app retries after 0, 0.7, 1.5, 2.5 and 3.5 s, for at most 10 s in all. A 4xx answer is final, is not retried, and carries the hub's reason into the error. With an answer from the last 15 minutes, the hub gets one try of at most 1.5 s, and if that fails the earlier answer stands. After a failure, for 10 s, an earlier answer stands with no call at all, and a token with none gets one try. `close()` aborts the calls in progress. With the hub down and nothing to fall back on, `session()` rejects with code `TUNNEL_SSO_HUB_DOWN` and `protect` answers 503: a page saying the sign-in service did not answer, with a link that tries again, or JSON for a call.

### 5.4 Renamed cookies

A request carrying only a cookie named in `cookies.previous` is read as if it had the current name, but only for a session created before the installation first ran with that previous name (the hub keeps that moment in `hub.db`, each app in its `client.db`). Nothing issues a session under a previous name, so a newer one there was planted: a sibling subdomain can set a cookie for the parent domain, and would sign the victim into its own account. Such a cookie is ignored and logged.

At the hub, a root session found under a previous name gets a new token under the current name, with the same creation and expiry: the old token was readable by every subdomain. The app sessions that came from it follow the new root, the old token lasts two more minutes for the requests already on their way, and those requests get the same new token. At an app, the response sets the current cookie with the same token and remaining lifetime. Both delete the previous cookie (with the `Domain` it was set with). Nobody types a password because a cookie was renamed.

### 5.5 Signing out

- At an app, `POST /signout` with `Origin` equal to the app's origin: the app calls `POST <hub internal>/sso/signout { client_id, token }`; the hub deletes the root session that app session came from and every app session from that root; the app clears its cookie. Answer 303 to `/` for a form, `{ ok: true }` for fetch.
- At the hub, `POST /signout` with `Origin` equal to the hub's origin: the same for the hub cookie; answer 303 to `/signin`.
- Apps learn of it at their next check (at most 60 s later).

## 6. `protect(handler, options)`

`hub.protect` and `app.protect` return a `(req, res)` function. Options: `public` (array of `RegExp` on the path: icons, manifest, service worker), `onlyHost` (`(req) => boolean`: the wrapper applies only where it returns true, for a process that also serves a public site), `local` (default `true`; `false` closes the machine's door, 2.1).

Order, which **must** hold:

1. `onlyHost` false: the handler, untouched.
2. Not local: set HSTS.
3. A target that does not parse or that could name another path (2.8): 400.
4. A `public` path: `req.account = { user: null }` (with `local: true` on the machine), the handler.
5. The login routes of section 5.
6. Read the session (hub: root cookie; app: section 5.3). The hub down with nothing to fall back on: 503 (5.3).
7. Local request (unless `local: false`): refuse a browser from elsewhere and a read from another origin (2.1); `req.account = { user: <session user or null>, local: true }`; with a session, log (section 7) and run in the account context; the handler.
8. Not local, no session: section 5.1, step 1.
9. Not local, with a session: refuse a read from another origin (2.4), refuse a write from outside (2.5), refuse an account not allowed for this app (403 page); `Cache-Control: private, no-store` (2.9); `req.account = { user }`; log and run the handler in the account context.

An error in the session check answers 500 with `strings.signinFailed`; an error the handler throws or rejects with, on any path, answers 500 with `strings.failed`. Each prints one line, and neither crashes the process; when the answer had already started, the connection is closed instead.

WebSocket upgrades (the server's `upgrade` event) do not pass through a request handler, so `protect` does not cover them: a server that accepts them must check the session itself (`session(req)`) and the `Origin`.

For a server that cannot be wrapped (a framework with its own router), the hub and each app also expose `routes(req, res)` answers the login routes and resolves true when it did; `session(req)` resolves the session (`{ user, expires, cookies }`, where `cookies` are `Set-Cookie` lines for a renamed cookie, or null); `track(req, res, user)` logs the request. A server that uses them takes on the order above itself.

The pages a person may see (the sign-in form and the notices) take every word from `strings` and their colors from `colors`, both options of `hub()` and `app()`, so an installation can speak its family's language. The defaults are English.

The account context is an `AsyncLocalStorage` store that also covers the request's own events: request body events run in the socket's context, so `req.emit` is wrapped to enter the store. `currentAccount()` returns the user of the request in progress or `null`; `detail(object)` merges into that request's write row.

## 7. Access log

One SQLite file (WAL, mode 0600), shared by every process that logs:

```sql
CREATE TABLE visit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  installation TEXT NOT NULL, app TEXT NOT NULL, user TEXT NOT NULL,
  device TEXT, ip TEXT,
  first TEXT NOT NULL, last TEXT NOT NULL,          -- ISO 8601, UTC, milliseconds
  requests INTEGER NOT NULL DEFAULT 0, pages INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE page (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  visit INTEGER NOT NULL, at TEXT NOT NULL, path TEXT NOT NULL      -- the path (and query, with usage.query), at most 300 characters
);
CREATE TABLE write (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL, installation TEXT NOT NULL, app TEXT NOT NULL, user TEXT NOT NULL,
  method TEXT NOT NULL, path TEXT NOT NULL, status INTEGER, ms INTEGER,
  ip TEXT, device TEXT, detail TEXT                 -- detail: JSON from detail()
);
```

with indexes on `visit (app, user, last)`, `visit (user, last)`, `page (visit)`, `write (at)` and `write (user, at)`.

- Every request with a session counts once, even if the app checks the session twice (a `WeakSet` of requests).
- A visit is keyed by installation, app, user and device. The first request, or the first after 30 minutes without one, opens a new visit; others extend the open one.
- The open visit's row is rewritten at most once every 60 s (counts kept in memory meanwhile); a page request writes at once, and adds a `page` row.
- After a restart, the process looks up the last visit for the key and continues it if it ended less than 30 minutes ago.
- A write (any method but GET and HEAD) adds a `write` row when the response ends, with the status and the duration; when the client left before the answer was sent, the row is still written, with no status.
- No local request without a session is logged.
- Logging **must** never throw into the request, nor make it wait for another process's lock: the file is written with a `busy_timeout` of 50 ms, and while it stays locked the rows wait in memory, in order (at most 10 000), and are tried again every second. An error prints at most one line a minute per file.
- `close()` on the hub or an app writes what it kept in memory, and the last one to close a file closes it. At process exit, and on `SIGTERM` and `SIGINT` (with which pm2 and Ctrl+C stop a process), every logger writes what it kept; with no other listener for the signal, the signal is then sent again so the process ends as it would have.

`usage` in code: `usage.last({ db, installation })` (per installation, app and user, the visit with the latest request, whatever the device), `usage.visits({ db, user, app, installation, days, limit, pages })` (visits, newest first, each with its first `pages` pages in `pageList`), `usage.writes({ db, user, app, installation, days, limit })` (with `detail` parsed). A file that does not exist reads as an empty list. A log written by a newer version is refused before anything changes it, by the loggers and by the readers.

## 8. CLI

```
tunnel-sso init <dir> --name <name> --hub <id>=<origin> --internal <url> [--title <text>] [--insecure]
tunnel-sso app add <dir> <id> <origin> [--accounts a,b] [--title <text>] [--insecure]   config entry + secret
tunnel-sso app remove <dir> <id>                             its app sessions, its folder, then its entry
tunnel-sso password <dir> <user>                             reads the password from stdin (asked twice on a terminal)
tunnel-sso accounts <dir> [--add <user>] [--remove <user>]
tunnel-sso sessions <dir>                                    who is signed in: user, device, IP, since
tunnel-sso revoke <dir> [<user>]                             ends root sessions (all, or one user's)
tunnel-sso unlock <dir> [<ip>]                               lifts the brute-force lock of an address, or every lock
tunnel-sso usage [<dir> | --db <file>] [--user <u>] [--app <id>] [--days 30] [--writes] [--json]
tunnel-sso cloudflared <dir> [--tunnel <name>]               prints the ingress lines and the DNS commands, runs nothing
tunnel-sso doctor <dir> [--cloudflared <config.yml>] [--insecure]
```

- `--insecure` lets `init` and `app add` write an `http://` origin on a loopback or `*.localhost` name, and lets `doctor` check such a configuration; the hub and the apps then need `insecureOrigins: true`. Without it the CLI never writes a configuration the hub would refuse.
- `password` reads one line from stdin, or the same line twice (as typed at the two questions); two different lines, more than two, or a line break inside the password are refused.
- `accounts --remove` of a name that is neither in `accounts` nor in `accounts.json` is refused, with the closest name.
- `app add` writes a new secret; one left in `apps/<id>/` by an earlier app of that id is replaced, and the output says so.
- `app remove` deletes the app's sessions and codes from `hub.db`, then its folder, then its entry: when the folder cannot be deleted (Windows, the app running), it says so and leaves the entry, and running the command again finishes.
- `sessions`, `revoke` and `unlock` refuse a folder with no `tunnel-sso.json`; `revoke <user>` refuses a name that is neither in `accounts` nor in `accounts.json`, with the closest name.
- `unlock <dir> <ip>` lifts the lock of that address's key (an IPv6 address unlocks its /64); `unlock <dir>` lifts every lock and clears every counter: addresses, devices, users and the hour's count behind the storm delay. A hub with an attempt in flight counts that attempt on the file as it is then, so the unlock holds.
- `usage` with no filter prints a table: one row per app id, one column per user, each cell the last visit in local time (`today 08:12 · iPhone`, `yesterday 21:40`, `Mar 3 07:00`, and `Dec 31 2025` when not this year). With `--user` or `--app` it lists visits, newest first, each with its first six pages; `--writes` lists the writes instead; `--json` prints the rows.
- `usage` with `--user` or `--app` and no visit suggests the closest name the log knows.
- `doctor` checks, and prints each check with ok or what to fix: the configuration parses; every secret exists, with mode 0600 where the platform has modes (on Windows it prints `skip`, with what to do instead); `hub.internal` answers `GET /signin` with the sign-in form, and a request for an unknown path, sent as the tunnel would send it, with a redirect to `/signin`; each app origin has an ingress in the given cloudflared file pointing at a loopback service, and the app there, asked the same way, redirects to `/signin`, whose redirect goes to this hub's `/sso/authorize` for that app id (an app without `protect` fails here); no protected port that answers on loopback also answers on another address of the machine, IPv4 or IPv6 (link-local excepted), and a port where nothing answers is a `skip`, not an ok. Without `--cloudflared` it says the apps were not checked.
- Exit codes: 0 ok, 1 a check failed or a command was refused, 2 a usage error (with the closest valid option).

## 9. Tests the implementation must have

Unit:

- `isLocal` over the matrix of headers, `Host` values and socket addresses in 2.1, including DNS rebinding (`Host: evil.example`, loopback socket).
- The cross-site refusal of a local request; a write a browser marks as not same-origin refused on the machine; `localhost` port to port passes for a program.
- 2.4 over every `Sec-Fetch-Dest` value, with and without navigation.
- 2.5 over methods, `Origin` values and `Sec-Fetch-Site`.
- Safe return path: `//evil`, `/\evil`, `/signin`, a 513-character path, spaces, characters outside printable ASCII, dot segments.
- Paths: `..` and `.` segments written, encoded and appearing once decoded (`..%2f`, with or without a stray `%` after), a backslash, NUL, `#`, `//`, an unparseable target: 400 on a public path too; an encoded slash between names, and a stray `%`, pass. A public path given as a `/g` or `/y` RegExp matches every time.
- A duplicated cookie name reads as absent.
- scrypt: a right password, a wrong one, an unknown user taking the same work; the concurrency cap and the full queue.
- Brute force: the address lock at the fifth error, one attempt at a time per address and per user, the delay growth and cap, the global rule (not for a trusted device), the right password not waiting and not clearing the address, an IPv6 /64 as one address, the device cookie (its own turn, no address lock, untrusted after 10 errors), `unlock` seen by a running hub and holding against an attempt in flight, counters surviving a reload.
- Configuration: a field twice in the file, cookie names that clash, overrides merged field by field.

Integration, on loopback with ephemeral ports and temporary directories, with the tunnel simulated by `cf-ray` and `cf-connecting-ip` headers:

- Sign in at the hub, open an app (no password), open a second app.
- Two tabs signing in at once; F5 on `/sso/back`; an expired transaction.
- A code used twice, a code for another app, a wrong verifier, a wrong `redirect_uri`, an expired code; the code exchange sent once when its answer is lost, again when the connection was refused; the cap on sign-ins in progress per browser and in all; a full scrypt line answered 503 at once.
- `/sso/token` and `/sso/session` through the tunnel (refused even with the secret) and with another app's secret.
- Sign out at an app ends the root and the other apps within a minute; sign out at the hub; a new password; a second sign-in in the same browser taking over the first; a sign-out with the hub down (503, still signed in).
- The hub down: a session checked in the last 15 minutes passes, an older one does not.
- An account not allowed for an app.
- Two installations: a cookie or a secret of one is useless at the other; their apps cannot post to each other.
- Renamed cookie: a session from before the move gets in under the previous name and moves to a new token (requests in flight get the same one); a session from after the move under a previous name is ignored.
- Brute force at the hub: attempts sent at once from one address, one evaluated; a household address locked by an attack, and a browser signed in before still getting in; a forged device cookie; a revoke and a new password ending the trust in a device.
- The hub down: an earlier answer at once, one quick try, no call for 10 s after a failure, one check per token; `close()` ending a call in progress.
- `protect`: HSTS, the 400 paths, `Cache-Control` on signed-in answers (one the handler sets with `setHeader`, in `writeHead` or later wins), `local: false`, a handler that throws or rejects (public paths included).
- The access log: a visit opened, extended, closed by 30 minutes of silence; pages; one count per request; a write row with `detail`, and one with no status when the client left; the last visit across two devices; the query string only with `usage.query`; a file locked by another process (no request waits, the rows arrive in order); `close()`, and `SIGTERM` with and without a listener of the app; a `detail` with a BigInt, and one that is not JSON; a file of a newer version left untouched; the log file unwritable and the request still answered.
- The package: an ES module imports every name `index.d.ts` declares.
- The CLI: the password on two lines, removing an unknown account, `app remove` with its folder held open, a secret left behind, `sessions` and `revoke` in a folder with no installation, `unlock` clearing every counter, `--insecure`, `doctor` with and without `protect` in an app, a port reached off loopback (loopback standing in for the network, so the test stays on the machine) and a hub that is down.

No test reaches anything but loopback, and none writes outside its temporary directory.
