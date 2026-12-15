# Specification

What the code must do, precisely enough to write it and its tests. The reasons are in [DESIGN.md](../DESIGN.md); this file is the contract. Words in **must** are tested.

Runtime: Node 22.13 or later (`node:sqlite` without a flag), CommonJS, no dependencies. Public entry: `require('tunnel-sso')` exporting `hub`, `app`, `usage`, `currentAccount`, `detail`, `isLocal`, `isPage` and `ConfigError`; a `tunnel-sso` binary for the CLI. Types in `index.d.ts`.

## 1. Installation

An installation is one directory:

```
<dir>/
  tunnel-sso.json          configuration (below), written by the CLI, read by the hub and every app
  accounts.json            users (scrypt hashes) and root sessions (hashes), atomic writes, mode 0600
  accounts.locks.json      brute-force counters, survive restarts
  hub.db                   authorization codes and app sessions (SQLite, WAL)
  apps/<id>/secret         the app's bearer secret: 43 characters of base64url (32 random bytes), mode 0600
  apps/<id>/client.db      that app's pending logins (SQLite, WAL)
```

The access log is one more SQLite file, `usage.db`, by default in `<dir>`; several installations **may** point at the same file (section 7), and that is the recommended setup.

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
  "usage": { "db": "/srv/tunnel-sso/usage.db" },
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
- `usage`: `{ "db": <file> }`, relative to `<dir>`; `false` turns the access log off.
- `cookies.hub` defaults to `__Host-<name>-hub` and `cookies.app` to `__Host-{app}-<name>`; both **must** start with `__Host-`, and `cookies.app` **must** contain `{app}`, which becomes each app's id.
- `cookies.previous`: names read as well as the current ones, for renaming without signing anyone out (section 5.4). An entry is a name, or `{ name, domain }` for a cookie that was set with a `Domain`.
- Every origin **must** be `https://` with no path. With `insecureOrigins: true` in code, or `NODE_ENV=test`, `http://` is also allowed on a loopback address or a `*.localhost` name (tests and the demo).
- Code may override any field: `sso.hub({ dir, config: { hub: { origin } } })`. Tests use this for ephemeral ports.

A configuration error (unknown field, bad name, an app id repeated, an allow list naming an account not in `accounts`) **must** throw at start with the field and the closest valid name. A typo must not switch a rule off.

## 2. Requests

### 2.1 Local

`isLocal(req)` is true only when all hold:

1. none of `cf-connecting-ip`, `cf-ray`, `x-forwarded-for`, `x-forwarded-proto` is present;
2. `Host`, without the port, is `127.0.0.1`, `localhost` or `[::1]` (case-insensitive), or absent;
3. `req.socket.remoteAddress` is `127.0.0.1`, `::1` or `::ffff:127.0.0.1`.

A local request that a browser marks as coming from elsewhere **must** be refused with 403 before the handler: `Sec-Fetch-Site: cross-site`, or an `Origin` that is not `http://` plus a loopback name and optional port. `localhost:3100` to `localhost:3101` is same-site and passes.

### 2.2 Client IP and device

The IP is `cf-connecting-ip`, else the socket address, truncated to 64 characters. The device is read from `User-Agent`: `iPhone`, `iPad`, `Android`, `Windows`, `Mac`, `Linux`, else `other` (`null` with no user agent).

### 2.3 Page

`isPage(req)` is true for GET and HEAD when `Sec-Fetch-Dest` is `document` (or absent), or `Sec-Fetch-Mode` is `navigate`, or `Accept` contains `text/html` and does not start with `application/json`. The last rule exists because a service worker passes navigations on with `Sec-Fetch-Dest: empty`.

### 2.4 Read from another origin

With a session, a request **must** be refused (403) when `Sec-Fetch-Site` is present and is neither `same-origin` nor `none`, and `Sec-Fetch-Dest` is one of `script`, `worker`, `sharedworker`, `serviceworker`, `empty`, `iframe`, `frame`, `object`, `embed`; except a navigation (`Sec-Fetch-Mode: navigate`) whose destination is not `iframe` or `frame`. Images and top-level links pass.

### 2.5 Write origin

For methods other than GET, HEAD and OPTIONS: refused (403) when `Sec-Fetch-Site` is `cross-site`; allowed with no `Origin`; otherwise `Origin` **must** equal the origin of the hub or of an app of the same installation.

### 2.6 Safe return path

`next` is accepted only if it matches `^/(?![/\\])[^\s\\]*$`, is at most 512 characters and is not one of the login routes: at an app `/signin`, `/signout` or anything under `/sso/`; at the hub `/signin` and `/signout` only, because the hub's sign-in returns to `/sso/authorize`. A route matches exactly or followed by `/` or `?` (`/signinfo` is a page). Anything else becomes `/`.

### 2.7 Cookies

All cookies: `Path=/; Secure; HttpOnly; SameSite=Lax`, a `__Host-` name, never `Domain`. A cookie name that appears twice in the `Cookie` header reads as absent. Every response to a request that is not local carries `Strict-Transport-Security: max-age=31536000`.

## 3. Accounts and passwords

- User names: `^[a-z0-9._-]{1,64}$`. Passwords: 8 to 256 characters.
- Hash: scrypt N=65536, r=8, p=1, 64-byte key, 16-byte random salt, the password in Unicode NFC; stored as the string `scrypt$N$r$p$<salt>$<key>` (base64url), so the cost can grow. Comparison with `crypto.timingSafeEqual`.
- An unknown user **must** cost one scrypt with the same parameters before the answer.
- At most 2 scrypt computations at once; up to 20 wait in line; beyond that the sign-in answers 503 at once.
- Setting a password (CLI) creates the user if needed and **must** end every root session of that user, and with them their app sessions.

### 3.1 Brute force

- Per IP: 5 wrong answers within 15 minutes lock that IP for 15 minutes (sign-in answers 429 with the minutes left, without computing scrypt).
- Per user: never locked.
- Delay on a wrong answer: 400 ms per recent error of that IP or of that user (the larger), capped at 2000 ms; with 30 or more wrong answers from anywhere in the last hour, every wrong answer waits 2000 ms.
- A right answer never waits.
- Counters are saved to `accounts.locks.json` (atomic, mode 0600) on every change and loaded at start.

### 3.2 Sign-in page

Served by the hub at `GET /signin`. Headers: `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self' <app origins>; frame-ancestors 'none'; base-uri 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cache-Control: no-store`. No script. Fields: user, password, `next` (hidden). Title and an optional icon from the configuration. `POST /signin` takes `application/x-www-form-urlencoded`, at most 4 KiB.

## 4. Sessions

- A token is 32 random bytes in base64url (43 characters, `^[A-Za-z0-9_-]{43}$`); the server stores only its SHA-256 (hex).
- Root session (hub cookie): user, device, IP, created, expires = created + 365 days. Kept in `accounts.json`.
- App session (app cookie): user, app, the hash of the root it came from, expires = the root's expiry. Kept in `hub.db`.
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

`POST <hub internal>/sso/session { client_id, token }` (loopback, bearer) answers `{ session: { user, expires } }` or `{ session: null }`. The app caches a positive answer for 60 s per token hash (at most 500 entries, oldest dropped). If the hub does not answer, the app retries after 0, 0.7, 1.5, 2.5 and 3.5 s; a session confirmed in the last 15 minutes still counts while the hub is down; a 4xx answer is final and is not retried. With the hub down and nothing to fall back on, `session()` rejects with code `TUNNEL_SSO_HUB_DOWN` and `protect` answers 503: a page saying the sign-in service did not answer, with a link that tries again, or JSON for a call.

### 5.4 Renamed cookies

A request carrying only a cookie named in `cookies.previous` is read as if it had the current name. The response sets the current cookie with the same token and remaining lifetime and deletes the previous one (with the same attributes it was set with). Nobody types a password because a cookie was renamed.

### 5.5 Signing out

- At an app, `POST /signout` with `Origin` equal to the app's origin: the app calls `POST <hub internal>/sso/signout { client_id, token }`; the hub deletes the root session that app session came from and every app session from that root; the app clears its cookie. Answer 303 to `/` for a form, `{ ok: true }` for fetch.
- At the hub, `POST /signout` with `Origin` equal to the hub's origin: the same for the hub cookie; answer 303 to `/signin`.
- Apps learn of it at their next check (at most 60 s later).

## 6. `protect(handler, options)`

`hub.protect` and `app.protect` return a `(req, res)` function. Options: `public` (array of `RegExp` on the path: icons, manifest, service worker), `onlyHost` (`(req) => boolean`: the wrapper applies only where it returns true, for a process that also serves a public site).

Order, which **must** hold:

1. Unparseable URL, a `public` path, or `onlyHost` false: the handler, untouched.
2. Not local: set HSTS.
3. The login routes of section 5.
4. Read the session (hub: root cookie; app: section 5.3). The hub down with nothing to fall back on: 503 (5.3).
5. Local request: refuse a browser from elsewhere (2.1); `req.account = { user: <session user or null>, local: true }`; with a session, log (section 7) and run in the account context; the handler.
6. Not local, no session: section 5.1, step 1.
7. Not local, with a session: refuse a read from another origin (2.4), refuse a write from outside (2.5), refuse an account not allowed for this app (403 page); `req.account = { user }`; log and run the handler in the account context.

An error thrown by the session check or by a synchronous handler answers 500 and prints one line; it never crashes the process.

For a server that cannot be wrapped (a framework with its own router), the pieces are public: `routes(req, res)` answers the login routes and resolves true when it did; `session(req)` resolves the session (`{ user, expires, cookies }`, where `cookies` are `Set-Cookie` lines for a renamed cookie, or null); `track(req, res, user)` logs the request. A server that uses them takes on the order above itself.

The pages a person may see (the sign-in form and the notices) take every word from `strings` and their colors from `colors`, both options of `hub()` and `app()`, so an installation can speak its family's language. The defaults are English.

The account context is an `AsyncLocalStorage` store that also covers the request's own events: request body events run in the socket's context, so `req.emit` is wrapped to enter the store. `currentAccount()` returns the user of the request in progress or `null`; `detail(object)` merges into that request's write row.

## 7. Access log

One SQLite file (WAL, `busy_timeout` 3000 ms), shared by every process that logs:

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
  visit INTEGER NOT NULL, at TEXT NOT NULL, path TEXT NOT NULL      -- path and query, at most 300 characters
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
- A write (any method but GET and HEAD) adds a `write` row when the response finishes, with the status and the duration.
- No local request without a session is logged.
- Logging **must** never throw into the request or delay its answer on error; an error prints at most one line a minute.

`usage` in code: `usage.last({ db, installation })` (the last visit per installation, app and user), `usage.visits({ db, user, app, installation, days, limit, pages })` (visits, newest first, each with its first `pages` pages in `pageList`), `usage.writes({ db, user, app, installation, days, limit })` (with `detail` parsed). A file that does not exist reads as an empty list. A log written by a newer version is refused, never altered.

## 8. CLI

```
tunnel-sso init <dir> --name <name> --hub <id>=<origin> --internal <url> [--title <text>]
tunnel-sso app add <dir> <id> <origin> [--accounts a,b] [--title <text>]   config entry + secret
tunnel-sso app remove <dir> <id>                             entry, secret and its app sessions
tunnel-sso password <dir> <user>                             reads the password from stdin (asked twice on a terminal)
tunnel-sso accounts <dir> [--add <user>] [--remove <user>]
tunnel-sso sessions <dir>                                    who is signed in: user, device, IP, since
tunnel-sso revoke <dir> [<user>]                             ends root sessions (all, or one user's)
tunnel-sso usage (--dir <dir> | --db <file>) [--user <u>] [--app <id>] [--days 30] [--writes] [--json]
tunnel-sso cloudflared <dir> [--tunnel <name>]               prints the ingress lines and the DNS commands, runs nothing
tunnel-sso doctor <dir> [--cloudflared <config.yml>]
```

- `usage` with no filter prints a table: one row per app id, one column per user, each cell the last visit in local time (`today 08:12 · iPhone`, `yesterday 21:40`, `Mar 3 07:00`, and `Dec 31 2025` when not this year). With `--user` or `--app` it lists visits, newest first, each with its first six pages; `--writes` lists the writes instead; `--json` prints the rows.
- `doctor` checks, and prints each check with ok or what to fix: the configuration parses; every secret exists with mode 0600 (where the platform has modes); `hub.internal` answers `GET /signin` with the sign-in page; each app origin has an ingress in the given cloudflared file pointing at a loopback service; no protected port answers on a non-loopback interface.
- Exit codes: 0 ok, 1 a check failed or a command was refused, 2 a usage error (with the closest valid option).

## 9. Tests the implementation must have

Unit:

- `isLocal` over the matrix of headers, `Host` values and socket addresses in 2.1, including DNS rebinding (`Host: evil.example`, loopback socket).
- The cross-site refusal of a local request; `localhost` port to port passes.
- 2.4 over every `Sec-Fetch-Dest` value, with and without navigation.
- 2.5 over methods, `Origin` values and `Sec-Fetch-Site`.
- Safe return path: `//evil`, `/\evil`, `/signin`, a 513-character path, spaces.
- A duplicated cookie name reads as absent.
- scrypt: a right password, a wrong one, an unknown user taking the same work; the concurrency cap and the full queue.
- Brute force: the IP lock at the fifth error, the delay growth and cap, the global rule, the right password not waiting, counters surviving a reload.

Integration, on loopback with ephemeral ports and temporary directories, with the tunnel simulated by `cf-ray` and `cf-connecting-ip` headers:

- Sign in at the hub, open an app (no password), open a second app.
- Two tabs signing in at once; F5 on `/sso/back`; an expired transaction.
- A code used twice, a code for another app, a wrong verifier, a wrong `redirect_uri`, an expired code.
- `/sso/token` and `/sso/session` through the tunnel (refused even with the secret) and with another app's secret.
- Sign out at an app ends the root and the other apps within a minute; sign out at the hub; a new password.
- The hub down: a session checked in the last 15 minutes passes, an older one does not.
- An account not allowed for an app.
- Two installations: a cookie or a secret of one is useless at the other; their apps cannot post to each other.
- Renamed cookie: a request with only the previous name gets in and receives the new one.
- The access log: a visit opened, extended, closed by 30 minutes of silence; pages; one count per request; a write row with `detail`; the log file unwritable and the request still answered.

No test reaches anything but loopback, and none writes outside its temporary directory.
