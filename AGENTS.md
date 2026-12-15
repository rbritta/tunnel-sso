# tunnel-sso for AI agents

How to use and change this library without locking a family out of its apps or letting a stranger in. The [README](README.md) is the reference for the API and the behavior, and [docs/spec.md](docs/spec.md) is the contract; this file is what to keep in mind on top of them.

## Using it

- One installation per group of people who share apps. Two groups (a family, the admin tools) are two installations with two folders, two hubs and two account files, never one hub with allow lists. An allow list inside an installation (`apps.<id>.accounts`) is a second line, not the only one.
- The hub lives inside the app people install on the phone, because an installed web app keeps its own cookies and loses itself on a jump to another origin. Every other app gets `sso.app({ dir, id })`.
- Wrap the whole request handler with `protect`, before any router (an Express app is a handler: `http.createServer(app.protect(expressApp))`). Exempt only what must load before a login with `public` (an icon, a manifest, a service worker script), as anchored regular expressions on the path. Never exempt an API path to make a front end simpler: answer the `401 { "signin": true }` by reloading the page. A service worker must let `/signin`, `/signout` and `/sso/` go to the network.
- `req.account.local` means the request was born on this machine and did not come through the tunnel. Code that serves the machine (a bot, a backup script) relies on it; a public page does not need it, and an app that serves nothing to the machine passes `local: false`. Do not add a second way in (a query token, a header): every one of them has ended up reachable through the tunnel. An app that fetches URLs given by a visitor must refuse loopback targets, or it is a way in to every app's local door.
- WebSocket upgrades bypass `protect`: check `session(req)` and the `Origin` in the `upgrade` handler.
- After `tunnel-sso app add` or `accounts --add`, restart the hub and the apps; `password`, `revoke`, `accounts --remove` and `unlock` need no restart. `tunnel-sso doctor --cloudflared <config.yml>` proves each app asks for sign-in.
- Call `close()` on the hub and the apps when the process stops on its own terms (it writes what the access log kept in memory); `SIGTERM` and `SIGINT` are handled for you.
- Apps reach the hub at `hub.internal`, on loopback. Keep every app and the hub listening on `127.0.0.1`; `tunnel-sso doctor` checks that no protected port answers on another interface.
- The secrets (`apps/<id>/secret`), `accounts.json` and the SQLite files stay mode 0600, out of git and out of any folder a web server serves.
- To rename a cookie, list the old name in `cookies.previous`, in the same deployment that changes the name: the next request moves the session to the new name and nobody types a password. Sessions created after the hub (or the app) first ran with the old name listed are not read under it.
- The access log answers "who opened what": `tunnel-sso usage` or `usage.visits(...)`. Do not query the SQLite file by hand from an app, and do not add personal data to `detail()` beyond what identifies the record that changed. The query string is logged only with `"usage": { "query": true }`.

## Changing it

- `npm test` runs everything offline, on loopback, with ephemeral ports and temporary folders; the tunnel is simulated with the `cf-ray` and `cf-connecting-ip` headers. No test reaches anything but loopback. `npm run lint`, `npm run test:types` and `npm run check:public` are the other CI checks, and `node examples/demo.js --walk` must print what the README shows (`test/readme.test.js`).
- Zero runtime dependencies, CommonJS, Node 22.13+. Keep it that way: a login library is the last place for a supply chain.
- Every change gets a line under `Unreleased` in `CHANGELOG.md` (Keep a Changelog); `release.yml` publishes the section of a `vX.Y.Z` tag.
- Everything published is in English and holds only invented names and addresses (`*.example`, `ana`, `bob`); `npm run check:public` checks it.
- A rule changes in `docs/spec.md` first, with its test; the reason goes in `DESIGN.md`.
- **The local door has three locks.** `isLocal` needs no tunnel header, a loopback `Host` and a loopback socket, all three; a request a browser marks as coming from elsewhere, or a read from another origin, is refused even then. Removing one of the three reopens a hole someone already used (a page on the internet reading `http://localhost:<port>/state.js` through a script tag; DNS rebinding).
- **`protect` and the handler see the same path.** A target with a `.` or `..` segment (written or `%2e`), a backslash or a leading `//` is a 400 before anything else, public paths included: the decision is made on the parsed URL and the handler routes on the raw one.
- **A session token is never stored.** Only its SHA-256 is kept, in `accounts.json` (root sessions) and `hub.db` (app sessions); logs print neither.
- **The root session comes only from the hub cookie.** `/sso/authorize` never treats a local request as signed in: the machine is trusted to call an app, not to mint sessions.
- **The back channel is loopback and a bearer secret.** `/sso/token`, `/sso/session` and `/sso/signout` refuse anything that came through the tunnel, even with the right secret, and compare the secret in constant time.
- **A code is used once.** The exchange runs in one SQLite transaction and deletes the code whatever the outcome.
- **Wrong passwords lock an address, never an account.** Anyone could lock the family out otherwise. The turn of an attempt is taken synchronously (`lockStore.begin`), before any `await`: a check followed by an `await` and then a count lets a burst through. The right password never waits and does not clear the address's count. A device cookie gives the family's browsers their own turn; it opens nothing by itself.
- **Signing out anywhere signs the device out everywhere.** An app's sign-out ends the root it came from, or the next jump would sign the person straight back in.
- **Logging never fails a request, nor makes it wait.** An error in the access log prints at most one line a minute and the request is answered as if nothing happened; a lock held by another process queues the rows in memory instead of blocking.
- **A store written by an older version opens with a newer one.** The access log has `meta.version`; a change to a schema is a migration with a test that opens the version before. A file from a newer version is refused, never altered.

## Layout

| Path | What |
| --- | --- |
| `src/index.js` | The public exports. |
| `src/config.js` | `tunnel-sso.json`: the checks with the closest valid name, the defaults, the overrides from code. |
| `src/request.js` | What a request says about itself: local, from elsewhere, client IP and its brute-force key, device, page, a read from another origin, a write's origin, a path `protect` can judge, the safe return path, cookies. |
| `src/accounts.js` | Passwords (scrypt, the concurrency cap, rehash), `accounts.json` with the root sessions, and the brute-force turns and counters. |
| `src/hub.js` | The hub: the sign-in page and form, the device cookie, `/sso/authorize`, the loopback endpoints, `hub.db` with the codes and the app sessions, previous cookie names and their rotation. |
| `src/app.js` | An app: `/signin` and `/sso/back` with the pending logins in `client.db`, the session check with its cache, grace and breaker, sign-out. |
| `src/guard.js` | `protect`: the order every request goes through, the same for the hub and an app. |
| `src/context.js` | The account of the request in progress (`AsyncLocalStorage`), `currentAccount` and `detail`. |
| `src/usage.js` | The access log: visits, pages and writes, and the readers. |
| `src/pages.js` | The sign-in page and the notices: plain HTML, no script, words from `strings`. |
| `src/util.js` | Tokens, hashes, constant-time comparison, atomic writes, small HTTP helpers. |
| `src/cli.js`, `bin/tunnel-sso.js` | The CLI. |
| `index.d.ts` | The types; `test/types/usage.ts` holds the README's examples against them. |
| `examples/demo.js` | The demo whose `--walk` output the README shows. |
| `scripts/` | The publication guard and the release notes. |
