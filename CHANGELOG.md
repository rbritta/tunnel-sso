# Changelog

All notable changes to this project are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- The release workflow runs on `actions/upload-artifact` 7.0.2 and `actions/download-artifact` 8.0.2.

## [0.1.0] - 2026-12-15

The first release: the specification in [docs/spec.md](docs/spec.md), working.

### Added

- `hub({ dir })` and `app({ dir, id })`: one password at the hub, and a `__Host-` cookie per app through the OAuth 2.0 authorization code flow with PKCE (S256; the code lives 30 seconds, is used once and is bound to its app, its verifier, its `state` and its return address). The exchange, the session checks and the sign-out go over loopback with a bearer secret per app; the `state` is bound to a cookie of the browser that started the sign-in.
- `protect(handler, { public, onlyHost, local })`: the login routes, the session check, and the rules for a shared parent domain. No read by a sibling subdomain (Fetch Metadata); writes only from an app of the installation (CSRF by `Origin` and `Sec-Fetch-Site`, no tokens); a 400 for a request target whose parsed and raw forms could differ (`.` and `..` segments written, encoded or decoded, a backslash, NUL, a leading `//`); HSTS through the tunnel; `Cache-Control: private, no-store` on a signed-in answer unless the handler sets its own. `routes`, `session` and `track` for servers that cannot be wrapped.
- The machine's own door: a request with no tunnel header, a loopback `Host` and a loopback socket needs no account; a page a browser opened elsewhere (another site, another port of `localhost`) cannot read through it or write through it; `local: false` closes it.
- Accounts in `accounts.json`: scrypt with N=2^17, r=8, p=1, hashed again at the next right sign-in when the parameters were weaker, and an unknown user paying the same scrypt against a decoy. Root sessions kept as hashes for a year; a second sign-in in the same browser takes over the first, so one sign-out still ends every app.
- Brute force: one attempt at a time per address and per user name, the turn taken before any `await`; five wrong passwords lock the address (an IPv6 /64) for fifteen minutes, never the account; wrong answers wait longer, up to 2 s. A device cookie lets a browser that signed in before keep a turn of its own while the household's address is locked; a new password or a revoke ends that trust. The counters survive a restart, and `tunnel-sso unlock` clears them, also for a hub in the middle of an attempt.
- App sessions checked with the hub at most once a minute. With the hub down, a session checked in the last 15 minutes is answered at once and the hub gets one quick try; a sign-out the hub did not get says so and keeps the person signed in.
- Renamed cookies (`cookies.previous`): a session made before the move gets in under the old name and moves to a new token; one made after it was planted, and is ignored.
- The access log, `usage.db`: visits per app, account and device, their pages, and writes with their status and `detail()`; the query string only with `"usage": { "query": true }`. It never makes a request wait for another process's lock, and writes what it kept in memory on `close()`, `SIGTERM` and `SIGINT`. `usage.last`, `usage.visits` and `usage.writes` read it.
- `currentAccount()` and `detail()` anywhere in a request's call chain, the request's body events included.
- `strings` and `colors` (CSS colors, checked at start) for the sign-in page and the notices.
- The CLI: `init`, `app add|remove`, `password`, `accounts`, `sessions`, `revoke`, `unlock`, `usage`, `cloudflared` and `doctor`, which asks the hub and each app, as the tunnel would, whether a stranger is sent to sign in, and checks that no protected port answers off loopback.
- Types (`index.d.ts`), a demo whose `--walk` output the README shows, tests that run on loopback only, and CI on Linux, Windows and macOS with Node 22.13, 22 and 24. The release workflow tests and packs without a token that can publish; signing and publishing run in a job that runs no repository code.
