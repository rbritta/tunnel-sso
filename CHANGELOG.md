# Changelog

All notable changes to this project are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-14

The specification, working.

### Added

- `hub({ dir })` and `app({ dir, id })`: one password at the hub, a `__Host-` cookie per app through an authorization code with PKCE (S256, 30 seconds, single use), the back channel over loopback with a secret per app.
- `protect(handler, { public, onlyHost })`: the login routes, the session check, the machine itself let in (no tunnel headers, a loopback `Host` and a loopback socket), reads from another origin and writes from outside the installation refused, HSTS through the tunnel. `routes`, `session` and `track` for servers that cannot be wrapped.
- Accounts in `accounts.json` with scrypt hashes; root sessions kept as hashes for a year; an IP locked after five wrong passwords in fifteen minutes, never an account; growing delays for wrong answers; counters that survive a restart.
- App sessions checked with the hub at most once a minute, with fifteen minutes of grace while the hub restarts, and a page that says so when it cannot be reached.
- Renamed cookies (`cookies.previous`) moved to the new name on the next request, domain cookies included.
- The access log: visits per app, account and device, their pages, and writes with `detail()`; `usage.last`, `usage.visits` and `usage.writes`.
- `currentAccount()` and `detail()` anywhere in a request's call chain.
- `strings` and `colors` for the sign-in page and the notices.
- The CLI: `init`, `app add|remove`, `password`, `accounts`, `sessions`, `revoke`, `usage`, `cloudflared` and `doctor`.
- Types (`index.d.ts`), and a demo whose `--walk` output the README shows.
