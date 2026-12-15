# Changelog

All notable changes to this project are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- A request target with a `.` or `..` segment (written or `%2e`), a backslash, a leading `//`, or one that does not parse, is answered 400 before anything else, public paths included. Before, `protect` judged the parsed path while the handler routed on the raw one, so a public prefix followed by `..` reached a protected page, and an unparseable target reached the handler with no check.
- Sign-in attempts go one at a time per address and per user name, the turn taken before any `await`: attempts sent at once no longer pass the lock together. An IPv6 address counts as its /64. A right password clears the user's counter, not the address's. A wrong answer holds its turn through its delay, even if the client hangs up.
- A device cookie (`__Host-<name>-device`, signed with `device.key`): a browser that signed in before gets its own turn and counter, skips the address lock and the scrypt line, so an attack on the household's address does not lock the family out. Ten wrong answers make it a stranger again.
- scrypt N raised to 2^17 (OWASP); a hash with weaker parameters is replaced at the next right sign-in. The decoy hash for unknown users is made when the hub starts.
- A signed-in answer through the tunnel gets `Cache-Control: private, no-store` unless the handler sets its own.
- A session under a previous cookie name counts only if it was created before the installation first ran with that name; the hub moves such a root session to a new token, and its app sessions follow.
- A local request that reads from another origin (a page on another port of `localhost`) is refused, as through the tunnel.
- A return path outside printable ASCII becomes `/`: it made a 500 after the password and left a session behind.
- HSTS on public paths too.

### Added

- `protect(handler, { local: false })` closes the machine's door for that handler.
- `"usage": { "query": true }` logs the query string; by default the log keeps the path only.
- `tunnel-sso unlock <dir> [<ip>]`; the hub reads the lock file again when it changes.
- `tunnel-sso doctor` asks the hub and each app, as the tunnel would, for an unknown path, and fails an app that answers it without sending the visitor to sign in.
- `tunnel-sso usage <dir>`, like the other commands; `--insecure` for `init`, `app add` and `doctor`.
- `close()` writes what the access log kept in memory; the logger does so on `SIGTERM` and `SIGINT` too.

### Changed

- With the hub down, a session checked in the last 15 minutes is answered at once: the hub gets one quick try, and none for 10 s after a failure; one check per token runs at a time; a check gives up after 10 s in all; `close()` aborts the calls in progress.
- The access log never makes a request wait for another process's lock: rows queue in memory and are written in order. A write is logged when the response ends, with no status when the client left. `usage.last` picks the visit with the latest request across devices.
- A log of a newer version is refused before anything changes it, by the readers too.
- `config` overrides are laid over the file field by field. A field that appears twice in `tunnel-sso.json`, and a cookie name that clashes with the sign-in's own cookies, are configuration errors. An origin written in capitals or with the default port gets an error that shows how to write it.
- `insecureOrigins` has one rule: only when the code (or `--insecure` in the CLI) asks; `NODE_ENV=test` no longer turns it on.
- `password` takes the first line of stdin, or the same line twice; `accounts --remove` refuses a name that is not there; `app remove` finishes on a second run when the app's folder was held open; app ids are looked up without the object prototype.
- An error the handler throws or rejects with is a 500 with its own message (`strings.failed`), on public paths too, never a crash; `strings.signinFailed` and `strings.badPath` are new, and the unused `strings.signedOut` is gone.
- Messages name the real cause: an app or an account that the running hub does not know yet says to restart it.
- SQLite files are created with mode 0600, and the folders tunnel-sso creates with 0700.
- The release workflow tests and packs without a token that can publish; signing and publishing run in a job that runs no repository code; actions are pinned by commit.
- The demo uses only the public API and deletes its folder on Windows too; the tests delete theirs.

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
