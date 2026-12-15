# Roadmap

## 0.1: the specification, working (done)

Everything in [docs/spec.md](docs/spec.md), the CLI, the types and a demo a reader runs with one command.

## Next

- **Passkeys.** WebAuthn at the hub as a second way in, then as a second factor; no dependency, the attestation format is small enough to parse.
- **Proxy mode.** `tunnel-sso proxy --app <id> --to http://127.0.0.1:<port>`: a protected reverse proxy for an app written in another language, which the tunnel points at instead of the app.
- **Cloudflare Access behind it.** Optionally require and verify the `Cf-Access-Jwt-Assertion` header, for those who want Cloudflare's gate in front and tunnel-sso's sessions and log behind.
- **Retention.** `usage.keepDays`, and `tunnel-sso usage --prune`.
- **A page for the log.** A small protected page in the hub app with the `usage` table, for people who do not open a terminal.

## Known gaps

- **One machine.** SQLite next to the accounts; no plan to spread an installation over hosts.
- **No self-service.** Accounts and passwords are set by the machine's owner on the command line.
