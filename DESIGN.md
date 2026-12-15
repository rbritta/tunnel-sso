# Design

Why tunnel-sso is built the way it is, what it gives up for that, and where it sits next to other tools.

The setting is narrow on purpose: one home machine, many small Node apps, each on its own subdomain through a Cloudflare Tunnel, used by a handful of people, some of them on phones with the apps installed on the home screen. Every decision below comes from a failure seen in that setting.

## Decisions

**The hub lives inside an app, not on its own address.** On iOS, a web app installed on the home screen keeps its own cookie jar, separate from Safari and from every other installed icon, and a navigation to another origin opens a Safari sheet that does not return to the app. A login page at `login.example.com` would throw the installed app out of itself every time the session had to be checked. So the password page and the root session live inside the app people install (in the original deployment, a diet tracker), and the others jump to it and back. Those others mostly open in the browser, where the jump returns.

**A cookie per app, never one for the domain.** The first version used one cookie for `example.com`: log in once and every subdomain was in. Every subdomain also *received* it, including the ones that are not part of the installation: a dev server, a public page, an app with weaker code. Each app now has a `__Host-` cookie (HTTPS only, this host only, no `Domain`), and gets it from the hub through an authorization code with PKCE (S256), 30 seconds, single use, bound to the app's registered return address. Already signed in at the hub, the jump costs two redirects and no form.

**The back channel is loopback with a per-app secret.** Code exchange, session checks and sign-out go from the app to the hub over `127.0.0.1`, never through the tunnel, with a bearer secret per app kept in a file only the hub and that app read. A request to those endpoints that came through the tunnel is refused even with the right secret.

**Installations do not share accounts.** The family's apps and the admin tools are two hubs with two account files, two sets of cookies and two sets of secrets. The simpler alternative, one hub with a per-app allow list, puts every app one permission bug away from every account. The allow list still exists inside an installation (an app can be limited to some of its accounts), as a second line, not the only one.

**The machine itself is let in, and only the machine.** Bots, headless browsers and tests on the host call the apps without an account. "Local" means all three: no header the Cloudflare edge adds (`cf-connecting-ip`, `cf-ray`, `x-forwarded-*`), a `Host` that is a loopback name (a DNS-rebinding page has its own name in `Host`), and a loopback socket. A web page open in a browser on the same machine also talks to `localhost`; the browser says where it came from (`Sec-Fetch-Site`, `Origin`), and a cross-site request is refused before it reaches the app. The original deployment learned this from a review that found a foreign page could include `http://localhost:3116/state.js` as a script and read it.

**A sibling subdomain cannot read.** A page on any other subdomain of the same parent is *same-site*, so the browser sends it the app's `SameSite=Lax` cookie on some requests. tunnel-sso refuses, for a signed-in request from another origin, every destination that hands content to a script: `script`, `worker`, `serviceworker`, `sharedworker`, `empty` (fetch), `iframe`, `frame`, `object`, `embed`. Top-level navigation from one app to another (a link) and images still work.

**Writes prove where they came from, instead of carrying a CSRF token.** Any method other than GET, HEAD and OPTIONS must come with no `Origin` (not a browser, so no cookie of anyone) or with the origin of an app of the same installation, and never with `Sec-Fetch-Site: cross-site`. One app posting to another in the same installation (a form in one that records in the other) is a real case and stays allowed. The original deployment used a hash in the write path as a secret until it was removed; once paths are guessable, the origin is the lock.

**`SameSite=Lax`, not `Strict`.** Links arrive from chat messages and from the other apps. With `Strict`, every such link would arrive without the cookie and ask for the password of someone already signed in. `Lax` keeps those navigations signed in, and cross-site POSTs still arrive without a cookie and fail the origin rule.

**Lock the address, never the account.** Five wrong passwords from one IP in fifteen minutes lock that IP for fifteen minutes. Locking the account would let anyone lock the family out. An attacker who spreads across addresses only gains delay: each wrong answer waits 0.4 s more per recent error from that IP or for that user, up to 2 s, and after 30 errors from anywhere in an hour every wrong answer waits 2 s. The right password never waits. The counters live on disk and survive the restart a crash could force. The IP is the one the Cloudflare edge reports, which a browser cannot set.

**Passwords cost the same whether the user exists or not.** scrypt with N=2^16, r=8, p=1, a 16-byte salt and the parameters stored with the hash, so they can grow; comparison in constant time; an unknown user pays the same scrypt. At most two run at once (each takes 64 MB), with a short queue, so a burst of attempts cannot exhaust memory.

**A session is 32 random bytes; the server keeps its hash.** Reading the session store does not let anyone in. A root session lasts a year or until sign-out; an app session lasts as long as the root it came from. Signing out in any app signs out the root on that device, or the next jump would sign the user straight back in without a password. Signing out at the hub, or a new password, ends every app session that came from it at the app's next check.

**An app checks the session at most once a minute, and survives the hub restarting.** A check is cached for 60 seconds; if the hub does not answer, a session checked in the last 15 minutes still counts, and the call retries for about 8 seconds before giving up. The hub is a web app like the others and restarts with deploys.

**Several tabs, F5 and the back button are normal.** Opening three apps at once starts three logins; they share the transaction cookie and keep one row each, for 15 minutes, so the second does not cancel the first. A return whose transaction is gone (F5, back, expired) restarts once by itself, and someone already signed in goes straight to the page. The page asked for is carried through the jump, in the URL and in a cookie, and is accepted only as a local path. These came from a real complaint: "I had to try the domains one by one until one worked."

**Who opened what is part of the login, not of each app.** The access log hangs on the one place that knows the account of every request. A visit is one row per app, account and device, extended by every request and closed after 30 minutes of silence; each navigation adds a page row with its path. A tab that polls for changes keeps its visit open while it is on screen, which is what "was looking at it" means. The same row is rewritten at most once a minute; a page is written at once. Writes are audited apart, row by row, with status, duration and a detail the app adds. A failure to log never fails the request.

**Questions in plain words.** `tunnel-sso usage` prints, per app, the last visit of each account, and lists visits by account, app and period. The log is a SQLite file anyone can query, but the person asking is usually not going to write SQL.

**Zero dependencies.** `node:http`, `node:crypto`, `node:sqlite` (Node 22.13 or later) and nothing else. A login library is the last place for a supply chain.

## What it gives up

- **One machine.** Sessions, codes and the log are SQLite files. Several processes on one host share them; several hosts cannot.
- **Node only, for now.** Protection wraps a `node:http` handler. A proxy mode for apps in other languages is on the roadmap.
- **Passwords, no second factor.** For a few people on a home network behind Cloudflare this was the trade made; passkeys are the next step.
- **Accounts by command line.** No admin page, no self-service reset: the owner of the machine sets passwords.
- **Trust in the edge.** The client IP and the "came through the tunnel" signal are headers the Cloudflare edge sets. A process on the machine can forge them, but a process on the machine is already trusted.
- **No OpenID Connect.** The hub talks to the apps of its installation and nothing else.

## Next to other tools

These are mature tools with far more features. Check each row against the tool's current documentation before publishing it.

| Tool | What it is | Reach for it when |
|---|---|---|
| Cloudflare Access | Cloudflare's Zero Trust gate in front of a hostname, with identity from email codes or an external provider, policies per app and logs in the dashboard | you want no login code at all and accept an external identity and a login page on Cloudflare's domain |
| Authelia | A self-hosted authentication server with second factor, used by a reverse proxy through forward-auth | you run Traefik, nginx or Caddy in front of the apps and want 2FA |
| Authentik, Keycloak | Full self-hosted identity providers (OpenID Connect, SAML, users, groups, flows) | many users, many kinds of apps, standards to speak |
| oauth2-proxy, Pomerium | Identity-aware proxies in front of apps, with identity from an external provider | you already have an identity provider and want a proxy to enforce it |

tunnel-sso is smaller and opinionated about the home case: no proxy and no container, the hub inside an app so installed phone apps keep working, a cookie per app on a shared domain, the machine itself let in safely, and an access log that answers who used what.
