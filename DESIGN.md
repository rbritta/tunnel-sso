# Design

Why tunnel-sso is built the way it is, what it gives up for that, and where it sits next to other tools.

The setting is narrow on purpose: one home machine, many small Node apps, each on its own subdomain through a Cloudflare Tunnel, used by a handful of people, some of them on phones with the apps installed on the home screen. Every decision below comes from a failure seen in that setting.

## Decisions

**The hub lives inside an app, not on its own address.** On iOS, a web app installed on the home screen keeps its own cookie jar, separate from Safari and from every other installed icon, and a navigation to another origin opens a Safari sheet that does not return to the app. A login page at `login.example.com` would throw the installed app out of itself every time the session had to be checked. So the password page and the root session live inside the app people install (in the original deployment, a diet tracker), and the others jump to it and back. Those others mostly open in the browser, where the jump returns.

**A cookie per app, never one for the domain.** The first version used one cookie for `example.com`: log in once and every subdomain was in. Every subdomain also *received* it, including the ones that are not part of the installation: a dev server, a public page, an app with weaker code. Each app now has a `__Host-` cookie (HTTPS only, this host only, no `Domain`), and gets it from the hub through an authorization code with PKCE (S256), 30 seconds, single use, bound to the app's registered return address. Already signed in at the hub, the jump costs two jumps (to the hub and back, four 303s) and no form.

**The back channel is loopback with a per-app secret.** Code exchange, session checks and sign-out go from the app to the hub over `127.0.0.1`, never through the tunnel, with a bearer secret per app in a file of mode 0600. A request to those endpoints that came through the tunnel is refused even with the right secret. The processes of an installation run as one user, so the modes keep out the machine's other users, not the installation's other apps: an app taken over can read every secret of its installation and write `accounts.json`. The wall between apps that do not trust each other is a separate installation run as another user.

**Installations do not share accounts.** The family's apps and the admin tools are two hubs with two account files, two sets of cookies and two sets of secrets. The simpler alternative, one hub with a per-app allow list, puts every app one permission bug away from every account. The allow list still exists inside an installation (an app can be limited to some of its accounts), as a second line, not the only one.

**The machine itself is let in, and only the machine.** Bots, headless browsers and tests on the host call the apps without an account. "Local" means all three: no header the Cloudflare edge adds (`cf-connecting-ip`, `cf-ray`, `x-forwarded-*`), a `Host` that is a loopback name (a DNS-rebinding page has its own name in `Host`), and a loopback socket. A web page open in a browser on the same machine also talks to `localhost`; the browser says where it came from (`Sec-Fetch-Site`, `Origin`), and a cross-site request, or a read from another origin (a page on another port of `localhost` is one), is refused before it reaches the app. The original deployment learned this from a review that found a foreign page could include `http://localhost:3116/state.js` as a script and read it.

The door has a cost. Any request the machine makes counts as the machine: an app that fetches a URL a visitor gave it (a link preview, an image proxy) can be pointed at `http://127.0.0.1:<port>/` and walk into another app, and a reverse proxy on the same machine that forwards visitors without adding `X-Forwarded-For` makes every visitor local. Such an app must refuse loopback targets; an app that needs no machine access closes the door with `protect(handler, { local: false })`. tunnel-sso assumes the tunnel is the only way in from outside.

**A sibling subdomain cannot read.** A page on any other subdomain of the same parent is *same-site*, so the browser sends it the app's `SameSite=Lax` cookie on some requests. tunnel-sso refuses, for a signed-in request from another origin, every destination that hands content to a script: `script`, `worker`, `serviceworker`, `sharedworker`, `empty` (fetch), `iframe`, `frame`, `object`, `embed`. Top-level navigation from one app to another (a link) and images still work.

**Writes prove where they came from, instead of carrying a CSRF token.** Any method other than GET, HEAD and OPTIONS must come with no `Origin` (not a browser, so no cookie of anyone) or with the origin of an app of the same installation, and never with `Sec-Fetch-Site: cross-site`. One app posting to another in the same installation (a form in one that records in the other) is a real case and stays allowed. The original deployment used a hash in the write path as a secret until it was removed; once paths are guessable, the origin is the lock.

**`SameSite=Lax`, not `Strict`.** Links arrive from chat messages and from the other apps. With `Strict`, every such link would arrive without the cookie and ask for the password of someone already signed in. `Lax` keeps those navigations signed in, and cross-site POSTs still arrive without a cookie and fail the origin rule.

**Lock the address, never the account, and keep the family's devices out of the fight.** Five wrong passwords from one address in fifteen minutes lock that address for fifteen minutes; an IPv6 /64 is one address, since one home gets a whole /64. Locking the account would let anyone lock the family out. Attempts go one at a time per address and per user name, and the turn is taken before anything is awaited, so a burst of attempts sent at once is one attempt; a wrong answer holds its turn through its delay, so hanging up does not skip it. An attacker who spreads across addresses meets the turn per name and the delay: each wrong answer waits 0.4 s more per recent error from that address or for that user, up to 2 s, and after 30 errors in an hour every wrong answer waits 2 s. That still leaves tens of thousands of guesses a day against one name, which is the price of never locking an account: the defense is a long password, and a rate-limiting rule at the edge for those who want one. A right password never waits, and clears the user's counter but not the address's, so an account holder cannot reset the count of guesses made from the same Wi-Fi.

A lock on the address is also a lock on everyone behind it. So a right password leaves a device cookie in the browser, signed by the hub and good for a year: it opens nothing, but the next sign-in of that user from that browser gets a turn and a counter of its own, skips the address lock and the line, and goes first to scrypt. Ten wrong answers from it in fifteen minutes and it is a stranger again, and so is every one of that user's browsers after a new password or a revoke. A browser that never signed in has no such turn: during an attack on its name it may have to try again, which is the cost of taking turns by name at all. The counters live on disk, survive the restart a crash could force, and `tunnel-sso unlock` lifts a lock at once. The IP is the one the Cloudflare edge reports, which a browser cannot set.

**Passwords cost the same whether the user exists or not.** scrypt with N=2^17, r=8, p=1 (OWASP's figure), a 16-byte salt and the parameters stored with the hash, so they can grow: a hash made with weaker ones is replaced at the next right sign-in. Comparison in constant time; an unknown user pays the same scrypt, against a decoy hash the hub makes when it starts. At most two run at once (each takes 128 MB), with a short queue, so a burst of attempts cannot exhaust memory; a device signed in before skips the queue.

**A session is 32 random bytes; the server keeps its hash.** Reading the session store does not let anyone in. A root session lasts a year or until sign-out; an app session lasts as long as the root it came from. Signing out in any app signs out the root on that device, or the next jump would sign the user straight back in without a password. Signing out at the hub, or a new password, ends every app session that came from it at the app's next check.

**An app checks the session at most once a minute, and survives the hub restarting.** A check is cached for 60 seconds, and one check per token runs at a time. If the hub does not answer, a session checked in the last 15 minutes still counts at once: the hub gets one quick try, and after a failure none for ten seconds, so a page does not wait for a hub that is down. A session with nothing to fall back on waits for retries, up to ten seconds, before the page says the sign-in did not answer. The hub is a web app like the others and restarts with deploys.

**Nothing signed in is cached by someone else.** An answer to a signed-in request through the tunnel leaves with `Cache-Control: private, no-store` unless the app says otherwise, so a cache rule at the edge cannot hand one person's page to another.

**Renaming a cookie signs nobody out, and plants nothing.** An installation that moves from older cookie names lists them as `previous`. A session found under an old name counts only if it is older than the move: nothing issues one there afterwards, so a newer one was planted by a sibling subdomain (an old domain cookie is one any subdomain can set). At the hub, the session moves to a new token, since every subdomain could read the old one.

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
- **WebSocket upgrades are not covered.** They do not reach a request handler; a server that accepts them checks the session itself.
- **No OpenID Connect.** The hub talks to the apps of its installation and nothing else.

## Next to other tools

These are mature tools with far more features. The column that matters most here is where the session lives, because on a shared parent domain a cookie for the domain reaches every subdomain.

| Tool | What it is | Where the session lives | Reach for it when |
|---|---|---|---|
| Authelia | A self-hosted authentication server for a reverse proxy (forward-auth): users in a file or LDAP, TOTP, WebAuthn and push as second factors | a cookie for the protected domain and all its subdomains | you run Traefik, nginx or Caddy in front of the apps and want a second factor |
| tinyauth, oauth2-proxy | Lighter forward-auth: a login page, or an external provider, in front of the apps | for single sign-on across subdomains, a cookie for the parent domain | you want a login in front of apps that have none, with little to run |
| Pomerium | An identity-aware proxy; the closest in shape: a central service signs people in and each route gets its own session | a cookie per route | you want a proxy in front of every app and have an identity provider |
| Cloudflare Access | Cloudflare's Zero Trust gate in front of each hostname, with identity from a one-time email code or an external provider | a cookie per application, after a login page on the team's Cloudflare domain | you want no login code at all and accept an account at Cloudflare and a login on another origin |
| Authentik, Keycloak | Full self-hosted identity providers (OpenID Connect, SAML, users, groups, flows) | their own, and whatever each app keeps after OpenID Connect | many users, many kinds of apps, standards to speak |

tunnel-sso is smaller and opinionated about the home case: no proxy and no container, the hub inside an app so installed phone apps keep working (a login on another origin throws them out), a cookie per app on a shared domain, the machine itself let in with care, and an access log that answers who used what.
