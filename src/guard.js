'use strict';
// `protect`: the order every request goes through, the same for the hub and an app. Section 6 of docs/spec.md.

const { isLocal, isLocalFromElsewhere, isPage, isReadFromOtherOrigin, isWriteAllowed, safeNext } = require('./request');
const { runAs } = require('./context');
const { sendText, sendJson, redirect } = require('./util');

const HSTS = 'max-age=31536000';
const RESERVED = ['/signin', '/signout', '/sso/'];

/** A navigation that posts a form: it cannot be replayed after a jump to the hub. */
const isFormNavigation = (req) => req.method !== 'GET' && req.method !== 'HEAD'
  && (req.headers['sec-fetch-mode'] === 'navigate' || req.headers['sec-fetch-dest'] === 'document');

/** The answer to a request with no session: a page goes to sign in and comes back; anything else gets a 401. */
function signedOut(req, res, url) {
  req.resume();
  if (isFormNavigation(req)) return redirect(res, '/signin');
  if (isPage(req)) {
    const next = safeNext(url.pathname + url.search, RESERVED);
    return redirect(res, next === '/' ? '/signin' : `/signin?next=${encodeURIComponent(next)}`);
  }
  return sendJson(res, 401, { signin: true, error: 'signed out' });
}

function refuse(req, res, reason, log) {
  req.resume();
  log(`refused (${reason}): ${req.method} ${String(req.url).slice(0, 120)} origin=${req.headers.origin || '-'} site=${req.headers['sec-fetch-site'] || '-'} dest=${req.headers['sec-fetch-dest'] || '-'}`);
  return sendText(res, 403, 'This request came from another site.');
}

/**
 * Builds the `(req, res)` wrapper. `side` supplies what differs between the hub and an app: `routes` (the login
 * routes, true when it answered), `session` (the account of the request, or null), `allowed(user)`, `origins` (where
 * writes may come from), `track` (the access log), `cookiesFor(found)` (a renamed cookie's replacement),
 * `unavailable` (the answer when the session cannot be checked) and `log`.
 */
function makeProtect(side, handler, { public: publicPaths = [], onlyHost = null } = {}) {
  if (typeof handler !== 'function') throw new TypeError('protect(handler): the handler must be a function (req, res)');
  if (!Array.isArray(publicPaths) || publicPaths.some((r) => !(r instanceof RegExp))) throw new TypeError('protect: public must be an array of RegExp');
  if (onlyHost !== null && typeof onlyHost !== 'function') throw new TypeError('protect: onlyHost must be a function (req) => boolean');

  return function protectedHandler(req, res) {
    let url;
    try { url = new URL(req.url, 'http://host.invalid'); } catch { return handler(req, res); }
    if ((onlyHost && !onlyHost(req)) || publicPaths.some((r) => r.test(url.pathname))) return handler(req, res);

    return (async () => {
      const local = isLocal(req);
      if (!local) res.setHeader('strict-transport-security', HSTS);
      if (await side.routes(req, res, url)) return undefined;

      let found;
      try {
        found = await side.session(req);
      } catch (err) {
        if (err && err.code === 'TUNNEL_SSO_HUB_DOWN') return side.unavailable(req, res, url);
        throw err;
      }
      const user = found ? found.user : null;
      const run = () => {
        if (found && found.cookies && found.cookies.length) res.appendHeader('set-cookie', found.cookies);
        return runAs(req, user, () => {
          side.track(req, res, user, url); // inside the context, so the write row reads the detail the handler adds
          return handler(req, res);
        });
      };

      if (local) {
        if (isLocalFromElsewhere(req)) return refuse(req, res, 'a web page talking to the machine', side.log);
        req.account = { user, local: true };
        if (!found) return handler(req, res);
        return run();
      }
      if (!found) return signedOut(req, res, url);
      if (isReadFromOtherOrigin(req)) return refuse(req, res, 'a read from another origin', side.log);
      if (!isWriteAllowed(req, side.origins)) return refuse(req, res, 'a write from outside the installation', side.log);
      if (!side.allowed(user)) return side.notAllowed(req, res, user);
      req.account = { user };
      return run();
    })().catch((err) => {
      side.log(`error: ${err && (err.stack || err.message)}`);
      if (!res.headersSent) sendText(res, 500, 'The sign-in failed. Try again.');
      else res.end();
    });
  };
}

module.exports = { HSTS, RESERVED, makeProtect, signedOut, isFormNavigation };
