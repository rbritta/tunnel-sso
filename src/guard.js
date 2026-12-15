'use strict';
// `protect`: the order every request goes through, the same for the hub and an app. Section 6 of docs/spec.md.

const { isLocal, isLocalFromElsewhere, isLocalWriteFromElsewhere, isCleanTarget, isPage, isReadFromOtherOrigin, isWriteAllowed, safeNext } = require('./request');
const { runAs } = require('./context');
const { STRINGS } = require('./pages');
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

/**
 * Builds the `(req, res)` wrapper. `side` supplies what differs between the hub and an app: `routes` (the login
 * routes, true when it answered), `session` (the account of the request, or null, with the cookies to set when a
 * renamed cookie moves), `origins` (where writes may come from), `track` (the access log), `strings` and `log`; an
 * app also has `allowed(user)`, `notAllowed` and `unavailable` (the answer when the hub cannot check the session).
 */
/**
 * `Cache-Control: private, no-store` unless the handler sets its own, decided when the headers go out: a static
 * server that writes its header only when none is there (Express's) still gets to say how long a photo keeps.
 */
function privateByDefault(res) {
  const writeHead = res.writeHead;
  res.writeHead = function writeHeadPrivate(...args) {
    const passed = args.slice(1).find((a) => a && typeof a === 'object');
    const names = !passed ? [] : Array.isArray(passed) ? passed.filter((_, i) => i % 2 === 0) : Object.keys(passed);
    if (!res.hasHeader('cache-control') && !names.some((n) => String(n).toLowerCase() === 'cache-control')) res.setHeader('cache-control', 'private, no-store');
    return writeHead.apply(this, args);
  };
}

function makeProtect(side, handler, { public: publicPaths = [], onlyHost = null, local: localDoor = true } = {}) {
  if (typeof handler !== 'function') throw new TypeError('protect(handler): the handler must be a function (req, res)');
  if (!Array.isArray(publicPaths) || publicPaths.some((r) => !(r instanceof RegExp))) throw new TypeError('protect: public must be an array of RegExp');
  if (onlyHost !== null && typeof onlyHost !== 'function') throw new TypeError('protect: onlyHost must be a function (req) => boolean');
  if (typeof localDoor !== 'boolean') throw new TypeError('protect: local must be true or false');
  const strings = side.strings || STRINGS;
  // a /g or /y RegExp keeps lastIndex between calls, and would make a public path public every other request
  const publicRes = publicPaths.map((r) => (r.global || r.sticky ? new RegExp(r.source, r.flags.replace(/[gy]/g, '')) : r));

  function failed(res, err, where) {
    side.log(`error in ${where}: ${err && (err.stack || err.message)}`);
    if (!res.headersSent) sendText(res, 500, where === 'the handler' ? strings.failed : strings.signinFailed);
    else res.destroy();
  }

  /** Calls the app's handler; an error it throws or rejects with becomes a 500, never a crash of the process. */
  function call(req, res) {
    let out;
    try { out = handler(req, res); } catch (err) { failed(res, err, 'the handler'); return undefined; }
    return out && typeof out.then === 'function' ? out.then(undefined, (err) => failed(res, err, 'the handler')) : out;
  }

  function refuse(req, res, reason) {
    req.resume();
    side.log(`refused (${reason}): ${req.method} ${String(req.url).slice(0, 120)} origin=${req.headers.origin || '-'} site=${req.headers['sec-fetch-site'] || '-'} dest=${req.headers['sec-fetch-dest'] || '-'}`);
    return sendText(res, 403, strings.otherSite);
  }

  return function protectedHandler(req, res) {
    if (onlyHost && !onlyHost(req)) return handler(req, res); // another host's request: not this installation's business
    const machine = isLocal(req);
    if (!machine) res.setHeader('strict-transport-security', HSTS);
    let url = null;
    try { url = new URL(req.url, 'http://host.invalid'); } catch { /* answered below */ }
    if (!url || !isCleanTarget(req.url)) {
      req.resume();
      return sendText(res, 400, strings.badPath);
    }
    if (publicRes.some((r) => r.test(url.pathname))) {
      req.account = localDoor && machine && !isLocalFromElsewhere(req) ? { user: null, local: true } : { user: null };
      return call(req, res);
    }

    return (async () => {
      if (await side.routes(req, res, url)) return undefined;
      const local = localDoor && machine;

      let found;
      try {
        found = await side.session(req);
      } catch (err) {
        if (err && err.code === 'TUNNEL_SSO_HUB_DOWN' && side.unavailable) return side.unavailable(req, res, url);
        throw err;
      }
      const user = found ? found.user : null;
      const run = () => {
        if (found && found.cookies && found.cookies.length) res.appendHeader('set-cookie', found.cookies);
        return runAs(req, user, () => {
          side.track(req, res, user, url); // inside the context, so the write row reads the detail the handler adds
          return call(req, res);
        });
      };

      if (local) {
        if (isLocalFromElsewhere(req)) return refuse(req, res, 'a web page talking to the machine');
        if (isReadFromOtherOrigin(req)) return refuse(req, res, 'a read from another origin');
        if (isLocalWriteFromElsewhere(req)) return refuse(req, res, 'a write from another page on the machine');
        req.account = { user, local: true };
        if (!found) return call(req, res);
        return run();
      }
      if (!found) return signedOut(req, res, url);
      if (isReadFromOtherOrigin(req)) return refuse(req, res, 'a read from another origin');
      if (!isWriteAllowed(req, side.origins)) return refuse(req, res, 'a write from outside the installation');
      if (side.allowed && !side.allowed(user)) return side.notAllowed(req, res, user);
      req.account = { user };
      // an answer with someone's data must not be kept by a shared cache (the edge's); the handler may say otherwise
      if (!machine) privateByDefault(res);
      return run();
    })().catch((err) => failed(res, err, 'the sign-in'));
  };
}

module.exports = { HSTS, RESERVED, makeProtect };
