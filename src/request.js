'use strict';
// What a request says about itself: whether the machine sent it, who sent it from where, whether it is a page,
// and the browser's word on where it came from. Section 2 of docs/spec.md.

const LOOPBACK_NAMES = new Set(['127.0.0.1', 'localhost', '[::1]']);
const LOOPBACK_SOCKETS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const TUNNEL_HEADERS = ['cf-connecting-ip', 'cf-ray', 'x-forwarded-for', 'x-forwarded-proto'];

/** The `Host` header without the port, lower case; '' when absent. */
function hostName(req) {
  const host = String((req.headers && req.headers.host) || '').toLowerCase();
  if (host.startsWith('[')) return host.slice(0, host.indexOf(']') + 1);
  return host.replace(/:\d*$/, '');
}

/**
 * The machine itself: no header the Cloudflare edge adds, a loopback name in `Host` (a DNS-rebinding page keeps
 * its own name there), and a loopback socket. All three.
 */
function isLocal(req) {
  const h = req.headers || {};
  if (TUNNEL_HEADERS.some((name) => h[name] !== undefined)) return false;
  if (h.host !== undefined && !LOOPBACK_NAMES.has(hostName(req))) return false;
  return LOOPBACK_SOCKETS.has(String((req.socket && req.socket.remoteAddress) || ''));
}

/** A local request that a browser marks as coming from another site: a web page talking to localhost. */
function isLocalFromElsewhere(req) {
  const h = req.headers || {};
  if (h['sec-fetch-site'] === 'cross-site') return true;
  return h.origin !== undefined && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(String(h.origin));
}

/** The client's address: what the Cloudflare edge reports, else the socket's. */
const clientIp = (req) => String((req.headers && req.headers['cf-connecting-ip'])
  || (req.socket && req.socket.remoteAddress) || '').slice(0, 64) || null;

/** A short name for the device, from the user agent. */
function deviceOf(userAgent) {
  if (!userAgent) return null;
  const ua = String(userAgent);
  if (/iPhone/.test(ua)) return 'iPhone';
  if (/iPad/.test(ua)) return 'iPad';
  if (/Android/.test(ua)) return 'Android';
  if (/Windows/.test(ua)) return 'Windows';
  if (/Mac OS|Macintosh/.test(ua)) return 'Mac';
  if (/Linux|X11/.test(ua)) return 'Linux';
  return 'other';
}

/**
 * What a person sees as a page: a GET or HEAD for a document, a navigation, or a request that accepts HTML (a
 * service worker passes navigations on with `Sec-Fetch-Dest: empty`, but keeps the `Accept` of a page).
 */
function isPage(req) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return false;
  const h = req.headers || {};
  const accept = String(h.accept || '');
  const dest = String(h['sec-fetch-dest'] || 'document');
  return dest === 'document' || h['sec-fetch-mode'] === 'navigate' || (/text\/html/.test(accept) && !/^application\/json/.test(accept));
}

const READ_DESTINATIONS = new Set(['script', 'worker', 'sharedworker', 'serviceworker', 'empty', 'iframe', 'frame', 'object', 'embed']);

/**
 * Another origin reading this app's content with the user's cookie: a script, a worker, a fetch or a frame from a
 * sibling subdomain. A top-level navigation (a link) and an image are not reads.
 */
function isReadFromOtherOrigin(req) {
  const h = req.headers || {};
  const site = h['sec-fetch-site'];
  if (!site || site === 'same-origin' || site === 'none') return false;
  const dest = String(h['sec-fetch-dest'] || '');
  if (h['sec-fetch-mode'] === 'navigate' && dest !== 'iframe' && dest !== 'frame') return false;
  return READ_DESTINATIONS.has(dest);
}

/**
 * A write (any method but GET, HEAD and OPTIONS) must come from one of `origins`, or carry no `Origin` at all: a
 * client that is not a browser holds nobody's cookie. A browser's cross-site request is refused either way.
 */
function isWriteAllowed(req, origins) {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return true;
  const h = req.headers || {};
  if (h['sec-fetch-site'] === 'cross-site') return false;
  if (h.origin === undefined) return true;
  return origins.includes(String(h.origin));
}

/**
 * A path on this host to return to after signing in: `/x?y`, never `//other`, `/\other` or a scheme, at most 512
 * characters. `reserved` lists path prefixes that are never a destination (the sign-in routes themselves).
 */
function safeNext(value, reserved = []) {
  const s = String(value ?? '');
  if (!/^\/(?![/\\])[^\s\\]*$/.test(s) || s.length > 512) return '/';
  return reserved.some((prefix) => s === prefix || s.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`) || s.startsWith(`${prefix}?`)) ? '/' : s;
}

/** A cookie's value; null when absent or when the name appears more than once (someone planted a second one). */
function readCookie(req, name) {
  const found = [];
  for (const part of String((req.headers && req.headers.cookie) || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) found.push(part.slice(i + 1).trim());
  }
  return found.length === 1 ? found[0] : null;
}

/** A `Set-Cookie` value with the attributes every tunnel-sso cookie has. `domain` only for deleting a legacy one. */
function cookie(name, value, maxAgeSeconds, { domain } = {}) {
  const age = Math.max(0, Math.floor(maxAgeSeconds));
  return `${name}=${value}; Path=/${domain ? `; Domain=${domain}` : ''}; Max-Age=${age}; Secure; HttpOnly; SameSite=Lax`;
}

module.exports = {
  isLocal, isLocalFromElsewhere, clientIp, deviceOf, isPage, isReadFromOtherOrigin, isWriteAllowed, safeNext,
  readCookie, cookie, hostName,
};
