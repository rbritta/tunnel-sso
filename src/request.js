'use strict';
// What a request says about itself: whether the machine sent it, who sent it from where, whether it is a page,
// and the browser's word on where it came from. Section 2 of docs/spec.md.

/** The names of the machine itself, as they appear in a URL's host. */
const LOOPBACK_HOSTS = ['127.0.0.1', 'localhost', '[::1]'];
const LOOPBACK_NAMES = new Set(LOOPBACK_HOSTS);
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

/**
 * A local write a browser sent from another page than this origin's own: a form or a fetch of a page on another
 * port of localhost (a dev server, a notebook) is same-site, so the rule above lets it through, but the browser
 * says where it came from in `Sec-Fetch-Site`. Programs on the machine send no `Sec-Fetch-*`, and pass.
 */
function isLocalWriteFromElsewhere(req) {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return false;
  const site = (req.headers || {})['sec-fetch-site'];
  return site !== undefined && site !== 'same-origin' && site !== 'none';
}

/** The client's address: what the Cloudflare edge reports, else the socket's. */
const clientIp = (req) => String((req.headers && req.headers['cf-connecting-ip'])
  || (req.socket && req.socket.remoteAddress) || '').slice(0, 64) || null;

/**
 * The key the brute-force counters use for an address: an IPv4 address as it is, an IPv6 address as its /64 (one
 * home or one server gets a whole /64, so each of its addresses is the same attacker), anything else as it came.
 */
function addressKey(ip) {
  const s = String(ip ?? '').trim().toLowerCase();
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (mapped) return mapped[1];
  if (!s.includes(':') || !/^[0-9a-f:.]+$/.test(s)) return s;
  const halves = s.split('::');
  if (halves.length > 2) return s;
  const part = (x) => (x ? x.split(':') : []);
  const head = part(halves[0]);
  const tail = halves.length === 2 ? part(halves[1]) : [];
  if (tail.length && tail[tail.length - 1].includes('.')) tail.splice(-1, 1, '0', '0'); // an embedded IPv4 is past the /64
  const groups = halves.length === 2 ? [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail] : head;
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return s;
  return `${groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':')}::/64`;
}

/**
 * A request target `protect` can judge: a path that starts with one slash, with no `#` (a browser never sends one),
 * no backslash and no NUL, and no `.` or `..` segment, written, percent-encoded, or appearing once the path is
 * decoded (`..%2f`). The decision is made on the parsed URL and the handler routes on the raw one, often decoding
 * it first: these are the ways the two can name different paths.
 */
function isCleanTarget(target) {
  const s = String(target ?? '');
  if (s.includes('#')) return false;
  const end = s.indexOf('?');
  const p = end === -1 ? s : s.slice(0, end);
  if (!p.startsWith('/') || p.startsWith('//') || /\\|%5c|%00/i.test(p)) return false;
  const dots = (segment) => /^\.{1,2}$/.test(segment);
  // what any decoder makes of the dots and the slashes, even one that leaves a malformed escape as it is
  const decoded = p.replace(/%(2e|2f)/gi, (m) => String.fromCharCode(parseInt(m.slice(1), 16)));
  return !decoded.split('/').some(dots);
}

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
 * A path on this host to return to after signing in: `/x?y`, never `//other`, `/\other` or a scheme, printable
 * ASCII only (a `Location` header takes nothing else; a browser sends other characters percent-encoded), at most
 * 512 characters. `reserved` lists path prefixes that are never a destination (the sign-in routes themselves).
 */
function safeNext(value, reserved = []) {
  const s = String(value ?? '');
  if (!/^\/(?![/\\])[\x21-\x5b\x5d-\x7e]*$/.test(s) || s.length > 512 || !isCleanTarget(s.split('#')[0])) return '/';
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
  LOOPBACK_HOSTS, isLocal, isLocalFromElsewhere,
  isLocalWriteFromElsewhere, clientIp, addressKey, isCleanTarget, deviceOf, isPage,
  isReadFromOtherOrigin, isWriteAllowed, safeNext, readCookie, cookie,
};
