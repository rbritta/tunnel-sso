'use strict';
// The pages a person may see: the sign-in form at the hub, and the short notices of the hub and the apps. Plain HTML,
// no script. Every word comes from `strings`, so an installation can speak its family's language.

const { escapeHtml: esc, closest } = require('./util');
const { ConfigError } = require('./config');

const STRINGS = {
  lang: 'en',
  signIn: 'Sign in',
  user: 'User',
  password: 'Password',
  submit: 'Sign in',
  wrongPassword: 'The user or the password is wrong.',
  locked: 'Too many attempts. Try again in {minutes} min.',
  busy: 'Too many sign-ins right now. Try again in a moment.',
  badForm: 'The form could not be read. Try again.',
  otherSite: 'This request came from another site.',
  notAllowed: 'The account {user} cannot open {app}.',
  expired: 'The sign-in expired. Sign in again.',
  unavailable: 'The sign-in service did not answer. Try again in a moment.',
  unavailableTitle: 'Sign-in unavailable',
  tryAgain: 'Try again',
  signinFailed: 'The sign-in failed. Try again.',
  signoutFailed: 'You are still signed in: the sign-in service did not answer. Try again in a moment.',
  failed: 'Something went wrong. Try again.',
  badPath: 'This address is not valid.',
};

const COLORS = {
  background: '#0d1117',
  card: '#161b22',
  line: '#30363d',
  text: '#e6edf3',
  muted: '#8b949e',
  accent: '#4189d0',
  error: '#d1495b',
};

/**
 * A color goes into the pages' `<style>` as it is, so only the shapes of a CSS color pass: `#rgb` to `#rrggbbaa`, a
 * name, or a function such as `rgb(…)`, `hsl(…)`, `oklch(…)` with numbers, units, commas and slashes inside.
 */
const COLOR = /^(?:#[0-9a-f]{3,8}|[a-z]{3,24}|(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\([0-9a-z.,%/\s+-]{1,80}\))$/i;

function checkColors(colors) {
  if (colors === undefined || colors === null) return {};
  if (typeof colors !== 'object' || Array.isArray(colors)) throw new ConfigError('colors takes an object, like { accent: "#2e7d32" }');
  for (const [k, v] of Object.entries(colors)) {
    if (!Object.hasOwn(COLORS, k)) {
      const near = closest(k, Object.keys(COLORS));
      throw new ConfigError(`colors.${k} is not a color of the pages${near ? ` (did you mean "${near}"?)` : ''}; they are ${Object.keys(COLORS).join(', ')}`);
    }
    if (typeof v !== 'string' || !COLOR.test(v)) throw new ConfigError(`colors.${k}: ${JSON.stringify(v)} is not a CSS color (#2e7d32, a name, rgb(...), hsl(...), oklch(...))`);
  }
  return colors;
}

const SECURITY_HEADERS = {
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'same-origin',
  'cache-control': 'no-store',
};

const fill = (text, values) => String(text).replace(/\{(\w+)\}/g, (m, k) => (values[k] === undefined ? m : String(values[k])));

/** The Content-Security-Policy of the hub's pages: no script, and the form may only post here or to an app. */
const pageCsp = (formTargets) => `default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self' ${formTargets.join(' ')}; frame-ancestors 'none'; base-uri 'none'`.replace(/ +;/g, ';');

function head(title, { strings, colors, icon }) {
  const c = { ...COLORS, ...colors };
  return `<!doctype html><html lang="${esc(strings.lang)}"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="same-origin"><meta name="color-scheme" content="dark light">
<meta name="robots" content="noindex,nofollow"><title>${esc(title)}</title>
${icon ? `<link rel="icon" href="${esc(icon)}">` : ''}
<style>
*{box-sizing:border-box}
html,body{margin:0;min-height:100%;background:${c.background};color:${c.text};font:15px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px 16px}
.card{width:100%;max-width:340px;background:${c.card};border:1px solid ${c.line};border-radius:16px;padding:26px 22px 22px;display:grid;gap:14px}
.top{display:flex;align-items:center;gap:10px;margin-bottom:4px}
.top img{width:30px;height:30px;border-radius:50%}
h1{margin:0;font-size:20px;font-weight:650}
label{display:grid;gap:6px;font-size:12.5px;color:${c.muted}}
input{width:100%;padding:11px 12px;border-radius:10px;background:${c.background};border:1px solid ${c.line};color:${c.text};font-size:16px}
input:focus{outline:none;border-color:${c.accent}}
button,.button{margin-top:4px;padding:12px;border:0;border-radius:11px;background:${c.accent};color:#fff;font-size:15px;font-weight:600;cursor:pointer;text-align:center;text-decoration:none}
.error{margin:0;font-size:13.5px;color:${c.error}}
p{margin:0}
</style></head><body><main>`;
}

/**
 * The sign-in form. It posts to its own address (no `action`), so a `#fragment` the browser carried here survives
 * the redirects back to the page that was asked for.
 */
function signinPage({ title, icon, user = '', next = '/', error = '', strings = STRINGS, colors = {} }) {
  return `${head(`${title} · ${strings.signIn}`, { strings, colors, icon })}
<form class="card" method="post" autocomplete="on">
<div class="top">${icon ? `<img src="${esc(icon)}" alt="">` : ''}<h1>${esc(title)}</h1></div>
<label>${esc(strings.user)}<input name="user" autocomplete="username" autocapitalize="none" spellcheck="false" required maxlength="64" value="${esc(user)}"${user ? '' : ' autofocus'}></label>
<label>${esc(strings.password)}<input name="password" type="password" autocomplete="current-password" required maxlength="256"${user ? ' autofocus' : ''}></label>
<input type="hidden" name="next" value="${esc(next)}">
${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
<button type="submit">${esc(strings.submit)}</button>
</form></main></body></html>`;
}

/** A short notice with one link: an expired sign-in, the hub not answering, an account that may not open an app. */
function noticePage({ title, text, link = null, linkText = '', icon = null, strings = STRINGS, colors = {} }) {
  return `${head(title, { strings, colors, icon })}
<div class="card"><h1>${esc(title)}</h1><p>${esc(text)}</p>${link ? `<a class="button" href="${esc(link)}">${esc(linkText)}</a>` : ''}</div>
</main></body></html>`;
}

module.exports = { STRINGS, COLORS, SECURITY_HEADERS, checkColors, fill, pageCsp, signinPage, noticePage };
