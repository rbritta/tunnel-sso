'use strict';
// Small helpers every module shares: tokens and hashes, atomic files, request bodies, plain answers.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const TOKEN = /^[A-Za-z0-9_-]{43}$/;

/** 32 random bytes in base64url: 43 characters. Sessions, codes, PKCE verifiers and states are all tokens. */
const newToken = () => crypto.randomBytes(32).toString('base64url');
const isToken = (s) => typeof s === 'string' && TOKEN.test(s);

/** What the server keeps of a token: its SHA-256, in hex. */
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

/** The PKCE S256 challenge of a verifier. */
const challengeOf = (verifier) => crypto.createHash('sha256').update(String(verifier)).digest('base64url');

/** Equal strings, compared in constant time for equal lengths. */
function safeEqual(a, b) {
  const x = Buffer.from(String(a ?? ''));
  const y = Buffer.from(String(b ?? ''));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/** Writes the whole file or nothing: a temporary file next to it, then a rename. */
function writeFileAtomic(file, text, mode = 0o600) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmp, text, { mode });
    fs.renameSync(tmp, file);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* the original error matters more */ }
    throw err;
  }
}

/**
 * Makes sure a file (a SQLite database, before SQLite opens it) exists with mode 0600, and its folder, when this
 * creates it, with 0700. SQLite gives its -wal and -shm files the mode of the database. On Windows the modes do
 * nothing: there the folder's permissions decide.
 */
function privateFile(file) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.closeSync(fs.openSync(file, 'a', 0o600));
  try { fs.chmodSync(file, 0o600); } catch { /* not the owner: SQLite will say if it cannot write */ }
}

/** An error that carries the HTTP status it should become. */
const httpError = (status, message) => Object.assign(new Error(message), { status });

/** The request body as a string, refusing more than `limit` bytes with a 413. */
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const parts = [];
    let size = 0;
    let over = false;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) over = true;
      else parts.push(chunk);
    });
    req.on('end', () => (over ? reject(httpError(413, 'request too large')) : resolve(Buffer.concat(parts).toString('utf8'))));
    req.on('error', reject);
  });
}

/** A JSON body: `application/json`, at most `limit` bytes, an object. */
async function readJson(req, limit = 4096) {
  if (!/^application\/json\b/i.test(String(req.headers['content-type'] || ''))) throw httpError(415, 'JSON required');
  const text = await readBody(req, limit);
  let value;
  try { value = JSON.parse(text); } catch { throw httpError(400, 'invalid JSON'); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw httpError(400, 'a JSON object is required');
  return value;
}

function sendJson(res, status, value, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers });
  res.end(JSON.stringify(value));
}

function sendText(res, status, text, headers = {}) {
  res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', ...headers });
  res.end(text);
}

function redirect(res, location, cookies, headers = {}) {
  res.writeHead(303, { location, 'cache-control': 'no-store', ...headers, ...(cookies && cookies.length ? { 'set-cookie': cookies } : {}) });
  res.end();
}

const escapeHtml = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/** Levenshtein distance, for "did you mean" in configuration and usage errors. */
function distance(a, b) {
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = row[0];
    row[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const keep = row[j];
      row[j] = Math.min(row[j] + 1, row[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = keep;
    }
  }
  return row[b.length];
}

/** The closest of `names` to `word`, or null when none is close. */
function closest(word, names) {
  let best = null;
  let bestDistance = Infinity;
  for (const name of names) {
    const d = distance(String(word), String(name));
    if (d < bestDistance) { best = name; bestDistance = d; }
  }
  return best !== null && bestDistance <= Math.max(2, Math.floor(String(word).length / 3)) ? best : null;
}

/**
 * Prints at most one line a minute for each `key`: a failing disk must not flood the log. Loggers that pass the same
 * `last` map share the limit.
 */
function rateLimitedLogger(log = (line) => console.error(line), last = new Map()) {
  return (key, line) => {
    const now = Date.now();
    if (now - (last.get(key) || 0) < 60000) return;
    last.set(key, now);
    try { log(line); } catch { /* logging must never throw */ }
  };
}

module.exports = {
  newToken, isToken, sha256, challengeOf, safeEqual, writeFileAtomic, privateFile, httpError, readBody, readJson,
  sendJson, sendText, redirect, escapeHtml, closest, rateLimitedLogger,
};
