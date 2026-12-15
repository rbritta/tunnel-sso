'use strict';
// Section 2 of docs/spec.md, rule by rule, without a server.

const test = require('node:test');
const assert = require('node:assert/strict');
const r = require('../src/request');

const req = ({ headers = {}, socket = '127.0.0.1', method = 'GET' } = {}) => ({ method, headers, socket: { remoteAddress: socket } });

test('isLocal: no tunnel header, a loopback Host, a loopback socket; all three', () => {
  assert.equal(r.isLocal(req({ headers: { host: '127.0.0.1:3100' } })), true);
  assert.equal(r.isLocal(req({ headers: { host: 'localhost:3100' } })), true);
  assert.equal(r.isLocal(req({ headers: { host: 'LOCALHOST' } })), true, 'case-insensitive');
  assert.equal(r.isLocal(req({ headers: { host: '[::1]:3100' }, socket: '::1' })), true);
  assert.equal(r.isLocal(req({ headers: {}, socket: '::ffff:127.0.0.1' })), true, 'no Host at all');
  for (const name of ['cf-connecting-ip', 'cf-ray', 'x-forwarded-for', 'x-forwarded-proto']) {
    assert.equal(r.isLocal(req({ headers: { host: '127.0.0.1', [name]: '' } })), false, `${name}, even empty`);
  }
  assert.equal(r.isLocal(req({ headers: { host: 'evil.example' } })), false, 'DNS rebinding: a loopback socket, a foreign name');
  assert.equal(r.isLocal(req({ headers: { host: 'localhost.evil.example' } })), false);
  assert.equal(r.isLocal(req({ headers: { host: '127.0.0.1' }, socket: '192.168.0.10' })), false, 'a LAN socket');
  assert.equal(r.isLocal(req({ headers: { host: '127.0.0.1' }, socket: null })), false, 'no socket address');
});

test('a local request a browser marks as coming from elsewhere is refused; localhost port to port passes', () => {
  assert.equal(r.isLocalFromElsewhere(req({ headers: { 'sec-fetch-site': 'cross-site' } })), true);
  assert.equal(r.isLocalFromElsewhere(req({ headers: { origin: 'https://evil.example' } })), true);
  assert.equal(r.isLocalFromElsewhere(req({ headers: { origin: 'null' } })), true);
  assert.equal(r.isLocalFromElsewhere(req({ headers: { origin: 'http://localhost:3101', 'sec-fetch-site': 'same-site' } })), false);
  assert.equal(r.isLocalFromElsewhere(req({ headers: { origin: 'http://127.0.0.1' } })), false);
  assert.equal(r.isLocalFromElsewhere(req({ headers: { origin: 'http://[::1]:8080' } })), false);
  assert.equal(r.isLocalFromElsewhere(req({ headers: {} })), false, 'not a browser: nothing to judge');
});

test('a read from another origin: every Sec-Fetch-Dest, with and without navigation', () => {
  const reads = ['script', 'worker', 'sharedworker', 'serviceworker', 'empty', 'iframe', 'frame', 'object', 'embed'];
  const others = ['image', 'style', 'font', 'document', 'audio', 'video', 'manifest', 'report'];
  for (const site of ['same-site', 'cross-site']) {
    for (const dest of reads) {
      assert.equal(r.isReadFromOtherOrigin(req({ headers: { 'sec-fetch-site': site, 'sec-fetch-dest': dest, 'sec-fetch-mode': 'cors' } })), true, `${site} ${dest}`);
      const nav = r.isReadFromOtherOrigin(req({ headers: { 'sec-fetch-site': site, 'sec-fetch-dest': dest, 'sec-fetch-mode': 'navigate' } }));
      assert.equal(nav, dest === 'iframe' || dest === 'frame', `${site} ${dest} navigation`);
    }
    for (const dest of others) assert.equal(r.isReadFromOtherOrigin(req({ headers: { 'sec-fetch-site': site, 'sec-fetch-dest': dest } })), false, `${site} ${dest}`);
  }
  for (const site of ['same-origin', 'none', undefined]) {
    assert.equal(r.isReadFromOtherOrigin(req({ headers: { 'sec-fetch-site': site, 'sec-fetch-dest': 'script' } })), false, `${site}`);
  }
});

test('the write origin: methods, Origin values and Sec-Fetch-Site', () => {
  const origins = ['https://diet.example.com', 'https://recipes.example.com'];
  const write = (method, headers) => r.isWriteAllowed(req({ method, headers }), origins);
  for (const m of ['GET', 'HEAD', 'OPTIONS']) assert.equal(write(m, { origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' }), true, m);
  for (const m of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    assert.equal(write(m, {}), true, `${m} with no Origin`);
    assert.equal(write(m, { origin: 'https://recipes.example.com' }), true);
    assert.equal(write(m, { origin: 'https://diet.example.com', 'sec-fetch-site': 'same-site' }), true);
    assert.equal(write(m, { origin: 'https://evil.example' }), false);
    assert.equal(write(m, { origin: 'https://recipes.example.com.evil.example' }), false);
    assert.equal(write(m, { origin: 'null' }), false);
    assert.equal(write(m, { 'sec-fetch-site': 'cross-site' }), false, 'cross-site with no Origin');
  }
});

test('the safe return path', () => {
  const reserved = ['/signin', '/signout', '/sso/'];
  assert.equal(r.safeNext('/menu?week=2#x', reserved), '/menu?week=2#x');
  assert.equal(r.safeNext('/menu#/../../admin', reserved), '/menu#/../../admin', 'the fragment never reaches a server');
  assert.equal(r.safeNext('/a/%2e%2e/admin', reserved), '/', 'dots the server decodes');
  assert.equal(r.safeNext('//evil.example', reserved), '/');
  assert.equal(r.safeNext('/\\evil.example', reserved), '/');
  assert.equal(r.safeNext('https://evil.example/', reserved), '/');
  assert.equal(r.safeNext('menu', reserved), '/');
  assert.equal(r.safeNext('/a b', reserved), '/', 'a space');
  assert.equal(r.safeNext('/a\tb', reserved), '/');
  assert.equal(r.safeNext(`/${'a'.repeat(511)}`, reserved).length, 512);
  assert.equal(r.safeNext(`/${'a'.repeat(512)}`, reserved), '/', '513 characters');
  for (const p of ['/signin', '/signin?next=/x', '/signout', '/sso/back?code=1']) assert.equal(r.safeNext(p, reserved), '/', p);
  assert.equal(r.safeNext('/signing-up', reserved), '/signing-up', 'a page whose name only starts the same');
  assert.equal(r.safeNext(null, reserved), '/');
});

test('a duplicated cookie name reads as absent', () => {
  const h = (cookie) => req({ headers: { cookie } });
  assert.equal(r.readCookie(h('a=1; b=2'), 'b'), '2');
  assert.equal(r.readCookie(h('a=1; b=2; b=3'), 'b'), null);
  assert.equal(r.readCookie(h('ab=1'), 'b'), null);
  assert.equal(r.readCookie(h(''), 'b'), null);
});

test('isPage: documents, navigations, and HTML through a service worker', () => {
  assert.equal(r.isPage(req({ headers: {} })), true, 'no fetch metadata: an old browser or curl');
  assert.equal(r.isPage(req({ headers: { 'sec-fetch-dest': 'document' } })), true);
  assert.equal(r.isPage(req({ headers: { 'sec-fetch-dest': 'empty', 'sec-fetch-mode': 'navigate' } })), true);
  assert.equal(r.isPage(req({ headers: { 'sec-fetch-dest': 'empty', accept: 'text/html,*/*' } })), true, 'a service worker passing a navigation on');
  assert.equal(r.isPage(req({ headers: { 'sec-fetch-dest': 'empty', accept: 'application/json, text/html' } })), false);
  assert.equal(r.isPage(req({ headers: { 'sec-fetch-dest': 'empty', accept: '*/*' } })), false);
  assert.equal(r.isPage(req({ method: 'POST', headers: { 'sec-fetch-dest': 'document' } })), false);
});

test('the device and the client address', () => {
  assert.equal(r.deviceOf('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)'), 'iPhone');
  assert.equal(r.deviceOf('Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X)'), 'iPad');
  assert.equal(r.deviceOf('Mozilla/5.0 (Linux; Android 15)'), 'Android');
  assert.equal(r.deviceOf('Mozilla/5.0 (Windows NT 10.0; Win64; x64)'), 'Windows');
  assert.equal(r.deviceOf('Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)'), 'Mac');
  assert.equal(r.deviceOf('Mozilla/5.0 (X11; Linux x86_64)'), 'Linux');
  assert.equal(r.deviceOf('curl/8.0'), 'other');
  assert.equal(r.deviceOf(undefined), null);
  assert.equal(r.clientIp(req({ headers: { 'cf-connecting-ip': '203.0.113.7' }, socket: '127.0.0.1' })), '203.0.113.7');
  assert.equal(r.clientIp(req({ headers: {}, socket: '::1' })), '::1');
  assert.equal(r.clientIp(req({ headers: { 'cf-connecting-ip': 'x'.repeat(100) } })).length, 64);
});

test('cookies carry Path, Max-Age, Secure, HttpOnly and SameSite=Lax; Domain only to delete a legacy one', () => {
  assert.equal(r.cookie('__Host-a', 'v', 60.9), '__Host-a=v; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Lax');
  assert.equal(r.cookie('__Host-a', '', -5), '__Host-a=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax');
  assert.equal(r.cookie('__Secure-a', '', 0, { domain: 'example.com' }), '__Secure-a=; Path=/; Domain=example.com; Max-Age=0; Secure; HttpOnly; SameSite=Lax');
});
