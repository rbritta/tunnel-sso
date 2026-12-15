'use strict';
// The README shows what the code does: the demo's output and the CLI's usage are the real ones.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.join(__dirname, '..');
const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8').replace(/\r\n/g, '\n');
const between = (start, end) => {
  const a = readme.indexOf(start);
  const b = readme.indexOf(end, a + start.length);
  assert.ok(a >= 0 && b > a, `README.md has ${start} ... ${end}`);
  return readme.slice(a + start.length, b).trim();
};

test('the README shows what examples/demo.js --walk prints', () => {
  const r = spawnSync(process.execPath, [path.join(root, 'examples', 'demo.js'), '--walk'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stderr, '', 'the demo prints nothing on stderr');
  assert.equal(between('<!-- demo:start -->', '<!-- demo:end -->'), `\`\`\`\n${r.stdout.trim()}\n\`\`\``);
});

test("the README's CLI section is the CLI's own usage", () => {
  const r = spawnSync(process.execPath, [path.join(root, 'bin', 'tunnel-sso.js'), 'help'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  const lines = r.stdout.split('\n').filter((l) => l.startsWith('  tunnel-sso ')).map((l) => l.slice(2));
  assert.equal(between('## CLI\n\n```', '```'), lines.join('\n'));
});

test('every relative link in the README points to a file that exists', () => {
  for (const [, target] of readme.matchAll(/\]\(([^)#:\s]+)(?:#[^)]*)?\)/g)) {
    assert.ok(fs.existsSync(path.join(root, target)), `README links to ${target}`);
  }
});
