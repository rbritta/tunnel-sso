'use strict';
// The package's names: an ES module that imports them by name gets each one index.d.ts declares, and nothing else.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

test('an ES module imports every declared name, usage among them', async () => {
  const declared = [...fs.readFileSync(path.join(__dirname, '..', 'index.d.ts'), 'utf8')
    .matchAll(/^export (?:function|const|class) (\w+)/gm)].map((m) => m[1]);
  const esm = await import(pathToFileURL(path.join(__dirname, '..', 'src', 'index.js')).href);
  assert.deepEqual(Object.keys(esm).filter((k) => k !== 'default' && k !== 'module.exports').sort(), [...new Set(declared)].sort());
  assert.deepEqual(Object.keys(esm.usage).sort(), ['last', 'visits', 'writes']);
});
