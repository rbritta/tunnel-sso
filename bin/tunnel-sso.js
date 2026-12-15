#!/usr/bin/env node
'use strict';
// node:sqlite still prints an ExperimentalWarning on some Node versions; on a command line it is noise.
const emitWarning = process.emitWarning;
process.emitWarning = function quietSqlite(warning, ...rest) {
  if (/SQLite is an experimental feature/.test(String(warning && warning.message ? warning.message : warning))) return;
  return emitWarning.call(process, warning, ...rest);
};

const { main } = require('../src/cli');

main(process.argv.slice(2)).then((code) => { process.exitCode = code; });
