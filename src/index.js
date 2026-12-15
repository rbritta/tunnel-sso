'use strict';

const { hub } = require('./hub');
const { app } = require('./app');
const { currentAccount, detail } = require('./context');
const { isLocal, isPage } = require('./request');
const { ConfigError } = require('./config');
const log = require('./usage');

const usage = { last: log.last, visits: log.visits, writes: log.writes };

// every name as a plain identifier, so `import { usage } from 'tunnel-sso'` finds it in an ES module
module.exports = { hub, app, currentAccount, detail, isLocal, isPage, ConfigError, usage };
