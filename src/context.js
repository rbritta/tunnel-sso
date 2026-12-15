'use strict';
// The account of the request in progress, for code deep in an app that records who did something without being
// handed the request.

const { AsyncLocalStorage } = require('node:async_hooks');

const store = new AsyncLocalStorage();

/**
 * Runs `fn` with the request's account in context. A request's body events run in the socket's context, not the
 * request's, so `req.emit` is wrapped to enter it too: a handler that reads the body in `req.on('end')` still knows
 * who is writing.
 */
function runAs(req, user, fn) {
  const state = { user, detail: null };
  const emit = req.emit;
  req.emit = function emitWithAccount(...args) { return store.run(state, () => emit.apply(this, args)); };
  return store.run(state, fn);
}

/** The user of the request in progress, or null outside one (or for the machine itself). */
const currentAccount = () => (store.getStore() || {}).user || null;

/** Adds fields to the write row of the request in progress (which record, which action). Outside one, nothing. */
function detail(fields) {
  const state = store.getStore();
  if (state && fields && typeof fields === 'object') state.detail = { ...(state.detail || {}), ...fields };
}

/** The request's own state object (account and detail), so a row written later can read the detail at that time. */
const currentState = () => store.getStore() || null;

module.exports = { runAs, currentAccount, detail, currentState };
