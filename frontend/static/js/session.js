/**
 * session.js — runs first on every page
 * -------------------------------------
 * The browser keeps one thing for us: the last result, in this tab only, so that
 * /result can show it.  It belongs to one sign-in.  Without that sign-in it is dropped.
 * Whether somebody is signed in is decided by the server alone.
 */
'use strict';

const PhishSession = (() => {
  const RESULT_KEY = 'phishguard_last_result';
  const OLD_KEYS = ['phishguard_api_token', 'phishguard_typed_link'];    // from older versions
  const tag = document.querySelector('meta[name="session-tag"]')?.content || '';

  /** The stored result if it belongs to this sign-in, or null. */
  function readResult() {
    try {
      const saved = JSON.parse(sessionStorage.getItem(RESULT_KEY));
      return tag && saved?.tag === tag ? saved.scan ?? null : null;
    } catch {
      return null;
    }
  }

  function saveResult(scan) {
    if (tag) sessionStorage.setItem(RESULT_KEY, JSON.stringify({ tag, scan }));
  }

  function forgetResult() {
    sessionStorage.removeItem(RESULT_KEY);
  }

  for (const store of [sessionStorage, localStorage]) OLD_KEYS.forEach(key => store.removeItem(key));
  const scansAreGone = window.location.pathname === '/account'
    && new URLSearchParams(window.location.search).get('done') === 'scans-deleted';
  if (scansAreGone || !readResult()) forgetResult();

  // A page brought back by the Back button may belong to a sign-in that is over
  window.addEventListener('pageshow', event => { if (event.persisted) window.location.reload(); });

  return { readResult, saveResult, forgetResult };
})();
window.PhishSession = PhishSession;
