/**
 * session.js — runs first on every page
 * -------------------------------------
 * The browser keeps two things for us, both in this tab only:
 *   - the last result, so that /result can show it.  It belongs to one sign-in.  Without
 *     that sign-in it is dropped.
 *   - a link that somebody typed before they had to sign in, so that it waits on /check.
 *     It is dropped once it was used, on every sign-out, an hour after it was typed, and if
 *     another person signs in than the one who typed it.
 * Whether somebody is signed in is decided by the server alone.
 */
'use strict';

const PhishSession = (() => {
  const RESULT_KEY = 'phishguard_last_result';
  const LINK_KEY = 'tabbas_kept_link';
  const LINK_LIFE_MS = 60 * 60 * 1000;
  const MAX_LINK_BYTES = 2048;
  const OLD_KEYS = ['phishguard_api_token', 'phishguard_typed_link'];    // from older versions
  const tag = document.querySelector('meta[name="session-tag"]')?.content || '';
  const account = document.querySelector('meta[name="account-tag"]')?.content || '';

  /* The last result */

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

  /* The kept link */

  let linkTimer = null;

  function isUsable(link, time) {
    const age = Date.now() - time;
    return typeof link === 'string' && link.trim() !== '' && new TextEncoder().encode(link).length <= MAX_LINK_BYTES
      && Number.isFinite(time) && age >= 0 && age < LINK_LIFE_MS;
  }

  function forgetLink() {
    clearTimeout(linkTimer);
    sessionStorage.removeItem(LINK_KEY);
    showWaitingLine(false);
  }

  /** {link, time typed}, or null.  Whatever cannot be used here is removed at once. */
  function readLink() {
    try {
      const { link, time, owner } = JSON.parse(sessionStorage.getItem(LINK_KEY));
      const isTheirs = !owner || !account || owner === account;
      if (isTheirs && isUsable(link, time)) return { link, time };
    } catch {
      // Nothing there, or not written by us
    }
    forgetLink();
    return null;
  }

  /** Takes the place of the link kept before, also if this one cannot be kept. */
  function keepLink(text, time = Date.now()) {
    const link = text.trim();
    forgetLink();
    if (!isUsable(link, time)) return;
    try {
      sessionStorage.setItem(LINK_KEY, JSON.stringify({ link, time, owner: account }));
    } catch {
      return;         // no room: the page works without it
    }
    forgetLinkInTime();
  }

  /** For a page that stays open.  What is visible in a field stays there. */
  function forgetLinkInTime() {
    const kept = readLink();
    if (kept) linkTimer = setTimeout(readLink, kept.time + LINK_LIFE_MS - Date.now());
  }

  /**
   * Keep what somebody typed into ``input`` when they follow a link to another page of the
   * site: one of ``paths``, or any.  Values in ``ours`` were not typed by them.
   * Returns a function that keeps it right now.
   */
  function keepWhenLeaving(input, { paths = null, ours = [] } = {}) {
    let isTyped = false;
    let time = readLink()?.time ?? Date.now();
    input.addEventListener('input', () => { isTyped = true; time = Date.now(); });
    const keep = () => {
      const link = input.value.trim();
      if (!ours.includes(link) && (link || isTyped)) keepLink(link, time);
    };
    document.addEventListener('click', event => {
      const target = event.target.closest('a[href]');
      const opensElsewhere = event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey;
      if (!target || opensElsewhere || target.origin !== window.location.origin
          || target.pathname === window.location.pathname) return;
      if (!paths || paths.includes(target.pathname)) keep();
    });
    return keep;
  }

  /** On "Check your email": the link waits in this tab, the email may open another one. */
  function showWaitingLine(isWaiting) {
    const line = document.getElementById('kept-line');
    if (line) line.hidden = !isWaiting;
  }

  /* Signing out */

  // Tells the other tabs that somebody signed out.  The message itself is empty.
  const signOuts = 'BroadcastChannel' in window ? new BroadcastChannel('tabbas_signed_out') : null;
  signOuts?.addEventListener('message', forgetLink);

  function signOut() {
    forgetResult();
    forgetLink();
    signOuts?.postMessage(null);
  }

  /* On every page */

  for (const store of [sessionStorage, localStorage]) OLD_KEYS.forEach(key => store.removeItem(key));
  const path = window.location.pathname;
  const done = new URLSearchParams(window.location.search).get('done');
  if ((path === '/account' && done === 'scans-deleted') || !readResult()) forgetResult();
  if (path === '/sign-in' && ['account-deleted', 'password-reset', 'signed-out-everywhere'].includes(done)) signOut();
  forgetLinkInTime();
  showWaitingLine(Boolean(readLink()));
  // Timers stand still while a computer sleeps
  document.addEventListener('visibilitychange', readLink);

  // A page brought back by the Back button may belong to a sign-in that is over
  window.addEventListener('pageshow', event => { if (event.persisted) window.location.reload(); });

  return {
    isSignedIn: Boolean(tag), readResult, saveResult, forgetResult, readLink, keepLink, forgetLink, keepWhenLeaving, signOut,
  };
})();
window.PhishSession = PhishSession;
