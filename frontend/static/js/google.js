/**
 * google.js — the check against Google's list
 * -------------------------------------------
 * Loaded only while that check is in use.  The server words every answer (known_lists.google).
 * Here is what only the page can do:
 *   - ask once if Google may be asked, before the first check of a link, and change that later
 *   - stop showing a warning at the moment when Google's answer ends, also on a page left open
 *
 * Nothing here stops a check.  Without a saved yes the page sends a header that keeps Google out.
 */
'use strict';

const PhishGoogle = (() => {
  const isMatch = data => data?.known_lists?.google?.state === 'match';
  const endOf = data => data.google_began + data.known_lists.google.expires_in * 1000;

  /** `began` is when the request was sent, so that a warning goes too early rather than too late. */
  function receive(data, began) {
    return isMatch(data) ? { ...data, google_began: began } : data;
  }

  const isOver = data => !(Date.now() >= data.google_began && Date.now() < endOf(data));

  /** The result as it is now: once Google's answer has ended, what we say without it. */
  function current(data) {
    if (!isMatch(data) || !isOver(data)) return data;
    const google = data.known_lists.google;
    const { verdict, guidance, text } = google.after_expiry;
    return { ...data, verdict, risk_level: verdict, guidance, known_lists: { ...data.known_lists,
      google: { ...google, state: 'ended', title: null, text, kinds: [], links: [], after_expiry: null } } };
  }

  /* Draw again when an answer ends */

  const watched = new Map();      // name -> {list, redraw, timer}

  /** `redraw` runs as soon as the first match in `list` ends.  The same name takes the place of the last. */
  function watch(name, list, redraw) {
    clearTimeout(watched.get(name)?.timer);
    watched.delete(name);
    const open = list.filter(data => isMatch(data) && !isOver(data));
    if (!open.length) return;
    const wait = Math.min(...open.map(endOf)) - Date.now();
    watched.set(name, { open, redraw, timer: setTimeout(check, Math.min(wait + 20, 2 ** 30)) });
  }

  function check() {
    for (const [name, { open, redraw }] of [...watched]) {
      if (open.some(isOver)) { watched.delete(name); redraw(); } else watch(name, open, redraw);
    }
  }

  // Timers stand still while a computer sleeps
  document.addEventListener('visibilitychange', check);
  window.addEventListener('focus', check);

  /* The choice */

  const NOT_SAVED = "Your choice wasn't saved, so this link was checked without Google.";
  const block = document.getElementById('google-question');
  const change = document.getElementById('google-change');
  const box = document.getElementById('google-box');
  const status = document.getElementById('google-status');
  let choice = block?.dataset.choice ?? '';     // what the server has: yes, no, '' or unknown
  let isBlocked = false;                        // a "no" that could not be saved still counts here
  let saving = null;

  function showChoice() {
    if (!block) return;
    change.hidden = choice !== 'yes' && choice !== 'no';
    box.checked = choice === 'yes' && !isBlocked;
  }

  async function save(wanted) {
    try {
      await PhishAPI.chooseGoogle(wanted === 'yes');
      choice = wanted;
      isBlocked = false;
      return true;
    } catch {
      isBlocked = true;
      return false;
    } finally {
      showChoice();
    }
  }

  /** Show the question and wait for one of the two buttons. */
  function ask() {
    block.hidden = false;
    document.getElementById('google-title').focus();
    return new Promise(resolve => {
      block.querySelectorAll('button').forEach(button => {
        button.onclick = () => { block.hidden = true; resolve(button.value); };
      });
    });
  }

  let asking = 0;

  /**
   * Before a check.  Returns {mayAsk, note}, or null if a newer check took the place of this one.
   * Only a link needs the question.
   */
  async function beforeCheck(hasLink) {
    const mine = ++asking;
    if (saving) await saving;
    if (!hasLink || !block) return { mayAsk: false, note: '' };
    let note = isBlocked ? NOT_SAVED : '';
    if (choice === '') {
      const wanted = await ask();
      if (mine !== asking) return null;
      note = await save(wanted) ? '' : NOT_SAVED;
    }
    return { mayAsk: choice === 'yes' && !isBlocked, note };
  }

  box?.addEventListener('change', () => {
    const wanted = box.checked ? 'yes' : 'no';
    status.textContent = '';
    box.disabled = true;
    saving = save(wanted).then(isSaved => {
      status.textContent = isSaved ? 'Saved.' : "Your choice wasn't saved. Until it is, this page checks without Google.";
      box.disabled = false;
      saving = null;
    });
  });
  showChoice();

  return { receive, current, watch, beforeCheck };
})();
window.PhishGoogle = PhishGoogle;
