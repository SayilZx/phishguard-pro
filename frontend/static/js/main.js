/**
 * main.js — the check, scans and result pages
 * -------------------------------------------
 * All requests go through window.PhishAPI (api.js).  Text from the server or
 * the user is only ever added as text, never as HTML, and a scanned link is
 * never made clickable.
 *
 * Fields used
 *   scan answer:  verdict, combined_score, url_result, nlp_result,
 *                 similarity_result, scan_id, partial, checks_failed, checks, reasons,
 *                 message_links, notices, link_note, destination_hidden, link_service,
 *                 link_company, link_site_of, link_rules, link_model_score, model_versions,
 *                 shares, correction, guidance, known_lists
 *   history row:  id, url_scanned, message_scanned, url_score, nlp_score,
 *                 similarity_score, combined_score, scanned_at, partial, checks_failed,
 *                 reasons, link_note, destination_hidden, link_service, link_company, link_site_of,
 *                 risk_level, shares, feedback, may_improve, correction, guidance, known_lists
 *
 * A correction is what a person decided about a site.  It changes the level that is shown and
 * never the score, which stays our own.
 *
 * known_lists is there only while a list of somebody else is in use: google, see google.js, or cert.  A
 * match changes the level that is shown too, one of Google only until its answer ends.  Its title and
 * main sentence come as guidance, with the code ON_A_LIST.
 *
 * What we noticed is worded by the server only (reasons), so that the API tells the same.  So is
 * what people can do (guidance), and only the server decides if we are not sure.  Older scans can
 * come without guidance.  Then our own sentence for the level is shown.
 *
 * A result begins with the title, the level, the main sentence and the address, in this order.  The
 * score is only among all checks.  All agreed texts are in docs/wording.md.
 */
'use strict';

const byId = id => document.getElementById(id);

/** Create an element.  Strings become text nodes. */
function make(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children.filter(child => child !== null && child !== undefined && child !== ''));
  return node;
}

/* ------------------------------------------------------------------
   Waiting
   ------------------------------------------------------------------ */

const SLOW_SCAN_MS = 3000;

/** A word and three moving dots.  Screen readers get the word only. */
function waitingText(word) {
  const dots = make('span', 'dots-wait', make('span'), make('span'), make('span'));
  dots.setAttribute('aria-hidden', 'true');
  return [make('span', '', word), dots];
}

/** Tell screen readers that something is under way; '' when it is over. */
function announceWait(text) {
  byId('wait-status').textContent = text;
}

/**
 * Switch a button off and show the dots on it.  Its label stays in place, unseen,
 * so the button keeps its size.  Returns a function that ends the wait.
 */
function startWaiting(button, word, announcement) {
  button.disabled = true;
  button.replaceChildren(make('span', 'button__label', button.textContent),
    make('span', 'button__wait', ...waitingText(word)));
  announceWait(announcement);
  return label => {
    button.textContent = label;
    announceWait('');
  };
}

/* ------------------------------------------------------------------
   Fields
   ------------------------------------------------------------------ */

function showFieldError(input, errorId, message) {
  input.setAttribute('aria-invalid', 'true');
  byId(errorId).textContent = message;
  input.focus();
}

function clearFieldError(input, errorId) {
  input.removeAttribute('aria-invalid');
  byId(errorId).textContent = '';
}

/* ------------------------------------------------------------------
   Risk levels and wording
   ------------------------------------------------------------------ */

const LEVELS = {
  low: { name: 'Low risk', short: 'Low' },
  medium: { name: 'Medium risk', short: 'Medium' },
  high: { name: 'High risk', short: 'High' },
};
const VERDICT_LEVELS = { LOW_RISK: 'low', MEDIUM_RISK: 'medium', HIGH_RISK: 'high' };
const CHECK_NAMES = { url: 'link check', message: 'message check' };

function levelFromScore(score) {
  if (score < 0.40) return 'low';
  if (score <= 0.70) return 'medium';
  return 'high';
}

/** Rows of the history have their level in risk_level.  Without either the score decides. */
function levelOf(scan) {
  return VERDICT_LEVELS[scan.verdict] || VERDICT_LEVELS[scan.risk_level] || levelFromScore(scan.combined_score || 0);
}

/** "0.86 of 1".  More decimals only where rounding would suggest another level. */
function scoreText(score) {
  const rounded = score.toFixed(2);
  const text = levelFromScore(Number(rounded)) === levelFromScore(score) ? rounded : score.toFixed(4);
  return `${text} of 1`;
}

/** The result as it is now.  A page that does not know Google's list shows nothing of it. */
function currentOf(data) {
  if (!data.known_lists) return data;
  if (window.PhishGoogle) return window.PhishGoogle.current(data);
  const { google, ...others } = data.known_lists;
  if (!google) return data;
  const { known_lists: _, ...rest } = data;
  if (Object.keys(others).length) rest.known_lists = others;
  const after = google.after_expiry;
  return after ? { ...rest, verdict: after.verdict, risk_level: after.verdict, guidance: after.guidance } : rest;
}

/** Bring a scan answer and a history row into one form. */
function normaliseScan(received) {
  const data = currentOf(received);
  return {
    id: data.scan_id ?? data.id,
    url: data.url_scanned || '',
    message: data.message_scanned || '',
    hasMessage: Boolean(data.message_scanned || data.has_message),
    level: levelOf(data),
    score: data.combined_score || 0,
    urlScore: data.url_result?.url_score ?? data.url_score ?? null,
    messageScore: data.nlp_result?.nlp_score ?? data.nlp_score ?? null,
    similarity: data.similarity_result?.similarity_score ?? data.similarity_score ?? null,
    reasons: Array.isArray(data.reasons) ? data.reasons.map(String) : null,
    foundLinks: data.nlp_result?.embedded_urls || [],
    features: data.url_result?.features || null,
    whois: data.url_result?.whois || null,
    dns: data.url_result?.dns || null,
    linkNote: data.link_note || '',
    hidden: data.destination_hidden === true,
    service: data.link_service?.name || '',
    company: data.link_company?.name || data.link_site_of?.name || '',
    linkModel: data.model_versions?.url || '',
    linkRules: data.model_versions?.link_rules || '',
    rulesUsed: Array.isArray(data.link_rules) && data.link_rules.length > 0,
    modelScore: typeof data.link_model_score === 'number' ? data.link_model_score : null,
    isNew: Boolean(data.url_result || data.nlp_result),
    partial: Boolean(data.partial),
    failed: data.checks_failed || [],
    // Only a new scan has these: they are not saved
    checks: data.checks || {},
    links: data.message_links || null,
    limits: data.notices || [],
    when: data.scanned_at || data.timestamp || '',
    shares: data.shares || null,
    answer: { value: data.feedback || '', mayImprove: data.may_improve === true },
    correction: data.correction?.text ? { kind: data.correction.kind, text: String(data.correction.text) } : null,
    guidance: Array.isArray(data.guidance?.steps) ? data.guidance : null,
    google: data.known_lists?.google || null,
    googleNote: data.google_note || '',
    cert: data.known_lists?.cert || null,
  };
}

/** What the score was worked out from. */
function basisOf(scan) {
  if (scan.urlScore === null) return 'message';
  return scan.messageScore === null ? 'address' : 'address and the message';
}

/** True when some part of what was entered has no result. */
const isIncomplete = scan => scan.partial || Boolean(scan.links?.not_checked);

const isBaited = link => Boolean(link?.bait && link.baitIsName && !link.isEmail);

/** An @ that programs do not agree on.  The server names both places in what we noticed. */
const isDisguised = link => Boolean(link?.otherSite || link?.isCoded);

/** How to read the level of this kind of link.  Only if the level is that of the link. */
const noteOf = scan => (!scan.correction && scan.urlScore !== null && levelFromScore(scan.urlScore) === scan.level ? scan.linkNote : '');

/** For these the server's sentence says what to do, so it is the advice itself. */
const noteIsAdvice = scan => Boolean(noteOf(scan) && !scan.hasMessage && !isListed(scan)
  && (scan.hidden || (scan.company && scan.level !== 'low')));

const noteLine = scan => (noteOf(scan) && !noteIsAdvice(scan) ? [make('p', 'link-note', noteOf(scan))] : []);

const isKnownPhishing = scan => scan.correction?.kind === 'phishing';

/** Google lists it, and its answer is still in date. */
const isOnGoogle = scan => scan.google?.state === 'match';
const isOnCert = scan => scan.cert?.state === 'match';
const isListed = scan => isOnGoogle(scan) || isOnCert(scan);

const dontOpen = scan => (scan.hasMessage ? "Don't open any link in this message" : "Don't open this link");

/** A title that says what is special about this very link, or ''. */
function specialTitleOf(scan) {
  const link = scan.url ? PhishLink.readLink(scan.url) : null;
  if (isDisguised(link)) return "This link hides where it goes";
  if (isBaited(link)) return "This link doesn't go where it says it does";
  if (scan.hidden && !scan.hasMessage) return "We can't tell where this link goes";
  // We are sometimes wrong about the sites of companies that we know, as the note says
  if (scan.level === 'high' && scan.company && noteIsAdvice(scan)) return 'This link has strong warning signs';
  return '';
}

function titleOf(scan) {
  if (scan.guidance?.title) return scan.guidance.title;
  if (isKnownPhishing(scan) || isListed(scan)) return dontOpen(scan);
  if (scan.correction) return 'Reviewed, no phishing found';
  const special = specialTitleOf(scan);
  if (special) return special;
  if (scan.level === 'high') return scan.url ? dontOpen(scan) : "Don't reply to this message";
  if (scan.level === 'medium') return `Be careful with this ${scan.hasMessage ? 'message' : 'link'}`;
  if (isIncomplete(scan)) return "Don't rely on this result";
  if (scan.hidden) return "We can't tell where this link goes";
  if (scan.service) return 'Anyone could have made this page';
  if (noteOf(scan)) return 'Look closely at the name of this site';
  return 'We found no strong warning signs';
}

function adviceOf(scan) {
  if (isKnownPhishing(scan)) {
    return scan.hasMessage ? "The link you entered is known phishing. Don't reply or share any details either."
      : "It's known phishing. Don't type in any details either.";
  }
  if (isListed(scan)) return '';                // the server says it, see guidance
  if (scan.correction) {
    return "Take care before you sign in or pay. A review doesn't prove that a site is safe: it can change, and it can send you on to another one.";
  }
  if (noteIsAdvice(scan)) return noteOf(scan);
  if (isIncomplete(scan) && scan.level === 'low') return 'Not everything was checked. Take care before you sign in or pay.';
  if (scan.level === 'low') {
    return scan.url
      ? "Still take care before you sign in or pay. Our check misses many dangerous links, so this doesn't prove it's safe."
      : "Still take care before you sign in or pay. This doesn't prove it's safe.";
  }
  if (scan.level === 'high') return highAdviceOf(scan);
  if (scan.url && scan.hasMessage) return 'Contact the sender another way before you use a link, reply or pay.';
  if (scan.level === 'medium') {
    if (scan.service) return "Don't sign in, pay or type in any details there unless you know who made the page.";
    return scan.url
      ? "Go to the company's own website or app instead of using this link."
      : 'Contact the sender another way before you reply or pay.';
  }
  return '';
}

function highAdviceOf(scan) {
  const why = 'Our own check found strong warning signs.';
  if (!scan.url) return `${why} Don't open its links, pay or share any details.`;
  if (specialTitleOf(scan)) {                   // the title does not say what to do
    return `${why} ${scan.hasMessage ? "Don't open any of the links, reply or share any details." : "Don't open it or type in any details."}`;
  }
  return `${why} ${scan.hasMessage ? "Don't reply or share any details either." : "Don't type in any details either."}`;
}

/**
 * The main sentence, which stands above the address, and what leads to the steps, which stand below it:
 * "Not everything was checked." and "Before you trust it:".
 */
function sentencesOf(scan) {
  if (noteIsAdvice(scan)) return { main: noteOf(scan), lead: scan.guidance?.text || '' };
  if (!scan.guidance) return { main: adviceOf(scan), lead: '' };
  const [, main, lead] = /^(?:(.*[.!?]) )?([^.!?]*:)$/s.exec(scan.guidance.text) || [null, scan.guidance.text, ''];
  return { main: main || '', lead };
}

/** What to do, after what is special about this link. */
function adviceNodes(scan) {
  const { lead } = sentencesOf(scan);
  const steps = scan.guidance?.steps || [];
  return [...noteLine(scan), lead ? make('p', 'steps-lead', lead) : null,
    steps.length ? make('ul', 'steps', ...steps.map(step => make('li', '', step))) : null].filter(Boolean);
}

/** The title, the level and the main sentence.  The address comes right after them. */
function showVerdict(scan) {
  byId('verdict-title').textContent = titleOf(scan);
  const { main } = sentencesOf(scan);
  byId('verdict-lead').replaceChildren(badge(scan.level, LEVELS[scan.level].name, true), ...(main ? [make('p', 'advice', main)] : []));
  byId('verdict-lead').hidden = false;
  showSubject(scan);
}

/** Sentence naming the checks that did not run, or '' for a full scan. */
function partialNotice(scan) {
  if (!scan.partial) return '';
  if (!scan.failed.length) {
    return scan.links?.not_checked
      ? `This result covers only part of what you entered. We checked ${scan.links.checked} of ${countOf(scan.links.found, 'link')} in the message.`
      : 'This result covers only part of what you entered.';
  }
  const names = scan.failed.map(name => CHECK_NAMES[name] || name).join(' and the ');
  return `Partial result: the ${names || 'other check'} couldn't be finished, so this result covers only part of what you entered.`;
}

/** The highlighted link, or the start of the message when there is no link. */
function showSubject(scan) {
  const line = byId('verdict-link');
  line.hidden = !scan.url;
  line.replaceChildren(...(scan.url ? PhishLink.linkNodes(scan.url) : []));
  const link = scan.url ? PhishLink.readLink(scan.url) : null;
  let text = '';
  if (link?.otherSite) text = `Browsers open the highlighted part. Other programs may open ${link.otherSite}.`;
  else if (link?.isCoded) text = 'The @ in it is disguised. Programs that read it as an @ go to the highlighted part.';
  else if (isBaited(link)) text = 'The name before the @ is bait. The highlighted part is the real site.';
  else if (scan.hidden) text = 'The highlighted part is only the short link service. The site behind it is hidden.';
  else if (scan.service) text = 'The highlighted part is a service that anyone can use. It does not show who made the page.';
  else if (link) text = 'The highlighted part is the real site. Make sure it is the one you expected.';
  else if (scan.message) text = `“${shorten(scan.message, 160)}”`;
  byId('verdict-text').textContent = text;
}

function shorten(text, limit) {
  const clean = text.replace(/\s+/g, ' ').trim();
  return clean.length > limit ? `${clean.slice(0, limit - 1)}…` : clean;
}

/** The server's list as it is.  Only an empty one gets a sentence of our own. */
function noticesOf(scan) {
  if (!scan.reasons) return ["We can't list what we noticed for this result. Check it again to see it."];
  return scan.reasons.length ? scan.reasons : [`Nothing in the ${basisOf(scan)} stood out.`];
}

/** Signs are facts, not the reasons for the score: the model does not tell those. */
const SIGNS_NOTE = 'What we noticed is no proof. Genuine links can have the same signs, and a dangerous link can have none.';

/** What was not checked.  A scan of only a link has its advice for that. */
function limitsOf(scan) {
  const show = scan.limits.length && (scan.hasMessage || scan.partial);
  return show ? [make('h2', '', 'What this result leaves out'),
    make('ul', '', ...scan.limits.map(text => make('li', '', text)))] : [];
}

function countOf(number, word) {
  return `${Number(number).toLocaleString('en')} ${word}${number === 1 ? '' : 's'}`;
}

function badge(level, text, isBig) {
  return make('span', `badge badge--${level}${isBig ? ' badge--big' : ''}`, text);
}

function badgesOf(scan) {
  const level = badge(scan.level, LEVELS[scan.level].short);
  return scan.partial ? [badge('partial', 'Partial'), level] : [level];
}

/** A link that the server gave, to a page about a list.  Never one that was scanned. */
function outsideLink({ text, url }) {
  const link = make('a', '', text);
  link.href = url;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  return link;
}

/** What Google's list says, in the words of the server.  Its links lead to Google's own pages and the like. */
function googleNodes(scan) {
  const { google, googleNote } = scan;
  const note = googleNote ? make('p', 'google-note', googleNote) : null;
  if (!google) return note ? [note] : [];
  const label = google.label && google.state !== 'not_checked' ? make('p', 'test-label', google.label) : null;
  if (!isOnGoogle(scan)) return [note, label, make('p', 'quiet google-line', google.text)].filter(Boolean);
  const links = google.links.map(link => make('li', '', outsideLink(link)));
  // The title of an invented answer is its label
  const heading = google.title === google.label ? null : make('h3', '', google.title);
  return [make('div', `google-warning${google.is_test ? ' google-warning--test' : ''}`, label, heading, make('p', 'link-text', google.text),
    links.length ? make('ul', 'google-links', ...links) : null)];
}

/**
 * What our copy of the CERT Polska Warning List says, in a box of its own.  The first result leaves out that
 * nothing was found, so that it can't sound reassuring.
 */
function certNodes(scan, isDetails) {
  const { cert } = scan;
  if (!cert || (!isDetails && !isOnCert(scan) && cert.state !== 'unavailable')) return [];
  const label = cert.label ? make('p', 'test-label', cert.label) : null;
  const note = cert.note ? make('p', 'quiet', cert.note) : null;
  if (!isOnCert(scan)) return [label, make('p', 'quiet cert-line', cert.text), note].filter(Boolean);
  return [make('div', `cert-warning${cert.is_test ? ' cert-warning--test' : ''}`, label, make('h3', '', cert.title), make('p', 'link-text', cert.text), note,
    cert.link ? make('p', 'cert-link', outsideLink(cert.link)) : null,
    cert.small_print ? make('p', 'quiet', cert.small_print) : null)];
}

/**
 * A list shows only the level, so it says there where that comes from.  Google's credit never stands beside
 * something that is not from Google, so with both only the other one is named.
 */
function sourceNode(scan) {
  if (isOnCert(scan)) return make('span', 'row__source', scan.cert.label || 'CERT Polska Warning List');
  return isOnGoogle(scan) ? make('span', 'row__source', scan.google.label || scan.google.links[0].text) : null;
}

/** Where the level comes from, if not from our own check alone: a person at Tabbas, or lists of others. */
function whyNodes(scan, isDetails = false) {
  const lists = [...certNodes(scan, isDetails), ...googleNodes(scan)];
  if (isListed(scan)) lists.unshift(make('h2', 'why', 'Why'));
  if (!scan.correction) return lists;
  const review = make('p', `correction correction--${isKnownPhishing(scan) ? 'phishing' : 'reviewed'}`, scan.correction.text);
  if (isKnownPhishing(scan)) return [review, ...lists];
  return [...lists, review, isListed(scan) ? make('p', '', 'The warning list counts more here than our review.') : null].filter(Boolean);
}

/* ------------------------------------------------------------------
   Problems
   ------------------------------------------------------------------ */

let shownScanId = null;
let wantedScanId = null;     // from a row of the scans page: /check#scan-12
let recentRequest = 0;       // only the answer to the latest request counts

const PROBLEM_TITLES = {
  401: "You're signed out",
  429: 'Too many requests for now',
  503: "This couldn't be finished",
};

function problemText(err) {
  if (!err?.status) return `${PRODUCT_NAME} can't be reached. Check your connection and try again.`;
  return err.message;
}

/** The same, with a way back in for someone who is signed out. */
function problemNodes(err) {
  if (err?.status !== 401) return [problemText(err)];
  const link = make('a', '', 'Sign in');
  const page = window.location.pathname;
  link.href = `/sign-in?next=${encodeURIComponent(page)}`;
  return [link, ' to go on.'];
}

/** Replace whatever was shown, so that an old result is not mistaken for a new one. */
function showProblem(err) {
  byId('verdict-title').textContent = PROBLEM_TITLES[err?.status] || "This couldn't be finished";
  byId('verdict-lead').hidden = true;
  byId('verdict-link').hidden = true;
  byId('verdict-text').replaceChildren(...problemNodes(err));
  byId('summary').hidden = true;
  byId('noticed').hidden = true;
  byId('limits').hidden = true;
  shownScanId = null;
  document.querySelectorAll('.recent__row').forEach(row => row.setAttribute('aria-pressed', 'false'));
}

/* ------------------------------------------------------------------
   Check page
   ------------------------------------------------------------------ */

const KIND_BUTTONS = { url: 'Check link', message: 'Check message', both: 'Check both' };

function currentKind() {
  return document.querySelector('.kinds__option[aria-pressed="true"]').dataset.kind;
}

function initKinds() {
  const options = [...document.querySelectorAll('.kinds__option')];
  options.forEach(option => option.addEventListener('click', () => {
    options.forEach(other => other.setAttribute('aria-pressed', String(other === option)));
    byId('url-group').hidden = option.dataset.kind === 'message';
    byId('message-group').hidden = option.dataset.kind === 'url';
    if (!byId('scan-submit').disabled) byId('scan-submit').textContent = KIND_BUTTONS[option.dataset.kind];
    clearFieldError(byId('url-input'), 'scan-error');
    clearFieldError(byId('message-input'), 'scan-error');
  }));
}

/** Offer message checks only when the server says that their model is loaded. */
async function offerMessageChecks() {
  try {
    const health = await PhishAPI.getHealth();
    if (health?.distilbert_loaded !== true) return;
  } catch {
    return;
  }
  document.querySelectorAll('.kinds__option[disabled]').forEach(option => {
    option.disabled = false;
    option.querySelector('.kinds__soon').remove();
  });
}

function buildPayload(kind) {
  const urlInput = byId('url-input');
  const messageInput = byId('message-input');
  const url = kind === 'message' ? '' : urlInput.value.trim();
  const message = kind === 'url' ? '' : messageInput.value.trim();
  clearFieldError(urlInput, 'scan-error');
  clearFieldError(messageInput, 'scan-error');

  const refuse = (input, text) => { showFieldError(input, 'scan-error', text); return null; };
  if (kind !== 'message') {
    if (!url) return refuse(urlInput, 'Paste a link first.');
    if (new TextEncoder().encode(url).length > 2048) {
      return refuse(urlInput, 'That link is too long. The limit is 2,048 characters, and some letters count as two or more.');
    }
    const link = PhishLink.readLink(url);
    if (link?.isEmail) return refuse(urlInput, 'That looks like an email address. Paste a link instead.');
    if (!link) {
      return refuse(urlInput, "That doesn't look like a link. Paste the whole address, such as https://news.example.");
    }
  }
  if (kind !== 'url') {
    if (!message) return refuse(messageInput, 'Paste the message first.');
    if (message.length > 10000) return refuse(messageInput, 'That message is too long. The limit is 10,000 characters.');
  }
  const payload = {};
  if (url) { payload.url = url; payload.include_features = true; }
  if (message) payload.message = message;
  return payload;
}

/** Put a link that was kept by session.js into the field.  Only the button starts a check. */
let keepTypedLink = null;

function initKeptLink() {
  const input = byId('url-input');
  const note = byId('kept-note');
  const kept = PhishSession.isSignedIn ? PhishSession.readLink() : null;
  if (kept && !input.value) {
    input.value = kept.link;
    note.hidden = false;
    input.setAttribute('aria-describedby', 'kept-note scan-error');
  }
  keepTypedLink = PhishSession.keepWhenLeaving(input);
  input.addEventListener('input', hideKeptNote);
  window.addEventListener('pagehide', dropReplacedLink);
}

function hideKeptNote() {
  byId('kept-note').hidden = true;
  byId('url-input').setAttribute('aria-describedby', 'scan-error');
}

/** Somebody who emptied or changed the field does not want the kept link any more. */
function dropReplacedLink() {
  const kept = PhishSession.readLink();
  if (kept && kept.link !== byId('url-input').value.trim()) PhishSession.forgetLink();
}

/** Draw again at the moment when an answer of Google ends. */
function watchGoogle(name, rows, redraw) {
  window.PhishGoogle?.watch(name, rows, redraw);
}

/** Answers of the server, with the time from which Google's part of them counts. */
const receive = (data, began) => (window.PhishGoogle ? window.PhishGoogle.receive(data, began) : data);

/** `google` comes from google.js and is null while that check is not in use. */
async function submitScan(payload, google = null) {
  const button = byId('scan-submit');
  const typed = [byId('url-input'), byId('message-input')].map(input => [input, input.value]);
  wantedScanId = null;                         // this scan is what the page shows now
  const stopWaiting = startWaiting(button, 'Checking', 'Checking. Please wait.');
  const slowTimer = setTimeout(() => { byId('scan-wait').hidden = false; }, SLOW_SCAN_MS);

  try {
    const began = Date.now();
    const result = receive(await PhishAPI.scan(payload, google && !google.mayAsk ? { 'X-Google-Check': 'no' } : {}), began);
    // The answer does not repeat the link.  The message is not added.
    const shown = { ...result, url_scanned: payload.url || null, has_message: Boolean(payload.message) };
    if (google?.note) shown.google_note = google.note;
    renderResultCard(shown);
    PhishSession.saveResult(shown);
    if (payload.url) PhishSession.forgetLink();
    typed.forEach(([input, value]) => { if (input.value === value) input.value = ''; });
    byId('url-input').placeholder = 'Paste another link';
    byId('message-input').placeholder = 'Paste another message';
    loadRecent();
  } catch (err) {
    // Signed out, or the page is too old: it has to be opened again
    if (err.status === 401 || err.status === 403) keepTypedLink();
    if (err.warning) showWarningOnly(err.warning, payload);
    else showProblem(err);
  } finally {
    clearTimeout(slowTimer);
    byId('scan-wait').hidden = true;
    button.disabled = false;
    stopWaiting(KIND_BUTTONS[currentKind()]);
  }
}

/** Our own check could not run, but a warning list has the link.  There is no score, and nothing was saved. */
function showWarningOnly(warning, payload) {
  const scan = normaliseScan({ ...warning, verdict: 'HIGH_RISK', url_scanned: payload.url || null, has_message: Boolean(payload.message) });
  shownScanId = null;
  showVerdict(scan);
  byId('summary').replaceChildren(...whyNodes(scan), make('p', 'partial', "This result wasn't saved. Try again later for our own check."));
  byId('summary').hidden = false;
  byId('noticed').hidden = true;
  byId('limits').hidden = true;
  document.querySelectorAll('.recent__row').forEach(row => row.setAttribute('aria-pressed', 'false'));
}

function renderResultCard(data) {
  const scan = normaliseScan(data);
  watchGoogle('result', [data], () => {
    if (shownScanId !== scan.id) return;
    renderResultCard(data);
    PhishSession.saveResult(currentOf(data));
  });
  shownScanId = scan.id;
  showVerdict(scan);

  const every = make('a', 'button button--line', 'See every check');
  every.href = '/result';
  const summary = byId('summary');
  summary.replaceChildren(
    ...whyNodes(scan),
    ...(scan.partial ? [make('p', 'partial', partialNotice(scan))] : []),
    ...adviceNodes(scan),
    every,
    ...feedbackBlock(scan),
  );
  summary.hidden = false;
  byId('noticed-list').replaceChildren(...noticesOf(scan).map(text => make('p', '', text)));
  byId('noticed').hidden = false;
  byId('limits').replaceChildren(...limitsOf(scan));
  byId('limits').hidden = !byId('limits').children.length;
}

/** Load the short list. */
async function loadRecent() {
  const request = ++recentRequest;
  const isCurrent = () => request === recentRequest;
  const section = byId('recent');
  const list = byId('recent-list');
  section.hidden = false;
  try {
    const began = Date.now();
    const { scans: answers } = await PhishAPI.getHistory(wantedScanId ? 100 : 5);
    const scans = answers.map(row => receive(row, began));
    if (!isCurrent()) return;
    const chosen = scans.find(scan => scan.id === wantedScanId);
    wantedScanId = null;
    if (chosen) showPastScan(chosen);
    const draw = () => {
      watchGoogle('recent', scans.slice(0, 5), draw);
      list.replaceChildren(...(scans.length
        ? scans.slice(0, 5).map(renderRecentRow)
        : [make('p', 'quiet', 'No scans yet.')]));
    };
    draw();
  } catch (err) {
    if (!isCurrent()) return;
    list.replaceChildren(make('p', 'quiet', "Your scans couldn't be loaded. ", ...problemNodes(err)));
  }
}

function showPastScan(row) {
  renderResultCard(row);
  PhishSession.saveResult(row);
}

function nameOf(scan) {
  if (!scan.url) return `“${shorten(scan.message, 60)}”`;
  return PhishLink.readLink(scan.url)?.site || shorten(scan.url, 60);
}

function renderRecentRow(row) {
  const scan = normaliseScan(row);
  const button = make('button', 'recent__row', make('span', 'recent__name', nameOf(scan), sourceNode(scan)),
    make('span', 'recent__badges', ...badgesOf(scan)));
  button.type = 'button';
  button.setAttribute('aria-pressed', String(scan.id === shownScanId));
  button.addEventListener('click', () => {
    showPastScan(row);
    document.querySelectorAll('.recent__row').forEach(other =>
      other.setAttribute('aria-pressed', String(other === button)));
    byId('verdict').scrollIntoView({ block: 'nearest' });
  });
  return button;
}

function initCheckPage() {
  wantedScanId = Number(/^#scan-(\d+)$/.exec(window.location.hash)?.[1]) || null;
  if (wantedScanId) window.history.replaceState(null, '', window.location.pathname);
  initKinds();
  initKeptLink();
  offerMessageChecks();
  byId('scan-form').addEventListener('submit', async event => {
    event.preventDefault();
    if (byId('scan-submit').disabled) return;    // one scan at a time
    hideKeptNote();
    dropReplacedLink();
    let payload = buildPayload(currentKind());
    if (!payload) return;
    let google = null;
    if (window.PhishGoogle) {
      // Asks a person once.  While it waits, the field can change, so it is read again
      google = await window.PhishGoogle.beforeCheck(Boolean(payload.url));
      if (!google || byId('scan-submit').disabled) return;
      payload = buildPayload(currentKind());
      if (!payload) return;
    }
    submitScan(payload, google);
  });
  loadRecent();
}

/* ------------------------------------------------------------------
   Scans page
   ------------------------------------------------------------------ */

function whenText(iso) {
  const date = new Date(iso);
  if (!iso || Number.isNaN(date.getTime())) return '';
  const now = new Date();
  const minutes = Math.floor((now - date) / 60000);
  if (minutes < 1) return 'Just now';
  if (minutes < 60) return `${minutes} min ago`;
  const startOfDay = day => new Date(day.getFullYear(), day.getMonth(), day.getDate());
  const days = Math.round((startOfDay(now) - startOfDay(date)) / 86400000);
  if (days <= 0) return `${countOf(Math.floor(minutes / 60), 'hour')} ago`;
  if (days === 1) return 'Yesterday';
  const options = { day: 'numeric', month: 'long' };
  if (date.getFullYear() !== now.getFullYear()) options.year = 'numeric';
  return date.toLocaleDateString('en-GB', options);
}

function historyTitle(scans) {
  const isOnlyTest = scan => isListed(scan) && !(isOnCert(scan) && !scan.cert.is_test) && !(isOnGoogle(scan) && !scan.google.is_test);
  const high = scans.filter(scan => scan.level === 'high' && !isOnlyTest(scan)).length;
  if (!scans.length) return "You haven't checked anything yet";
  if (scans.length === 1) return high ? 'Your only scan was high risk' : "Your only scan wasn't high risk";
  if (!high) return `None of your last ${scans.length} scans were high risk`;
  return `${high} of your last ${scans.length} scans ${high === 1 ? 'was' : 'were'} high risk`;
}

function renderHistoryItem(row) {
  const scan = normaliseScan(row);
  const what = make('span', 'row__what link-text',
    ...(scan.url ? PhishLink.linkNodes(scan.url, false) : [`“${shorten(scan.message, 120)}”`]), sourceNode(scan));
  // The row leads to our own page about the scan, never to the scanned link
  const [level, partial] = badgesOf(scan).reverse();
  const item = make('a', 'row', what, partial, make('span', 'row__when', whenText(scan.when)),
    make('span', 'row__badges', level));
  item.href = `/check#scan-${Number(scan.id)}`;
  item.dataset.level = scan.level;
  return item;
}

async function loadHistory() {
  const list = byId('history-list');
  const filters = byId('history-filters');
  const text = byId('history-text');
  const waiting = make('p', 'rows__empty', ...waitingText('Loading'));
  text.hidden = true;
  list.replaceChildren(waiting);
  announceWait('Loading your scans. Please wait.');
  try {
    const began = Date.now();
    const rows = (await PhishAPI.getHistory(100)).scans.map(row => receive(row, began));
    filters.hidden = !rows.length;
    text.hidden = true;

    const show = level => {
      const items = rows.map(renderHistoryItem).filter(item => level === 'all' || item.dataset.level === level);
      const start = make('a', '', 'Check a link');
      start.href = '/check';
      list.replaceChildren(...(items.length ? items : [rows.length
        ? make('p', 'rows__empty', `None of these scans were ${level} risk.`)
        : make('p', 'rows__empty', 'Your scans will appear here. ', start)]));
    };
    filters.querySelectorAll('.pill').forEach(pill => {
      pill.onclick = () => {
        filters.querySelectorAll('.pill').forEach(other =>
          other.setAttribute('aria-pressed', String(other === pill)));
        show(pill.dataset.level);
      };
    });
    const draw = () => {
      watchGoogle('history', rows, draw);
      byId('history-title').textContent = historyTitle(rows.map(normaliseScan));
      show(filters.querySelector('[aria-pressed="true"]').dataset.level);
    };
    draw();
  } catch (err) {
    byId('history-title').textContent = err?.status === 401
      ? PROBLEM_TITLES[401] : "Your scans couldn't be loaded";
    text.replaceChildren(...problemNodes(err));
    text.hidden = false;
    filters.hidden = true;
    list.replaceChildren();
  } finally {
    waiting.remove();
    announceWait('');
  }
}

/* ------------------------------------------------------------------
   Result page
   ------------------------------------------------------------------ */

const yesNo = value => (value ? 'Yes' : 'No');
const FEATURE_LABELS = {
  url_length: ['Characters in the link'],
  domain_length: ['Characters in the host name'],
  has_ip_address: ['A number instead of a name', yesNo],
  has_https: ['Uses https', yesNo],
  has_http: ['Uses http', yesNo],
  num_dots: ['Dots'],
  num_hyphens: ['Hyphens'],
  num_underscores: ['Underscores'],
  num_slashes: ['Slashes'],
  num_special_chars: ['Characters such as @, %, =, ? and &'],
  num_digits: ['Digits'],
  num_subdomains: ['Names in front of the real site'],
  has_suspicious_keywords: ['Has words that fake pages often use, even inside other words', yesNo],
  suspicious_keyword_count: ['Number of such words'],
  has_url_shortener: ['Shortened link', yesNo],
  url_entropy: ['How random the characters look', value => Number(value).toFixed(2)],
  has_at_symbol: ['Has an @', yesNo],
  has_double_slash: ['Has an extra double slash', yesNo],
  domain_has_digits: ['Digits in the name of the real site', yesNo],
  path_length: ['Characters after the host name'],
  query_length: ['Characters after a question mark'],
  has_port: ['Uses an unusual port', yesNo],
  has_free_hosting: ['On a free hosting service', yesNo],
};

function checkList(rows) {
  const list = make('dl', 'checks');
  rows.forEach(([name, value]) => list.append(make('div', '', make('dt', '', name), make('dd', '', String(value)))));
  return list;
}

function panel(title, ...children) {
  return make('section', '', make('h2', '', title), ...children);
}

/** One line for each check: its score, or why there is none. */
function scoreRows(scan) {
  const line = (name, score, wanted) => {
    if (score !== null) return [name, scoreText(score)];
    if (scan.failed.includes(wanted)) return [name, "Couldn't be finished"];
    return null;
  };
  return [
    line('Link check', scan.urlScore, 'url'),
    scan.rulesUsed && scan.modelScore !== null ? ['Link model alone', scoreText(scan.modelScore)] : null,
    line('Message check', scan.messageScore, 'message'),
    typeof scan.checks.message_links?.score === 'number'
      ? ['Riskiest link in the message', scoreText(scan.checks.message_links.score)] : null,
    scan.similarity ? ['Likeness to confirmed phishing', scoreText(scan.similarity)] : null,
    [scan.correction || isListed(scan) ? 'Overall, our own score' : 'Overall', scoreText(scan.score)],
    scan.linkModel && (scan.urlScore !== null || scan.links?.checked) ? ['Link model used', `Version ${scan.linkModel}`] : null,
    scan.linkRules && (scan.urlScore !== null || scan.links?.checked) ? ['Link rules used', `Version ${scan.linkRules}`] : null,
  ].filter(Boolean);
}

const CHECK_TITLES = {
  url: 'The link you entered',
  message: 'Wording of the message',
  message_links: 'Links in the message',
  link_text: 'Links that say one site and open another',
  claimed_company: 'Company named in the message',
  run_request: 'Job messages that ask you to run something',
  community_reports: 'Confirmed phishing messages',
  attack_stories: 'Known attack stories',
};

/** What a check came to.  Without a result it must not look like a good one. */
function outcomeOf(check) {
  if (check.status === 'failed') return "Couldn't be finished";
  if (check.status !== 'completed') return 'Not checked';
  return VERDICT_LEVELS[check.verdict] ? LEVELS[VERDICT_LEVELS[check.verdict]].name : 'Nothing noticed';
}

function checkPanel(scan) {
  const rows = Object.entries(CHECK_TITLES).filter(([name]) => scan.checks[name]).map(([name, title]) => {
    const check = scan.checks[name];
    return make('li', '', make('div', 'outcome', make('strong', '', title), make('span', '', outcomeOf(check))),
      ...(check.reasons || []).map(text => make('p', 'quiet', text)));
  });
  const section = panel('Which checks ran', make('ul', 'outcomes', ...rows),
    scan.correction ? make('p', 'quiet', 'These are our own checks, without the review by a person.') : null);
  section.className = 'wide';
  return section;
}

/** The links of the message as text, each with its result. */
const LINKS_SHOWN = 20;

function linksPanel(scan) {
  const riskiestFirst = [...scan.links.links].sort((a, b) => (b.score ?? 2) - (a.score ?? 2));
  const items = riskiestFirst.slice(0, LINKS_SHOWN).map(link => {
    const words = (link.text || '').replace(/\p{C}/gu, '').trim();
    return make('li', '', make('span', 'link-text', ...PhishLink.linkNodes(link.url)),
      words ? make('p', 'quiet', `Shown as “${shorten(words, 120)}”`) : null,
      link.destination_hidden === true ? make('p', 'quiet', "We can't tell where this link goes.") : null,
      make('p', 'quiet', typeof link.score === 'number' ? `${outcomeOf(link)}, ${scoreText(link.score)}` : outcomeOf(link)));
  });
  const { checked, found } = scan.links;
  const hidden = found - items.length;
  const section = panel('Links in the message', make('p', '', `We checked ${checked} of ${countOf(found, 'link')}.`),
    make('ul', 'outcomes', ...items),
    hidden > 0 ? make('p', 'quiet', `${countOf(hidden, 'more link')} not shown here. Links we couldn't check and those with the highest scores come first.`) : null,
    make('p', 'quiet', "We only read the addresses. We didn't open them or look up their sites."));
  section.className = 'wide';
  return section;
}

const NOT_CHECKED = "Couldn't be checked";
/* A lookup without an answer.  It must not look like a finding, good or bad. */
const NO_RECORD = { failed: NOT_CHECKED, not_run: 'Not looked up, because the name is private' };

function recordRows(scan) {
  const { whois, dns } = scan;
  const known = (value, text) => (value >= 0 ? text : 'Not known');
  const found = value => (value === null ? NOT_CHECKED : value ? 'Found' : 'Not found');
  const rows = [];
  if (whois && NO_RECORD[whois.status]) {
    rows.push(['Registration', NO_RECORD[whois.status]]);
  } else if (whois) {
    rows.push(['Registered', known(whois.domain_age_days, `${countOf(whois.domain_age_days, 'day')} ago`)]);
    rows.push(['Registration ends', known(whois.days_until_expiry,
      whois.days_until_expiry ? `In ${countOf(whois.days_until_expiry, 'day')}` : 'Today or already ended')]);
    rows.push(['Registered through', whois.registrar || 'Not known']);
  }
  if (dns && NO_RECORD[dns.status]) {
    rows.push(['Internet address and mail', NO_RECORD[dns.status]]);
  } else if (dns) {
    rows.push(['Internet address', dns.ip_address || found(dns.has_a_record)]);
    rows.push(['Country of that address', dns.ip_country_code || 'Not known']);
    rows.push(['Mail servers', found(dns.has_mx_record)]);
    rows.push(['Name servers', found(dns.has_ns_record)]);
  }
  return rows;
}

function renderResultPage(scan) {
  showVerdict(scan);

  const summary = make('section', 'summary',
    ...whyNodes(scan, true),
    ...(scan.partial ? [make('p', 'partial', partialNotice(scan))] : []),
    ...adviceNodes(scan),
    ...feedbackBlock(scan));
  summary.setAttribute('aria-label', 'Result');

  const panels = [summary, panel('Scores', checkList(scoreRows(scan)),
    make('p', 'quiet', 'Below 0.40 is low risk, 0.40 to 0.70 is medium risk and above 0.70 is high risk.'),
    scan.correction ? make('p', 'quiet', 'These are our own scores. A person reviewed this, and that decides the level at the top.') : null,
    isListed(scan) && !scan.correction ? make('p', 'quiet', 'These are our own scores. The warning list decides the risk label at the top.') : null)];
  panels.push(panel('What we noticed', ...noticesOf(scan).map(text => make('p', '', text)),
    scan.url ? make('p', 'quiet', SIGNS_NOTE) : null));

  if (limitsOf(scan).length) panels.push(make('section', '', ...limitsOf(scan)));
  if (Object.keys(scan.checks).length) panels.push(checkPanel(scan));

  if (scan.links) {
    if (scan.links.found) panels.push(linksPanel(scan));
  } else if (scan.foundLinks.length) {
    const items = scan.foundLinks.map(link => make('li', 'link-text', ...PhishLink.linkNodes(link)));
    panels.push(panel('Links in the message', make('ul', '', ...items),
      make('p', 'quiet', "These links weren't checked. Check each one on its own.")));
  }
  const records = recordRows(scan);
  if (records.length) {
    panels.push(panel('Public records about the site', checkList(records),
      make('p', 'quiet', "These don't change the score. If something couldn't be checked, that says nothing about the site.")));
  }
  if (scan.features) {
    const rows = Object.entries(FEATURE_LABELS).filter(([name]) => name in scan.features)
      .map(([name, [label, format = String]]) => [label, format(scan.features[name])]);
    const details = panel('What we measured in the address', checkList(rows),
      make('p', 'quiet', 'A link without http:// or https:// is measured here as http://. The link model works with its own version of these numbers, so they can differ from the ones behind the score.'));
    details.className = 'wide';
    panels.push(details);
  }
  if (!scan.isNew) {
    if (scan.hasMessage && scan.score > Math.max(scan.urlScore ?? 0, scan.messageScore ?? 0)) {
      panels.push(make('p', 'quiet wide', 'The overall score also counts links or warnings we found in the message. We keep the score, but not which ones they were.'));
    }
    panels.push(make('p', 'quiet wide', 'This is a saved scan. We keep its scores and read its address again. We do not keep the public records, the measurements, the answer of each check or which link model gave the score.'));
  }
  byId('result-content').replaceChildren(...panels);
}

function initResultPage() {
  const saved = PhishSession.readResult();
  const scan = typeof saved?.combined_score === 'number' ? normaliseScan(saved) : null;
  if (!scan) {
    byId('verdict-title').textContent = 'No result to show yet';
    const start = make('a', '', 'Check a link');
    start.href = '/check';
    byId('verdict-text').replaceChildren('A result stays only in the tab where you made it. ', start);
    return;
  }
  renderResultPage(scan);
  watchGoogle('result', [saved], initResultPage);
  PhishSession.saveResult(currentOf(saved));      // nothing that has ended stays in the browser
}

/* ------------------------------------------------------------------ */

const PAGES = {
  check: initCheckPage,
  history: loadHistory,
  result: initResultPage,
};

PAGES[document.body.dataset.page]?.();
