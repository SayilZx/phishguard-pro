/**
 * link.js — finds the real site in a link
 * ---------------------------------------
 * Runs in the browser only and makes no network request.  The browser's own URL
 * parser finds the host; the Public Suffix List (vendor/tldts-icann) finds the
 * registered domain.  backend/url_extractor uses the same rules, and
 * tests/test_link_reader.py compares the two.
 *
 * Everything taken from a link is only ever added to the page as text.
 */
'use strict';

/* Same lists as in backend/url_extractor/feature_extractor.py */
const LINK_KEYWORDS = [
  'login', 'verify', 'secure', 'bank', 'update', 'confirm', 'account', 'password',
  'signin', 'webscr', 'ebayisapi', 'click', 'free', 'lucky', 'service', 'access',
];
const LINK_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'short.link', 'buff.ly', 'rebrand.ly',
  'is.gd', 'clck.ru', 'shorte.st', 'adf.ly', 'bc.vc', 'cutt.ly', 'shorturl.at',
];
const LINK_FREE_HOSTS = [
  'wordpress.com', 'blogspot.com', 'blogger.com', 'weebly.com', 'wixsite.com', 'wix.com',
  'squarespace.com', 'webflow.io', 'github.io', 'gitlab.io', 'netlify.app', 'vercel.app',
  'pages.dev', 'firebaseapp.com', 'web.app', 'glitch.me', 'replit.dev', '000webhostapp.com',
  'byethost.com', 'freehosting.com', 'freehostia.com', '000webhost.com', 'infinityfree.net',
  'epizy.com', 'atspace.com', 'biz.nf', 'co.nf', 'esy.es', 'hol.es',
];

/* Long parts are cut, so that they cannot push the real site out of sight */
const LINK_PART_LIMIT = 44;

function _shorten(text) {
  return text.length > LINK_PART_LIMIT ? `${text.slice(0, LINK_PART_LIMIT - 1)}…` : text;
}

/** Host of the link as the browser sees it, or null if it is not a link. */
function _parseLink(raw) {
  // Browsers drop tabs and line breaks wherever they appear in a link
  let text = String(raw ?? '').replace(/[\t\r\n]/g, '').trim();
  if (/^[0-9a-f:.]+$/i.test(text) && text.split(':').length > 2) text = `[${text}]`;

  if (/^mailto:/i.test(text)) return null;
  const typed = /^(https?|ftp):[/\\]*/i.exec(text);
  const scheme = typed ? typed[1].toLowerCase() : 'http';
  const rest = typed ? text.slice(typed[0].length) : text.replace(/^[/\\]+/, '');
  try {
    const url = new URL(`${scheme}://${rest}`);
    return { url, rest, scheme: typed ? `${scheme}://` : '' };
  } catch {
    return null;
  }
}

/** True when the text holds something that reads as a site name, such as bank.com. */
function _namesSite(text) {
  return text.split(/[^\p{L}\p{N}.-]+/u).some(word =>
    /[^.]\.example$/i.test(word) || (tldts.parse(word).isIcann && Boolean(tldts.getDomain(word))));
}

/**
 * Split a link into the parts shown on the page, or return null.
 * `site` is the registered domain or the IP address.
 */
function readLink(raw) {
  const parsed = _parseLink(raw);
  if (!parsed) return null;
  const { url, rest, scheme } = parsed;

  const isIPv6 = url.hostname.startsWith('[');
  const host = isIPv6 ? url.hostname.slice(1, -1) : url.hostname.replace(/\.+$/, '');
  const isIp = isIPv6 || /^\d+(\.\d+){3}$/.test(host);
  // Browsers let a few stray characters through, such as a copied quotation mark
  if (!isIp && !/^[\w-]+(\.[\w-]+)+$/.test(host)) return null;

  const options = { extractHostname: false, validateHostname: false, detectIp: false };
  const site = isIp ? host : (tldts.getDomain(host, options) || host);

  // The browser ignores everything before the last @ in front of the first slash
  const authority = rest.split(/[/\\?#]/, 1)[0];
  const ignored = authority.slice(0, authority.lastIndexOf('@') + 1).replace(/\p{C}/gu, '');
  const bait = ignored.length > 1 ? `${_shorten(ignored.slice(0, -1))}@` : '';

  const port = url.port ? `:${url.port}` : '';
  const path = url.pathname + url.search + url.hash;
  return {
    scheme,
    bait,
    sub: isIPv6 ? '[' : _shorten(host.slice(0, host.length - site.length)),
    site,
    path: (isIPv6 ? ']' : '') + port + (path === '/' ? '' : _shorten(path)),
    host,
    port,
    isIp,
    isHttps: scheme === 'https://',
    baitIsName: _namesSite(ignored),
    isEmail: !scheme && Boolean(bait) && !ignored.includes(':') && rest === authority,
    isInternational: /(^|\.)xn--/.test(host),
  };
}

/** One or two plain sentences about where the link goes. */
function explainLink(link) {
  let text;
  if (link.isEmail) {
    text = `This looks like an email address at ${link.site}, not a link.`;
  } else if (link.bait) {
    text = `${link.baitIsName ? 'The name before the @ is bait.' : 'Browsers ignore everything before the @.'} `
      + `This link really goes to ${link.site}.`;
  } else if (link.isIp) {
    text = `This link goes to a number, ${link.site}, instead of a named site. Ordinary websites rarely do that.`;
  } else if (link.sub && link.sub !== 'www.' && LINK_FREE_HOSTS.includes(link.site)) {
    text = `The real site is ${link.site}, where anyone can put up a page. The words in front were picked by whoever made it.`;
  } else if (link.sub && link.sub !== 'www.') {
    text = `The real site is ${link.site}. Whoever owns it can put any words they like in front.`;
  } else {
    text = `This link goes to ${link.site}. Is that the site you expected?`;
  }
  if (link.isInternational) {
    text += ' The name has letters from outside the basic alphabet, so we show its web form, with xn--.';
  }
  return text;
}

function _listWords(words) {
  return words.length < 2 ? words.join('') : `${words.slice(0, -1).join(', ')} and ${words.at(-1)}`;
}

/**
 * Things in the address that people should know about.
 * `signs` is the server's list for a new scan.  It covers more than the facts found
 * here, so it takes their place.  A saved scan has none.
 */
function noticeInLink(raw, signs = null) {
  const link = readLink(raw);
  if (!link) return signs || [];
  const notes = [...(signs || _factsInLink(link))];
  // Whole words only, so not the "bank" in Burbank
  const found = String(raw).toLowerCase().match(/[a-z]+/g) || [];
  const words = [...new Set(found)].filter(word => LINK_KEYWORDS.includes(word));

  if (words.length) {
    notes.push(`It uses the word${words.length > 1 ? 's' : ''} ${_listWords(words)}. Fake sign-in pages often do.`);
  }
  if (link.scheme === 'http://') notes.push("It uses http, so what you type there isn't protected on the way.");
  if (link.bait && !notes.length) notes.push('It has an @. Browsers ignore everything in front of that.');
  if (link.isHttps && notes.length) notes.push("HTTPS is on, but that doesn't make a site safe.");
  return notes;
}

function _factsInLink(link) {
  const facts = [];
  if (link.isIp) facts.push('The address is a number instead of a name.');
  if (LINK_SHORTENERS.includes(link.host.replace(/^www\./, ''))) {
    facts.push('It is a shortened link, so the address where you end up is hidden.');
  }
  if (LINK_FREE_HOSTS.includes(link.site)) facts.push(`Anyone can put up a page on ${link.site}.`);
  if (link.port) facts.push(`It uses port ${link.port.slice(1)}, which ordinary websites rarely do.`);
  if (link.isInternational) facts.push('The name has letters from outside the basic alphabet. Some look like ordinary letters.');
  return facts;
}

function _part(tag, className, text) {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}

/** The link as text, with the real site marked.  Never a clickable link. */
function linkNodes(raw, withScheme = true) {
  const link = readLink(raw);
  if (!link) return [_part('span', 'link-dim', String(raw ?? '').replace(/\p{C}/gu, '').slice(0, 200))];
  return [
    ['span', 'link-dim', withScheme && link.scheme], ['span', 'link-dim link-bait', link.bait],
    ['span', 'link-dim', link.sub], ['strong', 'link-site', link.site],
    ['span', 'link-dim', link.path],
  ].filter(([, , text]) => text).map(part => _part(...part));
}

window.PhishLink = { readLink, explainLink, noticeInLink, linkNodes };
