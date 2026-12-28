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

/* Same list as in backend/url_extractor/feature_extractor.py */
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

const _sitePart = text => text.split(/[/?#]/, 1)[0];

/** Without characters that nobody can see. */
const _seen = text => text.replace(/[\p{Cf}\p{Cc}\ufe00-\ufe0f\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0]/gu, '');

/** Without codes, also if they were coded again, and with wide characters as plain ones. */
function _decoded(text) {
  for (let round = 0; round < 6; round += 1) {
    const plain = text.replace(/%(?:25)+(?=[0-9a-f]{2})/gi, '%').replace(/(?:%[0-9a-f]{2})+/gi, codes => {
      try { return decodeURIComponent(codes); } catch { return codes; }
    });
    if (plain === text) break;
    text = plain;
  }
  return _seen(text).normalize('NFKC');
}

/** True if there are characters before the first @, but none that anybody can see. */
function _startsUnseen(site) {
  let text = site;
  for (let round = 0; round < 6 && text.includes('%'); round += 1) {
    text = text.replace(/%25/g, '%').replace(/(?:%[0-9a-f]{2})+/gi, codes => {
      try { return decodeURIComponent(codes); } catch { return codes; }
    });
  }
  const [before, ...behind] = text.normalize('NFKC').split('@');
  return behind.length > 0 && before !== '' && _seen(before) === '';
}

/** Host in front of a port, or '' if a site name with a dot or an IP address is not there. */
function _dottedHost(written) {
  try {
    const host = new URL(`http://${written}`).hostname;
    return /^[\w-]+(\.[\w-]+)+\.?$|^\[/.test(host) ? host.replace(/\.$/, '') : '';
  } catch {
    return '';
  }
}

/**
 * A disguised @ in the site part: %40, a look-alike, or an @ behind a backslash.  The same
 * rules as in backend/link_rules/before_at.py.  Returns what is before and behind it, or null.
 */
function _findHiddenAt(rest) {
  const site = _sitePart(rest);
  const isUnseen = _startsUnseen(site);
  let text = _decoded(site), after = rest.slice(site.length);
  const first = text.indexOf('@');
  if (first < 0) return null;
  const end = text.slice(first).search(/[/?#]/);
  if (end >= 0) [text, after] = [text.slice(0, first + end), text.slice(first + end) + after];
  let tries = 0;
  for (let at = text.lastIndexOf('@'); (at > 0 || (at === 0 && isUnseen)) && tries < 20; at = at ? text.lastIndexOf('@', at - 1) : -1, tries += 1) {
    const written = text.slice(at + 1).split('\\', 1)[0].trim();
    if (_dottedHost(written)) {
      return { before: text.slice(0, at), written, host: _dottedHost(written), path: text.slice(at + 1).trimStart().slice(written.length) + after };
    }
  }
  return null;
}

/** Host of the link as the browser sees it, or null if it is not a link. */
function _parseLink(raw) {
  // Browsers drop tabs and line breaks wherever they appear in a link
  let text = String(raw ?? '').replace(/[\t\r\n]/g, '').trim();
  // Nobody sees such a character in front, and it would hide the @ behind it
  const seen = text.replace(/^\p{Cf}+(?![@\uff20\ufe6b%])/u, '');
  if (/^(?:(?:https?|ftp):[/\\]*)?[^/?#]*(?:[@\uff20\ufe6b]|%(?:25)*40)/i.test(seen)) text = seen;
  const wide = text.slice(0, 12).normalize('NFKC');       // wide letters or a wide colon in https://
  const start = /^(?:https?|ftp):[/\\]*/i.exec(wide);
  if (wide.length === text.slice(0, 12).length && start && /[@\uff20\ufe6b%]/.test(text)) {
    text = start[0] + text.slice(start[0].length);
  }
  if (/^[0-9a-f:.]+$/i.test(text) && text.split(':').length > 2) text = `[${text}]`;

  if (/^mailto:/i.test(text)) return null;
  const typed = /^(https?|ftp):[/\\]*/i.exec(text);
  const scheme = typed ? typed[1].toLowerCase() : 'http';
  const rest = typed ? text.slice(typed[0].length) : text.replace(/^[/\\]+/, '');
  const read = { rest, scheme: typed ? `${scheme}://` : '', hidden: null };
  try {
    read.url = new URL(`${scheme}://${rest}`);
    if (_sitePart(rest).includes('\\')) read.hidden = _findHiddenAt(rest);
    // The same @, with a backslash somewhere behind it, hides nothing
    const before = _sitePart(rest).split('\\', 1)[0].split('@').slice(0, -1).join('@');
    if (before && read.hidden?.before === _decoded(before)) read.hidden = null;
    return read;
  } catch {
    // A browser refuses paypal.com%40example.net.  Other programs may go to example.net
    if (!typed && /^(?:https?|ftp):[/\\]{2}/i.test(_decoded(_sitePart(rest)))) {
      const inner = _parseLink(_decoded(_sitePart(rest)) + rest.slice(_sitePart(rest).length));
      const at = inner && _findHiddenAt(inner.rest);
      return at ? { ...inner, hidden: at, isCoded: true } : null;
    }
    read.hidden = _findHiddenAt(rest);
    if (!read.hidden) return null;
    read.isCoded = true;
  }
  try {
    read.url = new URL(`${scheme}://${read.hidden.written}${read.hidden.path}`);
    return read;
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
  const { url, rest, scheme, hidden, isCoded = false } = parsed;

  const isIPv6 = url.hostname.startsWith('[');
  const host = isIPv6 ? url.hostname.slice(1, -1) : url.hostname.replace(/\.+$/, '');
  const isIp = isIPv6 || /^\d+(\.\d+){3}$/.test(host);
  // Browsers let a few stray characters through, such as a copied quotation mark
  if (!isIp && !/^[\w-]+(\.[\w-]+)+$/.test(host)) return null;

  const options = { extractHostname: false, validateHostname: false, detectIp: false };
  const site = isIp ? host : (tldts.getDomain(host, options) || host);

  // The browser ignores everything before the last @ in front of the first slash
  const authority = rest.split(/[/\\?#]/, 1)[0];
  const written = isCoded ? `${hidden.before}@` : authority.slice(0, authority.lastIndexOf('@') + 1);
  const ignored = _seen(written.replace(/\p{C}/gu, ''));
  const isUnseen = !hidden?.before && _startsUnseen(authority);
  const baitIsName = _namesSite(_decoded(ignored));
  const bait = isUnseen ? '(invisible)@' : ignored.length > 1 ? `${_shorten(ignored.slice(0, -1))}@` : '';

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
    baitIsName,
    isEmail: !scheme && Boolean(bait) && !ignored.includes(':') && rest === authority && !baitIsName,
    isCoded,
    // Where programs go that do not take a backslash for a slash
    otherSite: hidden && !isCoded ? hidden.host.replace(/^\[|\]$/g, '') : '',
    isInternational: /(^|\.)xn--/.test(host),
  };
}

/** One or two plain sentences about where the link goes. */
function explainLink(link) {
  let text;
  if (link.isEmail) {
    text = `This looks like an email address at ${link.site}, not a link.`;
  } else if (link.otherSite) {
    // This sentence and the next two are those of before_at.py
    text = `There is a backslash and an @ in the site address. Browsers open ${link.host}, but other programs `
      + `may ignore everything before the @ and open ${link.otherSite}.`;
  } else if (link.isCoded) {
    text = 'The @ in the site address is disguised as a code or a similar character. Programs that read it '
      + `as an @ ignore everything before it and go to ${link.host}.`;
  } else if (link.bait) {
    text = `Everything before the @ is ignored. It is not the site: this link really goes to ${link.host}.`;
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

window.PhishLink = { readLink, explainLink, linkNodes };
