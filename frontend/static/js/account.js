/**
 * account.js — sign-up, sign-in and account pages
 * -----------------------------------------------
 * The forms are ordinary HTML forms and the server answers them.  This adds what a
 * page cannot do alone: reading the code from an email link, marking our own address,
 * copying a new token and stopping a second click.
 */
'use strict';

/* Our own address, with the real site marked as in every link that we show */
function initOwnAddress() {
  const line = document.getElementById('own-address');
  if (!line) return;
  line.replaceChildren(...PhishLink.linkNodes(line.dataset.address || window.location.origin));
}

/** The code behind the # of the address, or ''.  Every real one has 43 characters; #main is the skip link. */
function codeInAddress() {
  const code = window.location.hash.slice(1);
  return /^[\w-]{20,}$/.test(code) ? code : '';
}

/**
 * The code stands behind the # of an email link, so browsers do not send it when they open
 * the link.  It moves into the form and out of the address.  Only the button sends it.
 */
function initCode() {
  const form = document.querySelector('[data-needs-code]');
  if (!form) return;
  const input = form.elements.code;
  const read = () => {
    const code = codeInAddress();
    if (code) {
      input.value = code;
      window.history.replaceState(null, '', window.location.pathname);
    }
    document.getElementById('code-missing').hidden = Boolean(input.value);
    form.querySelector('[type="submit"]').disabled = !input.value;
  };
  read();
  window.addEventListener('hashchange', read);     // another link, opened in the same tab
}

/** The same for an invitation, which people can also type or paste. */
function initInvitation() {
  const input = document.getElementById('invitation');
  if (!input) return;
  const read = () => {
    const code = codeInAddress();
    if (!code) return;
    input.value = code;
    window.history.replaceState(null, '', window.location.pathname);
  };
  read();
  window.addEventListener('hashchange', read);
}

/** One click, one request.  Fields stay as they are, so nothing is left out of the form. */
function initForms() {
  document.querySelectorAll('form[method="post"]').forEach(form => {
    let isSent = false;
    form.addEventListener('submit', event => {
      if (isSent) {
        event.preventDefault();
        return;
      }
      isSent = true;
      if ('signOut' in form.dataset) PhishSession.signOut();
      form.querySelector('[type="submit"]').disabled = true;
    });
  });
}

function initNewToken() {
  const button = document.getElementById('copy-token');
  if (!button) return;
  const input = document.getElementById('new-token-value');
  const status = document.getElementById('copy-status');
  button.hidden = false;
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(input.value);
      status.textContent = 'Copied.';
    } catch {
      input.select();
      status.textContent = 'Copying did not work. The token is selected, so you can copy it yourself.';
    }
  });
}

/** Take people to what needs them: the first mistake, or the new token. */
function initFocus() {
  const target = document.querySelector('.field[aria-invalid="true"]')
    || document.getElementById('form-error') || document.getElementById('new-token');
  target?.focus();
}

initOwnAddress();
initCode();
initInvitation();
initForms();
initNewToken();
initFocus();
