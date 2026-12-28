/**
 * landing.js — the landing page
 * -----------------------------
 * The link reader and the animations.  Nothing here uses the network.  A typed link stays in
 * this tab if its owner goes on to sign in, sign up or check, see session.js.
 */
'use strict';

const stillVersion = window.matchMedia('(prefers-reduced-motion: reduce)');

/* The link reader */

function initReader() {
  const input = document.getElementById('reader-input');
  const area = document.getElementById('reading');
  const linkLine = document.getElementById('reading-link');
  const text = document.getElementById('reading-text');
  const samples = [...document.querySelectorAll('[data-link]')];

  function show(raw) {
    const link = PhishLink.readLink(raw);
    linkLine.hidden = !link;
    linkLine.replaceChildren(...(link ? PhishLink.linkNodes(raw) : []));
    text.textContent = link
      ? PhishLink.explainLink(link)
      : "That doesn't look like a link. Paste the whole address, such as https://news.example.";
    text.classList.toggle('is-problem', !link);
    samples.forEach(button => button.setAttribute('aria-pressed', String(button.dataset.link === raw)));
    area.classList.remove('sweep');
    void area.offsetWidth;                 // lets the same animation start again
    area.classList.add('sweep');
  }

  document.getElementById('reader-form').addEventListener('submit', event => {
    event.preventDefault();
    show(input.value);
  });
  samples.forEach(button => button.addEventListener('click', () => {
    input.value = button.dataset.link;
    show(input.value);
  }));
  PhishSession.keepWhenLeaving(input, {
    paths: ['/sign-in', '/sign-up', '/check', '/history', '/account'],
    ours: [input.defaultValue, ...samples.map(button => button.dataset.link)],
  });
}

/* The passing message cards */

const DECK_STEPS = [1300, 1000, 2600, 520];   // arrive, read, show the result, leave

function initDeck() {
  const cards = [...document.querySelectorAll('#deck .card')];
  const button = document.getElementById('deck-pause');
  let front = 0, step = 2, paused = false, timer = null;

  function draw() {
    cards.forEach((card, index) => {
      const place = (index - front + cards.length) % cards.length;
      const done = place === 0 && step > 1;
      card.dataset.place = String(place);
      card.classList.toggle('is-read', place === 0 && step > 0);
      card.classList.toggle('is-done', done);
      card.classList.toggle('is-leaving', place === 0 && step === 3);
      card.querySelector('.card__result').textContent = done ? card.dataset.result : 'Reading the address';
    });
  }

  function advance() {
    if (step < 3) step += 1;
    else { step = 0; front = (front + 1) % cards.length; }
    draw();
    run();
  }

  /** Start or stop the timer, whichever fits the present state. */
  function run() {
    clearTimeout(timer);
    timer = null;
    const still = stillVersion.matches;
    button.hidden = still;
    button.textContent = paused ? 'Play the examples' : 'Pause the examples';
    if (still) { step = 2; draw(); }
    else if (!paused && !document.hidden) timer = setTimeout(advance, DECK_STEPS[step]);
  }

  button.addEventListener('click', () => { paused = !paused; run(); });
  document.addEventListener('visibilitychange', run);
  stillVersion.addEventListener('change', run);
  run();
}

/* The highlights and dots that start when they come into view */

function initScrollEffects() {
  if (stillVersion.matches || !('IntersectionObserver' in window)) return;
  document.querySelectorAll('.dots').forEach(group => {
    group.querySelectorAll('.on').forEach((dot, index) => { dot.style.animationDelay = `${index * 14}ms`; });
  });
  const effects = new Map([[document.getElementById('tricks'), 'sweep'], [document.getElementById('limits'), 'fill']]);
  const observer = new IntersectionObserver(entries => entries.forEach(entry => {
    if (!entry.isIntersecting) return;
    entry.target.classList.add(effects.get(entry.target));
    observer.unobserve(entry.target);
  }), { threshold: 0.3 });
  effects.forEach((name, section) => observer.observe(section));
}

initReader();
initDeck();
initScrollEffects();
