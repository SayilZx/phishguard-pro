/**
 * feedback.js — "Was this right?" under a result
 * -----------------------------------------------
 * Loaded before main.js, whose helpers it uses.  What would be shared comes from the server
 * (shares), so that the page shows exactly what the server would keep.  It is only ever text.
 */
'use strict';

const ANSWERS = [['phishing', "It's phishing"], ['genuine', "It's genuine"], ['unsure', "I'm not sure"]];

/** Answers sent from this page.  They are newer than what a list or the tab still holds. */
const sentAnswers = new Map();

const answerOf = scan => sentAnswers.get(scan.id) || scan.answer;

/** One round or square box with its words.  The words are part of the target. */
function choice(type, name, value, text) {
  const input = make('input');
  input.type = type;
  input.name = name;
  input.value = value;
  return make('label', 'choice', input, make('span', '', text));
}

/** What sending this answer means, in plain words.  `link` is null if nothing can be shared. */
function sharingNodes(value, link) {
  if (value === 'unsure') {
    return [make('p', '', 'Nothing is shared. We only keep this answer with your own scan.')];
  }
  if (!link) {
    return [make('p', '', 'This scan has no link that we can share. We only keep your answer with your own scan.')];
  }
  return [make('p', '', 'This is what you share, and nothing else:'),
    make('p', 'link-text feedback__link', make('span', '', link)),
    make('p', '', `The people who run ${PRODUCT_NAME} will see this site and path. Their list doesn't say who sent it.`)];
}

function feedbackBlock(scan) {
  if (!scan.id) return [];
  if (!scan.shares) {
    return [make('p', 'quiet', 'To tell us if this was right, open the scan again from the list of your scans.')];
  }
  const form = make('form', 'feedback');
  const options = ANSWERS.map(([value, text]) => choice('radio', 'answer', value, text));
  const legend = make('legend', '', 'Was this right?');
  const answers = make('fieldset', 'feedback__answers', legend, ...options);
  const sharing = make('div', 'feedback__sharing');
  const consent = choice('checkbox', 'may_improve', 'yes',
    `${PRODUCT_NAME} may use this site and path to improve its checks.`);
  const consentNote = make('p', 'quiet', 'You can leave this empty. Then your report is only for review.');
  const box = consent.firstChild;
  const button = make('button', 'button button--dark', 'Send answer');
  const status = make('p', 'feedback__status');
  const problem = make('p', 'form-error');

  form.id = 'feedback-form';
  form.noValidate = true;
  sharing.id = 'feedback-sharing';
  sharing.setAttribute('aria-live', 'polite');
  button.id = 'feedback-send';
  button.type = 'submit';
  button.setAttribute('aria-describedby', sharing.id);
  status.setAttribute('role', 'status');
  problem.setAttribute('role', 'alert');

  const chosen = () => form.elements.answer.value;
  const label = () => (answerOf(scan).value ? 'Change answer' : 'Send answer');

  function showChoice() {
    const value = chosen();
    const link = value && value !== 'unsure' ? scan.shares[value] : null;
    sharing.replaceChildren(...(value ? sharingNodes(value, link) : []));
    consent.hidden = consentNote.hidden = !link;
    const saved = answerOf(scan);
    // Agreeing to one answer is not agreeing to another
    box.checked = Boolean(link) && saved.value === value && saved.mayImprove;
  }

  function showSaved() {
    const saved = answerOf(scan);
    if (saved.value) {
      form.elements.answer.value = saved.value;
      status.textContent = `Your answer: ${ANSWERS.find(([value]) => value === saved.value)[1]}. You can change it.`;
    }
    showChoice();
    button.textContent = label();
  }

  answers.addEventListener('change', () => {
    problem.textContent = '';
    showChoice();
  });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (button.disabled) return;
    const value = chosen();
    problem.textContent = '';
    if (!value) {
      problem.textContent = 'Choose an answer first.';
      form.elements.answer[0].focus();
      return;
    }
    const mayImprove = !consent.hidden && box.checked;
    const hadFocus = document.activeElement === button;
    const stopWaiting = startWaiting(button, 'Sending', 'Sending your answer. Please wait.');
    answers.disabled = box.disabled = true;
    status.textContent = '';
    try {
      const answer = await PhishAPI.report(scan.id, value, mayImprove);
      rememberAnswer(scan.id, { value: answer.answer, mayImprove: answer.may_improve });
      status.textContent = answer.shared_link
        ? 'Thank you. Your answer was saved, and the site and path are on the list for review.'
        : 'Thank you. Your answer was saved with your own scan. Nothing was shared.';
    } catch (err) {
      problem.replaceChildren("Your answer wasn't saved. ", ...problemNodes(err));
    } finally {
      answers.disabled = box.disabled = button.disabled = false;
      stopWaiting(label());
      if (hadFocus && document.activeElement === document.body) button.focus();
    }
  });

  form.append(answers, sharing, consent, consentNote,
    make('p', 'quiet', 'Your answer never changes a score, and nothing is trained with it by itself.'),
    button, problem, status);
  showSaved();
  return [form];
}

/** Also in the result that this tab keeps, so that the result page shows it. */
function rememberAnswer(scanId, answer) {
  sentAnswers.set(scanId, answer);
  const kept = PhishSession.readResult();
  if (kept && (kept.scan_id ?? kept.id) === scanId) {
    PhishSession.saveResult({ ...kept, feedback: answer.value, may_improve: answer.mayImprove });
  }
}
