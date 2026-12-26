/**
 * main.js — PhishGuard Pro UI controller (Clinical build)
 * --------------------------------------------------------
 * Drives all three pages via a data-page router. All API calls go through
 * window.PhishAPI (api.js) and use the real backend field names:
 *   scan resp: verdict, combined_score, url_result.url_score,
 *              nlp_result.nlp_score, similarity_result.is_known_threat,
 *              cues_detected[], scan_id, scan_type
 *   history:   { count, scans:[{ id,url_scanned,message_scanned,url_score,
 *              nlp_score,similarity_score,combined_score,verdict,
 *              cues_detected,scan_type,scanned_at }] }
 *   stats:     { total_scans, phishing_rate, most_common_attack_type, ... }
 *
 * Page hooks (index): #scan-form #url-input #message-input
 *   #url-input-combined #message-input-combined #tab-link #tab-message
 *   #tab-combined #loading #result-panel #history-list #stat-* #live-dot
 */
'use strict';

/* ============================================================
   0. Theme + live indicator
   ============================================================ */
function initTheme() {
  const body = document.body;
  const btn  = document.getElementById('theme-toggle');
  const KEY  = 'phishguard_theme';

  body.dataset.theme = localStorage.getItem(KEY) || 'light';
  if (!btn) return;
  btn.addEventListener('click', () => {
    const next = body.dataset.theme === 'dark' ? 'light' : 'dark';
    body.dataset.theme = next;
    localStorage.setItem(KEY, next);
  });
}

async function initLiveIndicator() {
  const dot = document.getElementById('live-dot');
  if (!dot) return;
  try {
    const h = await PhishAPI.getHealth();
    if (h.status === 'error') dot.classList.add('live-dot--down');
  } catch {
    dot.classList.add('live-dot--down');
  }
}

/* ============================================================
   0b. API token box
   ============================================================ */
function setTokenStatus(msg) { _setText('token-status', msg); }

/** Point the user at the token box when a request was refused for its token. */
function handleAuthError(err) {
  if (err?.status !== 401) return false;
  setTokenStatus(err.message);
  return true;
}

function initTokenBox(reload) {
  const form  = document.getElementById('token-form');
  const input = document.getElementById('token-input');
  if (!form || !input) return;

  if (PhishAPI.getToken()) setTokenStatus('Token saved for this tab.');

  form.addEventListener('submit', e => {
    e.preventDefault();
    const token = input.value.trim().replace(/^bearer\s+/i, '');
    if (!/^[\x21-\x7e]+$/.test(token)) {
      showFieldError(input, token ? 'That does not look like a token.' : 'Please paste your API token.');
      return;
    }
    clearFieldError(input);
    input.value = '';
    if (token !== PhishAPI.getToken()) {
      // Nothing shown for the previous token may stay on the page
      sessionStorage.removeItem('phishguard_last_result');
      PhishAPI.setToken(token);
      window.location.reload();
      return;
    }
    setTokenStatus('Token saved for this tab.');
    reload();
  });

  document.getElementById('token-clear')?.addEventListener('click', () => {
    // Also drop what the token gave access to
    PhishAPI.clearToken();
    sessionStorage.removeItem('phishguard_last_result');
    window.location.reload();
  });
}

/* ============================================================
   1. Tabs (instant switch — used constantly)
   ============================================================ */
function initTabs() {
  document.querySelectorAll('.tabs').forEach(bar => {
    const scope = bar.closest('form') || bar.parentElement || document;
    bar.querySelectorAll('.tab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        bar.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        scope.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
        btn.classList.add('active');
        const panel = scope.querySelector(`#panel-${btn.dataset.tab}`);
        if (panel) panel.classList.add('active');
      });
    });
  });
}

/* ============================================================
   2. Validation helpers
   ============================================================ */
function showFieldError(input, msg) {
  input.classList.add('error');
  const err = input.closest('.form-group')?.querySelector('.form-error');
  if (err) { err.textContent = msg; err.classList.add('visible'); }
}
function clearFieldError(input) {
  input.classList.remove('error');
  const err = input.closest('.form-group')?.querySelector('.form-error');
  if (err) err.classList.remove('visible');
}
function validateUrl(raw) {
  const s = raw.trim();
  if (!s)              return { ok: false, msg: 'Please enter a URL.' };
  if (s.length > 2048) return { ok: false, msg: 'URL must be under 2,048 characters.' };
  return { ok: true };
}
function validateMessage(raw) {
  const s = raw.trim();
  if (!s)               return { ok: false, msg: 'Please paste some message text.' };
  if (s.length > 10000) return { ok: false, msg: 'Message must be under 10,000 characters.' };
  return { ok: true };
}

/* ============================================================
   3. Verdict tiers
   ============================================================ */
const TIER_META = {
  low:    { label: 'Low Risk',    desc: 'No significant phishing indicators detected. This looks safe.' },
  medium: { label: 'Medium Risk', desc: 'Some suspicious signals were found. Proceed with caution.' },
  high:   { label: 'High Risk',   desc: 'Strong phishing indicators detected. Do not interact with this content.' },
};
function tierFromScore(score) {
  if (score < 0.40) return 'low';
  if (score <= 0.70) return 'medium';
  return 'high';
}
function tierFromVerdict(verdict, score) {
  if (verdict === 'LOW_RISK')    return 'low';
  if (verdict === 'MEDIUM_RISK') return 'medium';
  if (verdict === 'HIGH_RISK')   return 'high';
  return tierFromScore(score || 0);   // history stores binary 'phishing'/'legitimate'
}

const CHECK_LABELS = { url: 'URL check', message: 'message check' };

/** Sentence naming the checks that did not run, or '' for a full scan. */
function partialNotice(data) {
  if (!data.partial) return '';
  const names = (data.checks_failed || []).map(c => CHECK_LABELS[c] || c).join(' and ');
  return `Partial result: the ${names} could not be completed.`;
}
function tierDescription(tier, data) {
  // Never call something safe when part of it was not checked
  if (data.partial && tier === 'low') {
    return 'The part that was checked shows no significant phishing indicators, but not everything was checked. Do not treat this as safe.';
  }
  return TIER_META[tier].desc;
}

/* ============================================================
   4. Scan submission (index)
   ============================================================ */
async function submitScan(payload, submitBtn) {
  const loadingEl = document.getElementById('loading');
  const resultEl  = document.getElementById('result-panel');

  const token = PhishAPI.getToken();
  submitBtn.disabled = true;
  loadingEl?.classList.remove('hidden');
  resultEl?.classList.add('hidden');

  try {
    const result = await PhishAPI.scan(payload);
    if (PhishAPI.getToken() !== token) return;   // belongs to the previous token
    loadingEl?.classList.add('hidden');
    resultEl?.classList.remove('hidden');
    renderResultCard(result, resultEl);
    resultEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    sessionStorage.setItem('phishguard_last_result', JSON.stringify(result));

    loadHistory();
    loadIndexStats();
  } catch (err) {
    if (PhishAPI.getToken() !== token) return;
    loadingEl?.classList.add('hidden');
    handleAuthError(err);
    showToast('error', err.message || 'Scan failed. Is the server running?');
  } finally {
    submitBtn.disabled = false;
  }
}

function initScanForm() {
  const form = document.getElementById('scan-form');
  if (!form) return;

  form.addEventListener('submit', e => {
    e.preventDefault();
    const tab = form.querySelector('.tab-btn.active')?.dataset.tab || 'url';
    const submitBtn = form.querySelector('[type="submit"]');
    const payload = buildPayload(tab, form);
    if (payload) submitScan(payload, submitBtn);
  });

  form.querySelectorAll('.form-input, .form-textarea')
      .forEach(el => el.addEventListener('input', () => clearFieldError(el)));
}

function buildPayload(tab, form) {
  if (tab === 'url') {
    const input = form.querySelector('#url-input');
    const v = validateUrl(input.value);
    if (!v.ok) { showFieldError(input, v.msg); return null; }
    clearFieldError(input);
    return { url: input.value.trim() };
  }
  if (tab === 'message') {
    const input = form.querySelector('#message-input');
    const v = validateMessage(input.value);
    if (!v.ok) { showFieldError(input, v.msg); return null; }
    clearFieldError(input);
    return { message: input.value.trim() };
  }
  // combined
  const urlIn = form.querySelector('#url-input-combined');
  const msgIn = form.querySelector('#message-input-combined');
  let ok = true;
  if (urlIn.value.trim()) {
    const v = validateUrl(urlIn.value);
    if (!v.ok) { showFieldError(urlIn, v.msg); ok = false; } else clearFieldError(urlIn);
  }
  if (msgIn.value.trim()) {
    const v = validateMessage(msgIn.value);
    if (!v.ok) { showFieldError(msgIn, v.msg); ok = false; } else clearFieldError(msgIn);
  }
  if (!urlIn.value.trim() && !msgIn.value.trim()) {
    showFieldError(urlIn, 'Enter a URL or a message (or both).');
    ok = false;
  }
  if (!ok) return null;
  const payload = {};
  if (urlIn.value.trim()) payload.url = urlIn.value.trim();
  if (msgIn.value.trim()) payload.message = msgIn.value.trim();
  return payload;
}

/* ============================================================
   5. Result card (index) — the 3px left-border moment
   ============================================================ */
function renderResultCard(data, container) {
  if (!container) return;
  const tier = tierFromVerdict(data.verdict, data.combined_score);
  const meta = TIER_META[tier];
  const pct  = Math.round((data.combined_score || 0) * 100);

  const subs = [];
  if (data.url_result) subs.push(['URL', Math.round(data.url_result.url_score * 100)]);
  if (data.nlp_result) subs.push(['NLP', Math.round(data.nlp_result.nlp_score * 100)]);
  if (data.similarity_result) subs.push(['Similarity', Math.round(data.similarity_result.similarity_score * 100)]);
  subs.push(['Combined', pct]);

  const cues = data.cues_detected || [];
  const knownThreat = !!data.similarity_result?.is_known_threat;

  let html = `
    <div class="result-card result-card--${tier}">
      <div class="result-head">
        <div>
          <span class="verdict-badge verdict-badge--${tier}">${meta.label}</span>
          <p class="result-desc">${tierDescription(tier, data)}</p>
          ${data.partial ? `<p class="result-desc"><strong>${_esc(partialNotice(data))}</strong></p>` : ''}
        </div>
        <div class="result-score">
          <div class="result-score__pct">${pct}%</div>
          <div class="result-score__label">Phishing score</div>
        </div>
      </div>

      <div class="result-meta">
        <div class="result-meta__label">Score breakdown</div>
        <div class="detail-scores">
          ${subs.map(([l, v]) => `<div><div class="detail-score__value">${v}%</div><div class="detail-score__label">${l}</div></div>`).join('')}
        </div>
      </div>`;

  if (cues.length) {
    html += `
      <div class="result-meta">
        <div class="result-meta__label">Detected cues</div>
        <div class="cues-list">
          ${cues.map(c => `<span class="cue-tag cue-tag--${_esc(c)}">${_esc(c).replace(/_/g, ' ')}</span>`).join('')}
        </div>
      </div>`;
  }

  if (knownThreat) {
    html += `<div class="similarity-line">Similar threat found in the community database.</div>`;
  }

  html += `<div class="result-actions">`;
  if (tier === 'high') {
    html += `<button class="btn btn--outline-danger btn--sm" id="btn-report">Confirm as Phishing</button>`;
  }
  html += `<a href="/result" class="result-link">View full details →</a>`;
  html += `</div></div>`;

  container.innerHTML = html;

  const reportBtn = document.getElementById('btn-report');
  if (reportBtn) reportBtn.addEventListener('click', () => handleReport(data.scan_id, reportBtn));
}

/* ============================================================
   6. Report
   ============================================================ */
async function handleReport(scanId, btn) {
  btn.disabled = true;
  btn.textContent = 'Reporting…';
  try {
    await PhishAPI.report(scanId, true);
    btn.textContent = '✓ Reported';
    btn.style.borderColor = 'var(--safe)';
    btn.style.color = 'var(--safe)';
    showToast('success', 'Thank you — the threat was added to the community database.');
  } catch (err) {
    if (err.status === 409) {
      btn.textContent = 'Already reported';
      showToast('info', 'You have already reported this scan.');
      return;
    }
    btn.disabled = false;
    btn.textContent = 'Confirm as Phishing';
    handleAuthError(err);
    showToast('error', err.message || 'Report failed.');
  }
}

/* ============================================================
   7. History (index) — expandable rows, one open at a time
   ============================================================ */
function loadErrorText(err, fallback) {
  return [401, 429, 503].includes(err?.status) ? err.message : fallback;
}

async function loadHistory() {
  const list = document.getElementById('history-list');
  if (!list) return;
  try {
    const data  = await PhishAPI.getHistory(10);
    const scans = data.scans || [];
    if (!scans.length) {
      list.innerHTML = `<div class="history-empty">No scans yet — run one above.</div>`;
      return;
    }
    list.innerHTML = scans.map(renderHistoryItem).join('');

    list.querySelectorAll('.history-row').forEach(row => {
      row.addEventListener('click', () => {
        const item = row.closest('.history-item');
        const wasOpen = item.classList.contains('open');
        list.querySelectorAll('.history-item.open').forEach(i => i.classList.remove('open'));
        if (!wasOpen) item.classList.add('open');
      });
    });
  } catch (err) {
    handleAuthError(err);
    list.innerHTML = `<div class="history-empty">${_esc(loadErrorText(err, 'Could not load recent scans.'))}</div>`;
  }
}

function renderHistoryItem(s) {
  const isUrl = !!s.url_scanned;
  const raw   = isUrl ? s.url_scanned : (s.message_scanned || '');
  const tier  = tierFromScore(s.combined_score || 0);
  const time  = s.scanned_at ? _relativeTime(s.scanned_at) : '—';
  const icon  = isUrl ? '🔗' : '✉️';
  const cues  = s.cues_detected || [];

  const scores = [
    ['URL', s.url_score], ['NLP', s.nlp_score], ['Combined', s.combined_score],
  ].filter(([, v]) => v != null)
   .map(([l, v]) => `<div><div class="detail-score__value">${Math.round(v * 100)}%</div><div class="detail-score__label">${l}</div></div>`)
   .join('');

  return `
    <div class="history-item">
      <button type="button" class="history-row">
        <span class="history-icon">${icon}</span>
        <span class="history-input">${_esc(raw.substring(0, 70))}${raw.length > 70 ? '…' : ''}</span>
        <span class="pill pill--${tier}">${TIER_META[tier].label}</span>
        ${s.partial ? '<span class="detail-tag">Partial</span>' : ''}
        <span class="history-time">${_esc(time)}</span>
        <span class="history-caret">▼</span>
      </button>
      <div class="history-detail">
        <div class="history-detail__inner">
          <div class="history-detail__pad">
            <div class="detail-text">${_esc(raw) || '<span class="text-muted">—</span>'}</div>
            <div class="detail-scores">${scores}</div>
            ${s.partial ? `<p class="text-sm">${_esc(partialNotice(s))}</p>` : ''}
            <div class="detail-meta">
              <span class="detail-tag">Type: ${_esc(s.scan_type || 'unknown')}</span>
              <span class="detail-tag">Similarity match: ${(s.similarity_score || 0) >= 0.8 ? 'yes' : 'no'}</span>
              ${cues.map(c => `<span class="cue-tag cue-tag--${_esc(c)}">${_esc(c).replace(/_/g, ' ')}</span>`).join('')}
            </div>
          </div>
        </div>
      </div>
    </div>`;
}

/* ============================================================
   8. Stats bar (index)
   ============================================================ */
async function loadIndexStats() {
  try {
    const s = await PhishAPI.getStats();
    _setText('stat-total-scans',  s.total_scans ?? '—');
    _setText('stat-phishing-rate', s.phishing_rate != null ? (s.phishing_rate * 100).toFixed(1) + '%' : '—');
    _setText('stat-top-attack',   s.most_common_attack_type ?? '—');
  } catch { /* non-fatal */ }
}

/* ============================================================
   9. Dashboard page (retained)
   ============================================================ */
async function initDashboard() {
  await Promise.all([loadDashStats(), loadDashHistory(), loadDashAttackChart()]);
}

async function loadDashStats() {
  try {
    const s = await PhishAPI.getStats();
    _setText('stat-total-scans',   s.total_scans ?? '—');
    _setText('stat-total-threats', s.total_confirmed_threats ?? '—');
    _setText('stat-phishing-rate', s.phishing_rate != null ? (s.phishing_rate * 100).toFixed(1) + '%' : '—');
    _setText('stat-top-attack',    s.most_common_attack_type ?? '—');
  } catch (err) {
    const text = handleAuthError(err) ? '—' : 'Error';
    ['stat-total-scans', 'stat-total-threats', 'stat-phishing-rate', 'stat-top-attack']
      .forEach(id => _setText(id, text));
  }
}

async function loadDashHistory() {
  const tbody = document.getElementById('dash-history-body');
  if (!tbody) return;
  try {
    const data = await PhishAPI.getHistory(20);
    if (!data.scans || !data.scans.length) {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:1.5rem">No scans yet.</td></tr>`;
      return;
    }
    tbody.innerHTML = data.scans.map((s, i) => {
      const input = s.url_scanned
        ? `<span class="font-mono text-xs">${_esc((s.url_scanned || '').substring(0, 50))}…</span>`
        : `<span class="text-xs">${_esc((s.message_scanned || '').substring(0, 50))}…</span>`;
      const score = Math.round((s.combined_score || 0) * 100);
      const tier  = tierFromScore(s.combined_score || 0);
      const cues  = (s.cues_detected || []).map(c =>
        `<span class="cue-tag cue-tag--${_esc(c)}" style="font-size:.65rem;padding:2px 6px">${_esc(c).replace(/_/g, ' ')}</span>`
      ).join(' ');
      return `<tr>
        <td class="text-xs text-muted">#${_esc(s.id || i + 1)}</td>
        <td>${input}</td>
        <td><span class="pill pill--${tier}">${TIER_META[tier].label}</span>${s.partial ? ` <span class="detail-tag" title="${_esc(partialNotice(s))}">Partial</span>` : ''}</td>
        <td style="font-weight:700;color:var(--text)">${score}%</td>
        <td>${cues || '<span class="text-xs text-muted">—</span>'}</td>
      </tr>`;
    }).join('');
  } catch (err) {
    handleAuthError(err);
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-muted)">${_esc(loadErrorText(err, 'Could not load history.'))}</td></tr>`;
  }
}

async function loadDashAttackChart() {
  const canvas = document.getElementById('attack-chart');
  if (!canvas) return;
  if (!window.Chart) { setTimeout(loadDashAttackChart, 200); return; }
  try {
    const data = await PhishAPI.getHistory(100);
    const tally = {};
    (data.scans || []).forEach(s => (s.cues_detected || []).forEach(c => { tally[c] = (tally[c] || 0) + 1; }));
    if (!Object.keys(tally).length) return;

    const labels = Object.keys(tally);
    const values = labels.map(l => tally[l]);
    const colors = { URGENCY: '#C0392B', FEAR: '#B45309', IMPERSONATION: '#4A5C38', REWARD_BAITING: '#2E7D32' };
    const isDark = document.body.dataset.theme === 'dark';
    const tick = isDark ? '#8A917C' : '#6B7560';
    const grid = isDark ? 'rgba(138,145,124,.14)' : 'rgba(26,31,23,.07)';
    const surf = isDark ? '#1A1E15' : '#ffffff';
    const titleClr = isDark ? '#ECEFE4' : '#1A1F17';

    new Chart(canvas, {
      type: 'bar',
      data: { labels, datasets: [{ label: 'Detections', data: values,
        backgroundColor: labels.map(l => colors[l] || '#4A5C38'), borderRadius: 5, borderSkipped: false }] },
      options: {
        responsive: true,
        plugins: {
          legend: { display: false },
          tooltip: { backgroundColor: surf, titleColor: titleClr, bodyColor: tick, borderColor: grid, borderWidth: 1 },
        },
        scales: {
          x: { ticks: { color: tick }, grid: { color: grid } },
          y: { ticks: { color: tick, stepSize: 1 }, grid: { color: grid } },
        },
      },
    });
  } catch { /* optional */ }
}

/* ============================================================
   10. Toasts
   ============================================================ */
function showToast(type, message, durationMs = 4000) {
  let container = document.getElementById('toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toast-container';
    container.className = 'toast-container';
    document.body.appendChild(container);
  }
  const icons = { success: '✓', error: '✗', info: 'i' };
  const toast = document.createElement('div');
  toast.className = `toast toast--${type}`;
  toast.innerHTML = `<span>${icons[type] || ''}</span><span>${_esc(message)}</span>`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(24px)';
    toast.style.transition = 'opacity .25s ease, transform .25s ease';
    setTimeout(() => toast.remove(), 260);
  }, durationMs);
}

/* ============================================================
   11. Confidence gauge (result detail page)
   ============================================================ */
function renderGauge(canvasId, score) {
  const canvas = document.getElementById(canvasId);
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const w = canvas.width, h = canvas.height;
  const cx = w / 2, cy = h * 0.72;
  const r  = Math.min(w, h) * 0.38;
  const start = Math.PI, end = 2 * Math.PI;
  const angle = start + score * Math.PI;

  const isDark   = document.body.dataset.theme === 'dark';
  const trackClr = isDark ? 'rgba(138,145,124,.20)' : 'rgba(26,31,23,.08)';
  const textClr  = isDark ? '#ECEFE4' : '#1A1F17';
  const subClr   = isDark ? '#8A917C' : '#6B7560';
  const fillClr  = score < 0.4 ? '#2E7D32' : score < 0.7 ? '#B45309' : '#C0392B';

  ctx.clearRect(0, 0, w, h);
  ctx.beginPath(); ctx.arc(cx, cy, r, start, end);
  ctx.strokeStyle = trackClr; ctx.lineWidth = 16; ctx.lineCap = 'round'; ctx.stroke();
  ctx.beginPath(); ctx.arc(cx, cy, r, start, angle);
  ctx.strokeStyle = fillClr; ctx.lineWidth = 16; ctx.lineCap = 'round'; ctx.stroke();

  ctx.fillStyle = textClr;
  ctx.font = `700 ${Math.round(r * 0.55)}px Inter, sans-serif`;
  ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
  ctx.fillText(Math.round(score * 100) + '%', cx, cy - r * 0.08);
  ctx.fillStyle = subClr;
  ctx.font = `500 ${Math.round(r * 0.2)}px Inter, sans-serif`;
  ctx.fillText('Phishing score', cx, cy + r * 0.32);
}

/* ============================================================
   12. Result detail page (retained)
   ============================================================ */
function initResultPage() {
  const el = document.getElementById('result-content');
  const raw = sessionStorage.getItem('phishguard_last_result');
  if (!raw) {
    if (el) el.innerHTML = `<div class="section-card text-center"><p class="text-muted">No scan result found. <a href="/">Run a scan first</a>.</p></div>`;
    return;
  }
  let data;
  try { data = JSON.parse(raw); } catch {
    if (el) el.innerHTML = `<div class="section-card text-center"><p class="text-muted">Result data was corrupted. <a href="/">Run a new scan</a>.</p></div>`;
    return;
  }

  const tier = tierFromVerdict(data.verdict, data.combined_score);
  const meta = TIER_META[tier];
  const score = data.combined_score || 0;
  const scorePct = Math.round(score * 100);
  const colorVar = tier === 'low' ? 'var(--safe)' : tier === 'medium' ? 'var(--warn)' : 'var(--danger)';

  let html = `
    <div class="section-card" style="text-align:center;border-left:3px solid ${colorVar}">
      <canvas id="gauge-canvas" width="260" height="160"></canvas>
      <div class="verdict-label" style="color:${colorVar};font-size:1.3rem;margin-top:.5rem">${meta.label}</div>
      <div class="text-muted text-sm mt-sm">${tierDescription(tier, data)}</div>
      ${data.partial ? `<div class="text-sm mt-sm"><strong>${_esc(partialNotice(data))}</strong></div>` : ''}
    </div>

    <div class="section-card">
      <div class="section-card__title">Score breakdown</div>
      <div class="sub-scores">
        <div class="sub-score-card"><div class="sub-score-card__value">${scorePct}%</div><div class="sub-score-card__label">Combined</div></div>
        ${data.url_result ? `<div class="sub-score-card"><div class="sub-score-card__value">${Math.round(data.url_result.url_score * 100)}%</div><div class="sub-score-card__label">URL</div></div>` : ''}
        ${data.nlp_result ? `<div class="sub-score-card"><div class="sub-score-card__value">${Math.round(data.nlp_result.nlp_score * 100)}%</div><div class="sub-score-card__label">NLP</div></div>` : ''}
        ${data.similarity_result ? `<div class="sub-score-card"><div class="sub-score-card__value">${Math.round(data.similarity_result.similarity_score * 100)}%</div><div class="sub-score-card__label">Similarity</div></div>` : ''}
      </div>
    </div>`;

  if (data.nlp_result?.cues) {
    const kwMap = data.nlp_result.cue_keywords_found || {};
    const active = Object.entries(data.nlp_result.cues).filter(([, v]) => v);
    if (active.length) {
      html += `<div class="section-card"><div class="section-card__title">Detected phishing cues</div>`;
      active.forEach(([cue]) => {
        const kws = kwMap[cue] || [];
        html += `<div style="margin-bottom:.7rem">
          <span class="cue-tag cue-tag--${_esc(cue)}">${_esc(cue).replace(/_/g, ' ')}</span>
          ${kws.length ? `<div class="text-xs text-muted mt-sm">Keywords: <span class="font-mono">${kws.map(_esc).join(', ')}</span></div>` : ''}
        </div>`;
      });
      html += `</div>`;
    }
  }

  if (data.url_result?.features) {
    const f = data.url_result.features;
    const susp = new Set(['has_ip_address', 'has_suspicious_keywords', 'has_url_shortener', 'has_at_symbol', 'has_double_slash', 'is_recently_registered']);
    html += `<div class="section-card"><div class="section-card__title">URL feature breakdown</div><div class="feature-grid">`;
    Object.entries(f).forEach(([k, v]) => {
      const bad = susp.has(k) && v > 0;
      html += `<div class="feature-item${bad ? ' feature-item--suspicious' : ''}">
        <span class="feature-item__name">${_esc(k).replace(/_/g, ' ')}</span>
        <span class="feature-item__val">${typeof v === 'number' ? (Number.isInteger(v) ? v : v.toFixed(3)) : _esc(v)}</span>
      </div>`;
    });
    html += `</div></div>`;
  }

  if (data.url_result?.whois || data.url_result?.dns) {
    const w = data.url_result.whois || {}, d = data.url_result.dns;
    html += `<div class="section-card"><div class="section-card__title">WHOIS &amp; DNS</div><div class="feature-grid">
      <div class="feature-item${w.is_recently_registered === 1 ? ' feature-item--suspicious' : ''}">
        <span class="feature-item__name">Domain age</span>
        <span class="feature-item__val">${w.domain_age_days >= 0 ? _esc(w.domain_age_days) + ' days' : 'Unknown'}</span></div>
      <div class="feature-item"><span class="feature-item__name">Registrar</span>
        <span class="feature-item__val" style="font-size:.7rem">${_esc(w.registrar || 'Unknown')}</span></div>`;
    if (d) {
      html += `
        <div class="feature-item${!d.has_a_record ? ' feature-item--suspicious' : ''}"><span class="feature-item__name">A record</span><span class="feature-item__val">${d.has_a_record ? '✓' : '✗'}</span></div>
        <div class="feature-item${!d.has_mx_record ? ' feature-item--suspicious' : ''}"><span class="feature-item__name">MX record</span><span class="feature-item__val">${d.has_mx_record ? '✓' : '✗'}</span></div>`;
    }
    html += `</div></div>`;
  }

  if (data.similarity_result?.is_known_threat) {
    const sr = data.similarity_result;
    html += `<div class="section-card" style="border-left:3px solid var(--danger)">
      <div class="section-card__title" style="color:var(--danger)">Known threat match</div>
      <p class="text-muted text-sm">Semantically similar to a confirmed phishing template (${Math.round(sr.similarity_score * 100)}% match).</p>
      ${sr.best_match_text ? `<div class="detail-text mt-md">${_esc(sr.best_match_text)}</div>` : ''}
    </div>`;
  }

  if (tier === 'high') {
    html += `<div class="report-area">
      <div class="report-area__text">Help protect others — confirm this is a phishing threat.</div>
      <button class="btn btn--danger btn--sm" id="btn-report-detail">Confirm as Phishing</button>
    </div>`;
  }

  if (el) el.innerHTML = html;
  renderGauge('gauge-canvas', score);

  const btn = document.getElementById('btn-report-detail');
  if (btn) btn.addEventListener('click', () => handleReport(data.scan_id, btn));
}

/* ============================================================
   Helpers
   ============================================================ */
function _esc(str) {
  return String(str)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
function _setText(id, val) { const el = document.getElementById(id); if (el) el.textContent = val; }
function _relativeTime(iso) {
  const ms = new Date(iso).getTime();
  if (!iso || isNaN(ms)) return '—';
  const s = Math.floor((Date.now() - ms) / 1000);
  if (s < 60)    return `${s}s ago`;
  if (s < 3600)  return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

/* ============================================================
   Router
   ============================================================ */
document.addEventListener('DOMContentLoaded', () => {
  initTheme();
  initTabs();
  initLiveIndicator();

  const page = document.body.dataset.page;
  if (page === 'index') {
    initTokenBox(() => { loadHistory(); loadIndexStats(); });
    initScanForm();
    loadHistory();
    loadIndexStats();
  } else if (page === 'dashboard') {
    initTokenBox(initDashboard);
    initDashboard();
  } else if (page === 'result') {
    initTokenBox(() => {});
    initResultPage();
  }
});
