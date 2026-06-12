/**
 * main.js — PhishGuard Pro UI Controller (Liquid Gold build)
 * -----------------------------------------------------------
 * ALL existing API calls, form IDs, and render logic preserved.
 * Added: theme toggle, live threat feed, theme-aware gauge.
 *
 * Backend integration points (unchanged):
 *   Forms:  #form-url, #form-message, #form-combined
 *   Inputs: #input-url, #input-message, #input-url-combined, #input-message-combined
 *   Panels: #panel-url, #panel-message, #panel-combined
 *   Other:  #loading, #result-section, #recent-scans-body
 *   Stats:  #stat-total-scans, #stat-total-threats, #stat-phishing-rate, #stat-top-attack
 *   API:    PhishAPI.scan / report / getHistory / getStats / getHealth
 */

'use strict';

/* ============================================================
   0. Theme toggle
   ============================================================ */
function initTheme() {
  const body    = document.body;
  const btn     = document.getElementById('theme-toggle');
  const DARK    = 'dark';
  const LIGHT   = 'light';
  const KEY     = 'phishguard_theme';

  // Default: dark mode
  const saved = localStorage.getItem(KEY) || DARK;
  body.dataset.theme = saved;

  if (!btn) return;
  btn.addEventListener('click', () => {
    const next = body.dataset.theme === DARK ? LIGHT : DARK;
    body.dataset.theme = next;
    localStorage.setItem(KEY, next);
  });
}

/* ============================================================
   1. Tab switching
   ============================================================ */
function initTabs() {
  document.querySelectorAll('.tabs').forEach(tabBar => {
    tabBar.querySelectorAll('.tab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const target    = btn.dataset.tab;
        const container = btn.closest('.scan-card') || btn.closest('.panel-body') || document.body;

        tabBar.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        container.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));

        btn.classList.add('active');
        const panel = container.querySelector(`#panel-${target}`);
        if (panel) panel.classList.add('active');
      });
    });
  });
}

/* ============================================================
   2. Form validation helpers
   ============================================================ */
function showFieldError(input, msg) {
  input.classList.add('error');
  const errEl = input.closest('.form-group')?.querySelector('.form-error')
             || input.parentElement?.querySelector('.form-error');
  if (errEl) { errEl.textContent = msg; errEl.classList.add('visible'); }
}

function clearFieldError(input) {
  input.classList.remove('error');
  const errEl = input.closest('.form-group')?.querySelector('.form-error')
             || input.parentElement?.querySelector('.form-error');
  if (errEl) errEl.classList.remove('visible');
}

function validateUrl(raw) {
  const s = raw.trim();
  if (!s)          return { ok: false, msg: 'Please enter a URL.' };
  if (s.length > 2048) return { ok: false, msg: 'URL must be under 2,048 characters.' };
  return { ok: true };
}

function validateMessage(raw) {
  const s = raw.trim();
  if (!s)           return { ok: false, msg: 'Please paste some message text.' };
  if (s.length > 10000) return { ok: false, msg: 'Message must be under 10,000 characters.' };
  return { ok: true };
}

/* ============================================================
   3. Scan submission
   ============================================================ */
let _lastScanId  = null;
let _lastVerdict = null;

async function submitScan(payload, submitBtn, loadingEl, resultEl) {
  submitBtn.disabled = true;
  if (loadingEl) loadingEl.classList.remove('hidden');
  if (resultEl)  resultEl.classList.add('hidden');

  try {
    const result = await PhishAPI.scan(payload);
    _lastScanId  = result.scan_id;
    _lastVerdict = result.verdict;

    if (loadingEl) loadingEl.classList.add('hidden');
    if (resultEl)  resultEl.classList.remove('hidden');

    renderInlineResult(result, resultEl);
    resultEl.scrollIntoView({ behavior: 'smooth', block: 'start' });

    sessionStorage.setItem('phishguard_last_result', JSON.stringify(result));
    sessionStorage.setItem('phishguard_last_input',  JSON.stringify(payload));

    loadRecentScans();
    loadLiveThreatFeed();
    loadIndexStats();
  } catch (err) {
    if (loadingEl) loadingEl.classList.add('hidden');
    showToast('error', err.message || 'Scan failed. Is the server running?');
  } finally {
    submitBtn.disabled = false;
  }
}

function attachScanForm(formId, getPayload) {
  const form = document.getElementById(formId);
  if (!form) return;

  form.addEventListener('submit', async e => {
    e.preventDefault();
    const payload = getPayload(form);
    if (!payload) return;

    const submitBtn = form.querySelector('[type="submit"]');
    const loadingEl = document.getElementById('loading');
    const resultEl  = document.getElementById('result-section');
    await submitScan(payload, submitBtn, loadingEl, resultEl);
  });
}

/* ============================================================
   4. Result rendering
   ============================================================ */
const VERDICT_META = {
  LOW_RISK:    { cls: 'low',    icon: '✅', label: 'Low Risk',    desc: 'This looks safe. No significant phishing indicators detected.' },
  MEDIUM_RISK: { cls: 'medium', icon: '⚠️', label: 'Medium Risk', desc: 'Some suspicious signals found. Proceed with caution.' },
  HIGH_RISK:   { cls: 'high',   icon: '🚨', label: 'High Risk',   desc: 'Strong phishing indicators detected. Do not interact with this content.' },
};

function renderInlineResult(data, container) {
  if (!container) return;

  const meta     = VERDICT_META[data.verdict] || VERDICT_META.LOW_RISK;
  const scorePct = Math.round(data.combined_score * 100);
  const cues     = data.cues_detected || [];

  let html = `
    <div class="verdict-banner verdict-banner--${meta.cls}">
      <div class="verdict-icon">${meta.icon}</div>
      <div class="verdict-body">
        <div class="verdict-label">${meta.label}</div>
        <div class="verdict-desc">${meta.desc}</div>
      </div>
      <div class="verdict-score">
        <div class="verdict-score__pct">${scorePct}%</div>
        <div class="verdict-score__label">Phishing Score</div>
      </div>
    </div>

    <div class="score-bar-wrap">
      <div class="score-bar-label"><span>Safe</span><span>Phishing Risk</span></div>
      <div class="score-bar-track">
        <div class="score-bar-fill" id="score-bar-fill"
             style="width:0%;background:${_barColor(data.combined_score)}"></div>
      </div>
    </div>`;

  // Sub-score cards
  const subScores = [];
  if (data.url_result)        subScores.push({ v: Math.round(data.url_result.url_score * 100),            l: 'URL Score' });
  if (data.nlp_result)        subScores.push({ v: Math.round(data.nlp_result.nlp_score * 100),            l: 'NLP Score' });
  if (data.similarity_result) subScores.push({ v: Math.round(data.similarity_result.similarity_score * 100), l: 'Similarity' });

  if (subScores.length) {
    html += `<div class="sub-scores">`;
    subScores.forEach(s => {
      html += `<div class="sub-score-card">
        <div class="sub-score-card__value">${s.v}%</div>
        <div class="sub-score-card__label">${s.l}</div>
      </div>`;
    });
    html += `</div>`;
  }

  // Cue tags
  if (cues.length) {
    html += `<div class="cues-section">
      <div class="cues-title">Detected Cues</div>
      <div class="cues-list">`;
    cues.forEach(c => {
      html += `<span class="cue-tag cue-tag--${_esc(c)}">${_esc(c).replace('_', ' ')}</span>`;
    });
    html += `</div></div>`;
  }

  // Embedded URLs in message
  const embUrls = data.nlp_result?.embedded_urls || [];
  if (embUrls.length) {
    html += `<div class="section-card mb-lg">
      <div class="section-card__title">URLs Found in Message</div>`;
    embUrls.forEach(u => {
      html += `<div class="text-sm font-mono text-muted mt-sm">${_esc(u)}</div>`;
    });
    html += `</div>`;
  }

  // Similarity match
  if (data.similarity_result?.is_known_threat) {
    const sr = data.similarity_result;
    html += `<div class="section-card" style="border-color:var(--color-high)">
      <div class="section-card__title" style="color:var(--color-high)">⚠ Known Threat Match</div>
      <p class="text-muted text-sm">Semantically similar to a confirmed phishing template in the community database.</p>
      ${sr.best_match_text ? `<div class="mt-md text-sm text-muted font-mono" style="background:var(--bg-secondary);border:1px solid var(--border);border-radius:var(--r-sm);padding:0.75rem;margin-top:0.5rem">${_esc(sr.best_match_text)}</div>` : ''}
    </div>`;
  }

  // Report area — HIGH_RISK only
  if (data.verdict === 'HIGH_RISK') {
    html += `<div class="report-area" id="report-area">
      <div class="report-area__text">🛡️ Help protect others — confirm this is a phishing threat to add it to the community database.</div>
      <button class="btn btn--danger btn--sm" id="btn-report">Confirm &amp; Report</button>
    </div>`;
  }

  // Full details link
  html += `<div style="text-align:center;margin-top:1rem">
    <a href="/result" class="btn btn--ghost btn--sm">📋 View Full Details</a>
  </div>`;

  container.innerHTML = html;

  // Animate score bar
  requestAnimationFrame(() => {
    const fill = document.getElementById('score-bar-fill');
    if (fill) fill.style.width = scorePct + '%';
  });

  // Report button
  const reportBtn = document.getElementById('btn-report');
  if (reportBtn) reportBtn.addEventListener('click', () => handleReport(data.scan_id, reportBtn));
}

function _barColor(score) {
  if (score < 0.4) return 'var(--color-low)';
  if (score < 0.7) return 'var(--color-medium)';
  return 'var(--color-high)';
}

function _esc(str) {
  return String(str)
    .replace(/&/g,'&amp;').replace(/</g,'&lt;')
    .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

/* ============================================================
   5. Report button handler
   ============================================================ */
async function handleReport(scanId, btn) {
  btn.disabled    = true;
  btn.textContent = 'Reporting…';
  try {
    await PhishAPI.report(scanId, true);
    btn.textContent = '✓ Reported';
    btn.style.background = 'rgba(34,197,94,0.15)';
    btn.style.color      = 'var(--color-low)';
    showToast('success', 'Thank you! The threat has been added to the community database.');
  } catch (err) {
    btn.disabled    = false;
    btn.textContent = 'Confirm & Report';
    showToast('error', err.message || 'Report failed.');
  }
}

/* ============================================================
   6. Recent scans (index.html)
   ============================================================ */
async function loadRecentScans() {
  const tbody = document.getElementById('recent-scans-body');
  if (!tbody) return;

  try {
    const data = await PhishAPI.getHistory(5);
    if (!data.scans || !data.scans.length) {
      tbody.innerHTML = `<tr><td colspan="4" style="text-align:center;color:var(--text-muted);padding:1.5rem">No scans yet — submit one above!</td></tr>`;
      return;
    }
    tbody.innerHTML = data.scans.map(s => {
      const input = s.url_scanned
        ? `<span class="font-mono text-xs">${_esc((s.url_scanned || '').substring(0,45))}…</span>`
        : `<span class="text-xs text-muted">${_esc((s.message_scanned || '').substring(0,45))}…</span>`;
      const score = Math.round((s.combined_score || 0) * 100);
      const cls   = _verdictClass(s.verdict);
      const label = _verdictLabel(s.verdict);
      const time  = s.scanned_at ? _relativeTime(s.scanned_at) : '—';
      return `<tr>
        <td>${input}</td>
        <td><span class="pill pill--${cls}">${label}</span></td>
        <td style="color:var(--accent);font-weight:700">${score}%</td>
        <td class="text-xs text-muted">${time}</td>
      </tr>`;
    }).join('');
  } catch {
    tbody.innerHTML = `<tr><td colspan="4" style="text-align:center;color:var(--text-muted)">Could not load recent scans.</td></tr>`;
  }
}

/* ============================================================
   6b. Index page stats (Total Scans, Threats in DB)
   ============================================================ */
async function loadIndexStats() {
  try {
    const s = await PhishAPI.getStats();
    _setText('stat-total-scans',   s.total_scans              ?? '—');
    _setText('stat-total-threats', s.total_confirmed_threats  ?? '—');
    _setText('stat-phishing-rate', s.phishing_rate != null
      ? (s.phishing_rate * 100).toFixed(1) + '%' : '—');
    _setText('stat-top-attack',    s.most_common_attack_type  ?? '—');
  } catch { /* non-fatal */ }
}

/* ============================================================
   6c. Live Threat Feed
   ============================================================ */
async function loadLiveThreatFeed() {
  const container = document.getElementById('threat-feed-list');
  if (!container) return;
  try {
    const data = await PhishAPI.getHistory(8, 'phishing');
    const scans = data.scans || [];
    if (!scans.length) {
      container.innerHTML = `<div class="feed-loading">No phishing threats recorded yet.</div>`;
      return;
    }
    container.innerHTML = scans.map(s => {
      const cls  = _verdictClass(s.verdict);
      const text = s.url_scanned
        ? (s.url_scanned).substring(0, 55)
        : (s.message_scanned || '').substring(0, 55);
      const time = s.scanned_at ? _relativeTime(s.scanned_at) : '';
      return `<div class="feed-item">
        <span class="feed-dot feed-dot--${cls}"></span>
        <span class="feed-text">${_esc(text)}</span>
        <span class="feed-time">${time}</span>
      </div>`;
    }).join('');
  } catch {
    container.innerHTML = `<div class="feed-loading">Could not load feed.</div>`;
  }
}

/* ============================================================
   7. Dashboard page
   ============================================================ */
async function initDashboard() {
  await Promise.all([loadDashStats(), loadDashHistory(), loadDashAttackChart()]);
}

async function loadDashStats() {
  try {
    const s = await PhishAPI.getStats();
    _setText('stat-total-scans',   s.total_scans              ?? '—');
    _setText('stat-total-threats', s.total_confirmed_threats  ?? '—');
    _setText('stat-phishing-rate', s.phishing_rate != null
      ? (s.phishing_rate * 100).toFixed(1) + '%' : '—');
    _setText('stat-top-attack',    s.most_common_attack_type  ?? '—');
  } catch {
    ['stat-total-scans','stat-total-threats','stat-phishing-rate','stat-top-attack']
      .forEach(id => _setText(id, 'Error'));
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
        ? `<span class="font-mono text-xs">${_esc((s.url_scanned||'').substring(0,50))}…</span>`
        : `<span class="text-xs">${_esc((s.message_scanned||'').substring(0,50))}…</span>`;
      const score = Math.round((s.combined_score || 0) * 100);
      const cls   = _verdictClass(s.verdict);
      const label = _verdictLabel(s.verdict);
      const cues  = (s.cues_detected || []).map(c =>
        `<span class="cue-tag cue-tag--${_esc(c)}" style="font-size:0.65rem;padding:2px 6px">${_esc(c).replace('_',' ')}</span>`
      ).join('');
      return `<tr>
        <td class="text-xs text-muted">#${s.id || i+1}</td>
        <td>${input}</td>
        <td><span class="pill pill--${cls}">${label}</span></td>
        <td style="font-weight:700;color:var(--accent)">${score}%</td>
        <td>${cues || '<span class="text-xs text-muted">—</span>'}</td>
      </tr>`;
    }).join('');
  } catch {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-muted)">Could not load history.</td></tr>`;
  }
}

async function loadDashAttackChart() {
  const canvas = document.getElementById('attack-chart');
  if (!canvas) return;
  if (!window.Chart) {
    setTimeout(loadDashAttackChart, 200);
    return;
  }
  try {
    const data = await PhishAPI.getHistory(100);
    const tally = {};
    (data.scans || []).forEach(s => {
      (s.cues_detected || []).forEach(c => { tally[c] = (tally[c] || 0) + 1; });
    });
    if (!Object.keys(tally).length) return;

    const labels = Object.keys(tally);
    const values = labels.map(l => tally[l]);
    const colors = { URGENCY:'#ef4444', FEAR:'#f97316', IMPERSONATION:'#a855f7', REWARD_BAITING:'#ca8a04' };
    const isDark = document.body.dataset.theme === 'dark';
    const tickColor = isDark ? '#A89070' : '#5C5240';
    const gridColor = isDark ? 'rgba(200,160,80,0.10)' : 'rgba(139,105,20,0.10)';

    new Chart(canvas, {
      type: 'bar',
      data: {
        labels,
        datasets: [{ label:'Detections', data:values,
          backgroundColor: labels.map(l => colors[l] || '#C8A050'),
          borderRadius:6, borderSkipped:false }],
      },
      options: {
        responsive:true,
        plugins: {
          legend: { display:false },
          tooltip: {
            backgroundColor: isDark ? '#1A1608' : '#FBF6EE',
            titleColor: isDark ? '#F5EDD8' : '#1C1810',
            bodyColor:  isDark ? '#A89070' : '#5C5240',
            borderColor: isDark ? 'rgba(200,160,80,0.25)' : 'rgba(139,105,20,0.20)',
            borderWidth:1,
          },
        },
        scales: {
          x: { ticks:{color:tickColor}, grid:{color:gridColor} },
          y: { ticks:{color:tickColor,stepSize:1}, grid:{color:gridColor} },
        },
      },
    });
  } catch { /* chart optional */ }
}

/* ============================================================
   8. Toast notifications
   ============================================================ */
function showToast(type, message, durationMs = 4000) {
  let container = document.getElementById('toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toast-container';
    container.className = 'toast-container';
    document.body.appendChild(container);
  }
  const icons = { success:'✓', error:'✗', info:'ℹ' };
  const toast = document.createElement('div');
  toast.className = `toast toast--${type}`;
  toast.innerHTML = `<span>${icons[type]||''}</span><span>${_esc(message)}</span>`;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity   = '0';
    toast.style.transform = 'translateX(30px)';
    toast.style.transition = '300ms ease';
    setTimeout(() => toast.remove(), 300);
  }, durationMs);
}

/* ============================================================
   9. Confidence Gauge (result.html) — theme-aware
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

  const isDark    = document.body.dataset.theme === 'dark';
  const trackClr  = isDark ? 'rgba(200,160,80,0.12)'  : 'rgba(139,105,20,0.10)';
  const textClr   = isDark ? '#F5EDD8' : '#1C1810';
  const subClr    = isDark ? '#A89070' : '#5C5240';
  const fillClr   = score < 0.4 ? '#16a34a' : score < 0.7 ? '#d97706' : '#ef4444';

  ctx.clearRect(0, 0, w, h);

  ctx.beginPath();
  ctx.arc(cx, cy, r, start, end);
  ctx.strokeStyle = trackClr;
  ctx.lineWidth = 18; ctx.lineCap = 'round'; ctx.stroke();

  ctx.beginPath();
  ctx.arc(cx, cy, r, start, angle);
  ctx.strokeStyle = fillClr;
  ctx.lineWidth = 18; ctx.lineCap = 'round'; ctx.stroke();

  ctx.fillStyle = textClr;
  ctx.font = `bold ${Math.round(r * 0.55)}px Inter, sans-serif`;
  ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
  ctx.fillText(Math.round(score * 100) + '%', cx, cy - r * 0.08);

  ctx.fillStyle = subClr;
  ctx.font = `${Math.round(r * 0.22)}px Inter, sans-serif`;
  ctx.fillText('Phishing Score', cx, cy + r * 0.32);
}

/* ============================================================
   10. Result page (result.html)
   ============================================================ */
function initResultPage() {
  const raw = sessionStorage.getItem('phishguard_last_result');
  if (!raw) {
    const el = document.getElementById('result-content');
    if (el) el.innerHTML = `<div class="section-card text-center">
      <p class="text-muted">No scan result found. <a href="/">Run a scan first</a>.</p>
    </div>`;
    return;
  }

  let data;
  try { data = JSON.parse(raw); } catch {
    const el = document.getElementById('result-content');
    if (el) el.innerHTML = `<div class="section-card text-center"><p class="text-muted">Result data was corrupted. <a href="/">Run a new scan</a>.</p></div>`;
    return;
  }
  const meta  = VERDICT_META[data.verdict] || VERDICT_META.LOW_RISK;
  const score = data.combined_score;
  const scorePct = Math.round(score * 100);

  let html = `
    <div class="section-card" style="text-align:center">
      <canvas id="gauge-canvas" width="260" height="160"></canvas>
      <div class="verdict-label mt-md" style="color:${_barColor(score)};font-size:1.4rem">
        ${meta.icon} ${meta.label}
      </div>
      <div class="text-muted mt-sm">${meta.desc}</div>
    </div>

    <div class="section-card">
      <div class="section-card__title">Score Breakdown</div>
      <div class="sub-scores">
        <div class="sub-score-card">
          <div class="sub-score-card__value">${scorePct}%</div>
          <div class="sub-score-card__label">Combined Score</div>
        </div>
        ${data.url_result ? `<div class="sub-score-card">
          <div class="sub-score-card__value">${Math.round(data.url_result.url_score*100)}%</div>
          <div class="sub-score-card__label">URL Score</div>
        </div>` : ''}
        ${data.nlp_result ? `<div class="sub-score-card">
          <div class="sub-score-card__value">${Math.round(data.nlp_result.nlp_score*100)}%</div>
          <div class="sub-score-card__label">NLP Score</div>
        </div>` : ''}
        ${data.similarity_result ? `<div class="sub-score-card">
          <div class="sub-score-card__value">${Math.round(data.similarity_result.similarity_score*100)}%</div>
          <div class="sub-score-card__label">Similarity</div>
        </div>` : ''}
      </div>
    </div>`;

  if (data.nlp_result?.cues) {
    const cues  = data.nlp_result.cues;
    const kwMap = data.nlp_result?.cue_keywords_found || {};
    const activeCues = Object.entries(cues).filter(([,v]) => v);
    if (activeCues.length) {
      html += `<div class="section-card"><div class="section-card__title">Detected Phishing Cues</div>`;
      activeCues.forEach(([cue]) => {
        const kws = kwMap[cue] || [];
        html += `<div style="margin-bottom:0.75rem">
          <span class="cue-tag cue-tag--${cue}">${cue.replace('_',' ')}</span>
          ${kws.length ? `<div class="text-xs text-muted mt-sm">Keywords: <span class="font-mono">${kws.map(_esc).join(', ')}</span></div>` : ''}
        </div>`;
      });
      html += `</div>`;
    }
  }

  if (data.url_result?.features) {
    const features = data.url_result.features;
    const suspSet  = new Set(['has_ip_address','has_suspicious_keywords','has_url_shortener','has_at_symbol','has_double_slash','is_recently_registered']);
    html += `<div class="section-card"><div class="section-card__title">URL Feature Breakdown</div>
      <div class="feature-grid">`;
    Object.entries(features).forEach(([k,v]) => {
      const susp = suspSet.has(k) && v > 0;
      html += `<div class="feature-item${susp?' feature-item--suspicious':''}">
        <span class="feature-item__name">${k.replace(/_/g,' ')}</span>
        <span class="feature-item__val">${typeof v==='number'?(Number.isInteger(v)?v:v.toFixed(3)):v}</span>
      </div>`;
    });
    html += `</div></div>`;
  }

  if (data.url_result?.whois) {
    const w = data.url_result.whois;
    html += `<div class="section-card"><div class="section-card__title">WHOIS &amp; DNS</div>
      <div class="feature-grid">
        <div class="feature-item${w.is_recently_registered===1?' feature-item--suspicious':''}">
          <span class="feature-item__name">Domain Age</span>
          <span class="feature-item__val">${w.domain_age_days>=0?w.domain_age_days+' days':'Unknown'}</span>
        </div>
        <div class="feature-item">
          <span class="feature-item__name">Expires In</span>
          <span class="feature-item__val">${w.days_until_expiry>=0?w.days_until_expiry+' days':'Unknown'}</span>
        </div>
        <div class="feature-item">
          <span class="feature-item__name">Registrar</span>
          <span class="feature-item__val" style="font-size:0.7rem">${_esc(w.registrar||'Unknown')}</span>
        </div>
      </div>`;
    if (data.url_result.dns) {
      const d = data.url_result.dns;
      html += `<div class="feature-grid mt-sm">
        <div class="feature-item${!d.has_a_record?' feature-item--suspicious':''}">
          <span class="feature-item__name">A Record</span>
          <span class="feature-item__val">${d.has_a_record?'✓':'✗'}</span>
        </div>
        <div class="feature-item${!d.has_mx_record?' feature-item--suspicious':''}">
          <span class="feature-item__name">MX Record</span>
          <span class="feature-item__val">${d.has_mx_record?'✓':'✗'}</span>
        </div>
        <div class="feature-item${d.is_fast_flux?' feature-item--suspicious':''}">
          <span class="feature-item__name">Fast Flux</span>
          <span class="feature-item__val">${d.is_fast_flux?'⚠ Yes':'No'}</span>
        </div>
        <div class="feature-item">
          <span class="feature-item__name">IP Country</span>
          <span class="feature-item__val">${_esc(d.ip_country_code||'—')}</span>
        </div>
      </div>`;
    }
    html += `</div>`;
  }

  if (data.similarity_result?.is_known_threat) {
    const sr = data.similarity_result;
    html += `<div class="section-card" style="border-color:var(--color-high)">
      <div class="section-card__title" style="color:var(--color-high)">⚠ Known Threat Match</div>
      <p class="text-muted text-sm">This message is semantically similar to a confirmed phishing threat in the community database.</p>
      <div class="mt-md">
        <div class="form-label">Similarity Score</div>
        <div class="verdict-score__pct" style="color:var(--color-high)">${Math.round(sr.similarity_score*100)}%</div>
      </div>
      ${sr.best_match_text?`<div class="mt-md">
        <div class="form-label">Closest Match</div>
        <div class="text-sm text-muted font-mono" style="background:var(--bg-secondary);border:1px solid var(--border);border-radius:var(--r-sm);padding:0.75rem;margin-top:0.5rem">${_esc(sr.best_match_text)}</div>
      </div>`:''}
    </div>`;
  }

  if (data.verdict === 'HIGH_RISK') {
    html += `<div class="report-area">
      <div class="report-area__text">🛡️ Help protect others — confirm this phishing threat.</div>
      <button class="btn btn--danger btn--sm" id="btn-report-detail">Confirm &amp; Report</button>
    </div>`;
  }

  const contentEl = document.getElementById('result-content');
  if (contentEl) contentEl.innerHTML = html;

  renderGauge('gauge-canvas', score);

  const reportBtn = document.getElementById('btn-report-detail');
  if (reportBtn) reportBtn.addEventListener('click', () => handleReport(data.scan_id, reportBtn));
}

/* ============================================================
   Helpers
   ============================================================ */
function _verdictClass(v) {
  if (!v) return 'low';
  if (v.includes('HIGH') || v === 'phishing')  return 'high';
  if (v.includes('MEDIUM'))                     return 'medium';
  return 'low';
}
function _verdictLabel(v) {
  if (!v) return 'Safe';
  if (v === 'HIGH_RISK'  || v === 'phishing')   return 'High Risk';
  if (v === 'MEDIUM_RISK')                       return 'Medium Risk';
  if (v === 'LOW_RISK'   || v === 'legitimate')  return 'Low Risk';
  return v;
}
function _setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}
function _relativeTime(isoString) {
  const ms = new Date(isoString).getTime();
  if (!isoString || isNaN(ms)) return '—';
  const diff = Date.now() - ms;
  const s = Math.floor(diff / 1000);
  if (s < 60)    return `${s}s ago`;
  if (s < 3600)  return `${Math.floor(s/60)}m ago`;
  if (s < 86400) return `${Math.floor(s/3600)}h ago`;
  return `${Math.floor(s/86400)}d ago`;
}

/* ============================================================
   Page Router — DOMContentLoaded
   ============================================================ */
document.addEventListener('DOMContentLoaded', () => {
  initTheme();
  initTabs();

  const page = document.body.dataset.page;

  if (page === 'index') {
    // URL tab
    attachScanForm('form-url', form => {
      const input = form.querySelector('#input-url');
      const v = validateUrl(input.value);
      if (!v.ok) { showFieldError(input, v.msg); return null; }
      clearFieldError(input);
      return { url: input.value.trim() };
    });

    // Message tab
    attachScanForm('form-message', form => {
      const input = form.querySelector('#input-message');
      const v = validateMessage(input.value);
      if (!v.ok) { showFieldError(input, v.msg); return null; }
      clearFieldError(input);
      return { message: input.value.trim() };
    });

    // Combined tab
    attachScanForm('form-combined', form => {
      const urlInput = form.querySelector('#input-url-combined');
      const msgInput = form.querySelector('#input-message-combined');
      let ok = true;

      if (urlInput.value.trim()) {
        const v = validateUrl(urlInput.value);
        if (!v.ok) { showFieldError(urlInput, v.msg); ok = false; }
        else clearFieldError(urlInput);
      }
      if (msgInput.value.trim()) {
        const v = validateMessage(msgInput.value);
        if (!v.ok) { showFieldError(msgInput, v.msg); ok = false; }
        else clearFieldError(msgInput);
      }
      if (!urlInput.value.trim() && !msgInput.value.trim()) {
        showFieldError(urlInput, 'Enter a URL or message (or both).');
        ok = false;
      }
      if (!ok) return null;

      const payload = {};
      if (urlInput.value.trim()) payload.url     = urlInput.value.trim();
      if (msgInput.value.trim()) payload.message = msgInput.value.trim();
      return payload;
    });

    // Load on startup
    loadRecentScans();
    loadIndexStats();
    loadLiveThreatFeed();

    // Clear errors on input
    document.querySelectorAll('.form-input, .form-textarea').forEach(el => {
      el.addEventListener('input', () => clearFieldError(el));
    });
  }

  if (page === 'result') {
    initResultPage();
  }

  if (page === 'dashboard') {
    initDashboard();
  }
});
