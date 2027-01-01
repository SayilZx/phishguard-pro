/**
 * api.js — Tabbas API client
 * --------------------------
 * Every function returns a Promise and throws an Error with a `status` and a
 * plain message when the request fails.  The browser sends the session cookie by
 * itself, and scripts cannot read it.
 *
 *   PhishAPI.scan(payload)        POST /api/v1/scan
 *   PhishAPI.chooseGoogle(ask)   POST /api/v1/google-check, only while that check is in use
 *   PhishAPI.report(id, answer)   POST /api/v1/report
 *   PhishAPI.getHistory(limit)    GET  /api/v1/history
 *   PhishAPI.getHealth()          GET  /api/v1/health
 */
'use strict';

const BASE = '/api/v1';

/* The server puts the product name in every page; main.js uses this too. */
const PRODUCT_NAME = document.querySelector('meta[name="application-name"]').content;

/* Proves that a request comes from one of our pages.  Useless without the cookie. */
const CSRF_TOKEN = document.querySelector('meta[name="csrf-token"]')?.content || '';

/** Build the Error thrown by every API function. */
function _apiError(status, message, details = null) {
  const err = new Error(message);
  err.status = status;
  err.details = details;
  return err;
}

/** Plain-language message for a failed response. */
function _errorMessage(response, data) {
  if (response.status === 401) {
    return "You're signed out. Sign in again to go on.";
  }
  if (response.status === 429) {
    const wait = parseInt(response.headers.get('Retry-After'), 10);
    return wait > 0
      ? `Too many requests. Try again in ${_formatWait(wait)}.`
      : 'Too many requests. Please wait and try again.';
  }
  if (response.status === 422) {
    return `${PRODUCT_NAME} couldn't read that. Look for stray characters, such as a copied quotation mark, and try again.`;
  }
  if (response.status === 503) {
    return data?.error || 'The service is temporarily unavailable. Please try again shortly.';
  }
  return data?.error || data?.detail || 'Something went wrong. Please try again.';
}

function _formatWait(seconds) {
  if (seconds < 90)   return `${seconds} seconds`;
  if (seconds < 5400) return `${Math.ceil(seconds / 60)} minutes`;
  return `${Math.ceil(seconds / 3600)} hours`;
}

/**
 * Generic fetch wrapper.
 * Automatically sets Content-Type, parses JSON, and converts non-2xx
 * responses into thrown Error objects with the server's error message.
 *
 * @param {string} path         - API path, e.g. '/scan'
 * @param {object} [options]    - fetch options (method, body)
 * @returns {Promise<any>}      - Parsed JSON response body
 */
async function _request(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...options.headers };
  if (options.method === 'POST') headers['X-CSRF-Token'] = CSRF_TOKEN;

  const response = await fetch(BASE + path, { ...options, headers, credentials: 'same-origin' });

  let data;
  try {
    data = await response.json();
  } catch {
    // Response body is not JSON (e.g. 502 from a proxy)
    throw _apiError(response.status, `${PRODUCT_NAME} gave an answer we could not read. Please try again.`);
  }

  if (!response.ok) {
    if (response.status === 401) PhishSession.forgetResult();
    const err = _apiError(response.status, _errorMessage(response, data), data?.details || null);
    // Our own check could not run, but a warning list has the link
    if (data?.guidance && data.known_lists) err.warning = { guidance: data.guidance, known_lists: data.known_lists };
    throw err;
  }

  return data;
}

/**
 * POST /api/v1/scan
 *
 * Accepts a payload object with at least one of: url, message.
 * Optional: include_features (bool).
 *
 * @param {{ url?: string, message?: string, include_features?: boolean }} payload
 * @param {object} [headers]
 * @returns {Promise<ScanResponse>}
 */
async function scan(payload, headers = {}) {
  if (!payload.url && !payload.message) {
    throw new Error('Provide at least one of: url, message.');
  }
  return _request('/scan', {
    method: 'POST',
    headers,
    body:   JSON.stringify(payload),
  });
}

/** Save whether Google may be asked about the links of this person. */
async function chooseGoogle(ask) {
  return _request('/google-check', { method: 'POST', body: JSON.stringify({ ask }) });
}

/**
 * POST /api/v1/report
 *
 * Saves what the person says about one of their own scans.  Sending it again changes it.
 *
 * @param {number}  scanId      - ID from a scan or a row of the history
 * @param {string}  answer      - 'phishing' | 'genuine' | 'unsure'
 * @param {boolean} mayImprove  - the person agreed that site and path may improve the checks
 * @returns {Promise<ReportResponse>}
 */
async function report(scanId, answer, mayImprove = false) {
  return _request('/report', {
    method: 'POST',
    body:   JSON.stringify({ scan_id: scanId, answer, may_improve: mayImprove }),
  });
}

/**
 * GET /api/v1/history
 *
 * @param {number} [limit=10]           - Max records (1–100)
 * @param {string} [verdictFilter=null] - 'phishing' | 'legitimate' | null
 * @returns {Promise<HistoryResponse>}
 */
async function getHistory(limit = 10, verdictFilter = null) {
  const params = new URLSearchParams({ limit: String(limit) });
  if (verdictFilter) params.set('verdict', verdictFilter);
  return _request(`/history?${params}`);
}

/**
 * GET /api/v1/health
 *
 * It answers 503 when links cannot be checked, with the same JSON, so the body
 * counts and not the status.
 * @returns {Promise<HealthResponse>}
 */
async function getHealth() {
  const response = await fetch(`${BASE}/health`);
  return response.json();
}

// Expose as a module-style global object so non-module HTML scripts can use it
window.PhishAPI = {
  scan, chooseGoogle, report, getHistory, getHealth,
};
