/**
 * api.js — Tabbas API client
 * --------------------------
 * Every function returns a Promise and throws an Error with a `status` and a
 * plain message when the request fails.
 *
 *   PhishAPI.scan(payload)        POST /api/v1/scan
 *   PhishAPI.report(scanId)       POST /api/v1/report
 *   PhishAPI.getHistory(limit)    GET  /api/v1/history
 *   PhishAPI.getHealth()          GET  /api/v1/health
 */
'use strict';

const BASE = '/api/v1';

/* The server puts the product name in every page; main.js uses this too. */
const PRODUCT_NAME = document.querySelector('meta[name="application-name"]').content;

/* The token lives in sessionStorage: it is gone when the tab is closed. */
const TOKEN_KEY = 'phishguard_api_token';

function getToken()       { return sessionStorage.getItem(TOKEN_KEY) || ''; }
function setToken(token)  { sessionStorage.setItem(TOKEN_KEY, token); }
function clearToken()     { sessionStorage.removeItem(TOKEN_KEY); }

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
    return 'Your token was not accepted. Check it and enter it again.';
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
  const headers = { 'Content-Type': 'application/json' };
  // Saved by the token box (initTokenBox in main.js)
  const token = getToken();
  if (!token) throw _apiError(401, `A token is needed to score a link and to see your scans. The person who runs this ${PRODUCT_NAME} can give you one.`);
  headers['Authorization'] = `Bearer ${token}`;

  const response = await fetch(BASE + path, { ...options, headers });

  let data;
  try {
    data = await response.json();
  } catch {
    // Response body is not JSON (e.g. 502 from a proxy)
    throw _apiError(response.status, `${PRODUCT_NAME} gave an answer we could not read. Please try again.`);
  }

  if (!response.ok) {
    throw _apiError(response.status, _errorMessage(response, data), data?.details || null);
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
 * @returns {Promise<ScanResponse>}
 */
async function scan(payload) {
  if (!payload.url && !payload.message) {
    throw new Error('Provide at least one of: url, message.');
  }
  return _request('/scan', {
    method: 'POST',
    body:   JSON.stringify(payload),
  });
}

/**
 * POST /api/v1/report
 *
 * Confirms a scan result as a genuine phishing threat.
 * Saves to PhishingReport and updates the community embedding store.
 *
 * @param {number}  scanId    - ID from a previous ScanResponse
 * @param {boolean} confirmed - True to confirm; False to mark as false positive
 * @returns {Promise<ReportResponse>}
 */
async function report(scanId, confirmed = true) {
  return _request('/report', {
    method: 'POST',
    body:   JSON.stringify({ scan_id: scanId, confirmed }),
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
  scan, report, getHistory, getHealth,
  getToken, setToken, clearToken,
};
