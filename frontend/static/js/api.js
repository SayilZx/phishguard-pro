/**
 * api.js — PhishGuard Pro API Client
 * ------------------------------------
 * Wraps every fetch() call to the Flask backend.
 * All functions return Promises and throw structured errors on failure.
 *
 * Usage:
 *   import * as API from '/static/js/api.js';
 *   const result = await API.scan({ url: 'http://evil.tk' });
 *
 * Functions:
 *   scan(payload)          POST /api/v1/scan
 *   report(scanId)         POST /api/v1/report
 *   getHistory(limit)      GET  /api/v1/history
 *   getStats()             GET  /api/v1/stats
 *   getHealth()            GET  /api/v1/health
 */

const BASE = '/api/v1';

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
    return 'Your API token was not accepted. Check it and save it again.';
  }
  if (response.status === 429) {
    const wait = parseInt(response.headers.get('Retry-After'), 10);
    return wait > 0
      ? `Too many requests. Try again in ${_formatWait(wait)}.`
      : 'Too many requests. Please wait and try again.';
  }
  if (response.status === 503) {
    return data?.error || 'The service is temporarily unavailable. Please try again shortly.';
  }
  return data?.error || data?.detail || `HTTP ${response.status}`;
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
 * @param {object} [options]    - fetch options (method, body), plus
 *                                `isPublic` for endpoints that need no token
 * @returns {Promise<any>}      - Parsed JSON response body
 */
async function _request(path, options = {}) {
  const { isPublic = false, ...fetchOptions } = options;
  const headers = { 'Content-Type': 'application/json' };

  if (!isPublic) {
    // The token is saved by the token box (initTokenBox in main.js)
    const token = getToken();
    if (!token) throw _apiError(401, 'Enter your API token first.');
    headers['Authorization'] = `Bearer ${token}`;
  }

  const response = await fetch(BASE + path, { ...fetchOptions, headers });

  let data;
  try {
    data = await response.json();
  } catch {
    // Response body is not JSON (e.g. 502 from a proxy)
    throw _apiError(response.status, `Server returned ${response.status} with non-JSON body.`);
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
 * GET /api/v1/stats
 * @returns {Promise<StatsResponse>}
 */
async function getStats() {
  return _request('/stats');
}

/**
 * GET /api/v1/health
 * @returns {Promise<HealthResponse>}
 */
async function getHealth() {
  return _request('/health', { isPublic: true });
}

// Expose as a module-style global object so non-module HTML scripts can use it
window.PhishAPI = {
  scan, report, getHistory, getStats, getHealth,
  getToken, setToken, clearToken,
};
