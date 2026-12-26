# PhishGuard Pro — Technical Documentation Summary

**Project:** Final Year Project — AI-Powered Phishing Detection System  
**Generated:** 2026-06-05 · **Updated:** 2026-12-26 (security hardening)  
**Stack:** Python 3.10 · Flask · XGBoost · DistilBERT · Sentence Transformers · PostgreSQL 16

---

## Table of Contents

1. [System Architecture Overview](#1-system-architecture-overview)
2. [Complete File Reference](#2-complete-file-reference)
3. [API Endpoints](#3-api-endpoints)
4. [Database Schema](#4-database-schema)
5. [ML Models](#5-ml-models)
6. [Component Integration](#6-component-integration)
7. [Evaluation Results](#7-evaluation-results)
8. [Known Limitations](#8-known-limitations)
9. [Security and Operation](#9-security-and-operation)

---

## 1. System Architecture Overview

PhishGuard Pro is a three-pipeline phishing detection system. Each incoming scan passes through up to three analysis stages, whose scores are fused into a single phishing probability and mapped to a risk verdict.

A verdict is only given when a trained model analysed the input. If neither requested check could run, the API answers `503` and saves nothing. The similarity score alone never produces a verdict: a message is compared with known threats only after the message check has completed.

```
User Input (URL and/or message text)
          │
          ▼
┌─────────────────────────────────────────────────────────┐
│                    Flask REST API                        │
│              POST /api/v1/scan                           │
│   (token check → rate limit → Pydantic validation)       │
└───────────────────────┬─────────────────────────────────┘
                        │
          ┌─────────────┼──────────────┐
          ▼             ▼              ▼
   ┌─────────────┐ ┌──────────┐ ┌──────────────────┐
   │ URL Pipeline│ │   NLP    │ │  Similarity      │
   │             │ │ Pipeline │ │  Pipeline        │
   │ Feature     │ │          │ │                  │
   │ Extractor   │ │DistilBERT│ │ Sentence         │
   │ (23 feats)  │ │ Classifier│ │ Transformer      │
   │     +       │ │          │ │ (cosine vs DB)   │
   │ XGBoost     │ │          │ │                  │
   │ Classifier  │ │          │ │                  │
   └──────┬──────┘ └────┬─────┘ └────────┬─────────┘
          │  url_score  │ nlp_score       │ similarity_score
          │  (weight:   │ (weight: 0.4)   │ (weight: 0.1)
          │   0.5)      │                 │
          └─────────────┴─────────────────┘
                        │
                        ▼
              Weighted Score Fusion
          combined = Σ(score × weight) / Σ(active_weights)
          (similarity can raise this score, never lower it)
                        │
                        ▼
              Verdict Mapping
          < 0.40  → LOW_RISK
          0.40–0.70 → MEDIUM_RISK
          > 0.70  → HIGH_RISK
                        │
                        ▼
              Save ScanRecord to PostgreSQL
                        │
                        ▼
              Return ScanResponse (JSON)
```

---

## 2. Complete File Reference

### Configuration

| File | Purpose |
|------|---------|
| `config/settings.py` | Central `Settings` dataclass, read from environment variables and `.env`. `DATABASE_URL` is built from the `DB_*` values. `validate()` refuses unsafe settings at start-up (see section 9). |
| `config/db_config.py` | A second SQLAlchemy engine with `get_session()`, `create_all_tables()` and `ping_database()`. No other file in the repository imports it; the application uses `backend/community_db/db_connector.py`. |
| `.env` | Runtime environment variables (not committed to git). Contains DB credentials, Flask secret key, model paths, thresholds, rate limits. |
| `.env.example` | Lists every variable `settings.py` reads, with placeholder values only — safe to commit. |
| `requirements.txt` | Python dependencies, pinned. `requirements-dev.txt` adds pytest. |

### Backend Utilities

| File | Purpose |
|------|---------|
| `backend/utils/logger.py` | Logging. Root logger name `phishguard`. Writes to the console and to `logs/app.log` (5 MB, 3 older files kept). Colours only when `FLASK_DEBUG` is on. `describe_exception()` names an error by type and place, without its message, because messages can quote user input. |
| `backend/utils/helpers.py` | Shared helpers. `extract_hostname()` returns the host a browser would connect to: `http://google.com:80@evil.com` and `http:///evil.com` both give `evil.com`. International names are returned in ASCII form (IDNA 2008), and other spellings of an IPv4 address (one number, hexadecimal, octal or shortened) in the normal dotted form. `is_internal_host()` recognises private names and addresses. `loggable_host()` reduces a URL to its host for log lines. Also `sanitise_url()`, `is_valid_url()`, `sanitise_text()`, `is_url()`, `truncate()` and the `@timer` decorator. |

### URL Extractor

| File | Purpose |
|------|---------|
| `backend/url_extractor/feature_extractor.py` | Extracts 23 numeric features from a URL string (its own comments still say 22). A feature that fails is recorded as `0`. No network access. Exports `FEATURE_NAMES`, the model's column order. |
| `backend/url_extractor/whois_lookup.py` | WHOIS lookup of the real hostname. Returns `{domain_age_days, days_until_expiry, registrar, is_recently_registered}`; `-1`, or an empty registrar, means unknown. Internal names and addresses are not looked up. Runs in a thread and stops waiting after 4 s. Results are cached per domain (`lru_cache`, 512 entries). |
| `backend/url_extractor/dns_checker.py` | DNS lookups of the real hostname (A, MX and NS records, up to 5 s each). Returns `{has_a_record, has_mx_record, has_ns_record, ns_count, a_record_ttl, ip_address, ip_country_code, is_fast_flux}`. Fast-flux flag: TTL < 300 s. Internal names and addresses are not looked up, and if a public name points to an internal address, `ip_address` and `ip_country_code` are left empty. The country comes from a local GeoLite2-Country file named in `GEOLITE2_DB_PATH`; without one it is an empty string. No geolocation service is contacted. Results are cached per domain (`lru_cache`, 512 entries). |

### NLP Engine

| File | Purpose |
|------|---------|
| `backend/nlp_engine/preprocessor.py` | `clean_text()`: HTML unescape → strip HTML → Unicode NFC → remove control characters → collapse whitespace (lowercase only on request). `extract_urls_from_text()` finds URLs in message bodies. |
| `backend/nlp_engine/distilbert_classifier.py` | DistilBERT phishing classifier. Loads the fine-tuned checkpoint at `DISTILBERT_MODEL_PATH`. Without one it uses a keyword score and reports `mode: "keyword_baseline"`, which the API does not accept as an analysis. The untrained base model is never used for scores. `predict_with_cues()` also reports the cues found (URGENCY, IMPERSONATION, FEAR, REWARD_BAITING). |
| `backend/nlp_engine/sentence_encoder.py` | Sentence Transformer wrapper (`all-MiniLM-L6-v2`, 384 dimensions). Uses `models/sentence_transformer/` if present, otherwise loads the model by name from the Hugging Face Hub. `is_known_threat()` gives the closest stored threat by cosine similarity. Threshold: `SIMILARITY_THRESHOLD` (default 0.80). |

### Community Database

| File | Purpose |
|------|---------|
| `backend/community_db/db_connector.py` | Database engine and sessions. Connects on demand with a 3 s connect timeout, so the app can start without a database and recovers when it returns. `get_db()` commits on success and rolls back on any error. `init_db()` creates missing tables, one process at a time, and reports when an older schema needs migrating. |
| `backend/community_db/models.py` | ORM table definitions: `PhishingReport`, `ScanRecord`, `APIConsumer`. |
| `backend/community_db/queries.py` | Database queries. Tokens: `hash_api_token()`, `create_api_consumer()`, `validate_api_token()` (looks up the SHA-256 hash). Ownership: `get_recent_scans()` and `get_owned_scan()` return only the caller's scans; `claim_scan_report()` records the answer on a scan in one atomic update. `save_phishing_report()` adds a report. If the URL is already stored, it raises the count once per token owner and never replaces a stored embedding. |

### API Layer

| File | Purpose |
|------|---------|
| `backend/api/schemas.py` | Pydantic v2 request and response models. Unknown fields are rejected, and so are URLs without a usable host. |
| `backend/api/routes.py` | The five API routes and their rate limits. `_check_url()` and `_check_message()` return a result only when a trained model ran. `_fuse_scores()` re-weights the scores that exist. |
| `backend/api/auth.py` | Token check that runs before the rate limiter and before the body is read. Every API route is protected unless listed as public; only `/health` is. |
| `backend/extensions.py` | The shared rate limiter. Counts per token owner on protected routes and per IP address on public ones. |
| `backend/app.py` | Application factory `create_app()`: checks the settings, then sets up CORS, the proxy setting, authentication, rate limiting, security headers, database, models, routes and error handlers. |

### Training & Setup Scripts

| File | Purpose |
|------|---------|
| `scripts/train_xgboost.py` | Trains the XGBoost model on phishing URLs from PhishTank (up to 10,000) and a built-in list of legitimate URLs, using an 80/20 split. `scale_pos_weight` is kept between 0.1 and 10.0. Saves `models/xgboost_url_classifier.json`. |
| `scripts/train_distilbert.py` | Fine-tunes DistilBERT. Tries to download two email datasets; if both fail it uses a built-in set of 10 sentences repeated 50 times (500 rows). Saves to `models/distilbert_phishing/`. |
| `scripts/seed_database.py` | Inserts 20 sample `PhishingReport` rows (URGENCY × 10, FEAR × 9, IMPERSONATION × 8, REWARD_BAITING × 6; a row can have several). Creates one development consumer with a random token, printed once. Safe to run again; a later run adds missing embeddings for the sample URLs, even if a user reported the URL first, if the Sentence Transformer is available. |
| `scripts/create_token.py` | Issues an API token (`--org`, optional `--email` and `--rpm`) and prints it once. |
| `scripts/migrate_database.py` | Updates a database made by an older version (see section 9). |
| `scripts/evaluate_models.py` | Writes the Chapter 4 evaluation report to `data/processed/evaluation_results.txt`, replacing the file. Also prints the score of always guessing the larger class, and how many test emails repeat training emails. |

### Frontend

| File | Purpose |
|------|---------|
| `frontend/templates/index.html` | Main scanner page: token box, scan form with tabs, result card, recent scans and statistics. |
| `frontend/templates/dashboard.html` | Dashboard: token box, statistics, two charts, scan history and system health. |
| `frontend/templates/result.html` | Full details of the last scan in this tab, with a button to confirm a high-risk result as phishing. |
| `frontend/templates/_token_box.html` | The token box shared by the three pages. |
| `frontend/static/css/style.css` | Styles, with light and dark themes. |
| `frontend/static/js/api.js` | API client (`window.PhishAPI`). Keeps the token in `sessionStorage`, so it is gone when the tab closes, and turns 401, 429 and 503 answers into plain messages. |
| `frontend/static/js/main.js` | Page logic: token box, scan form, results, history, charts and theme. Partial scans are marked in the result and in both history lists. Saving a different token reloads the page, so nothing from the previous token stays on it. |

### Data & Models (`models/`, `data/raw/` and logs are not committed)

| Path | Contents |
|------|---------|
| `models/xgboost_url_classifier.json` | Trained XGBoost model (binary). |
| `models/distilbert_base/` | Optional local copy of `distilbert-base-uncased`, the starting point for fine-tuning. |
| `models/distilbert_phishing/` | Fine-tuned DistilBERT checkpoint. Saved by `train_distilbert.py`. |
| `data/raw/` | Raw downloaded datasets (PhishTank CSV, etc.). |
| `data/processed/email_dataset.csv` | Email dataset: 500 rows, but only 10 different sentences, each repeated 50 times. |
| `data/processed/evaluation_results.txt` | Original evaluation record of 2026-06-05, kept unchanged. Read it together with section 7. |
| `logs/app.log` | Application log. |

---

## 3. API Endpoints

Base URL: `http://127.0.0.1:5000/api/v1`

The API returns JSON, and `POST` bodies must be JSON.

**Authentication.** `/scan`, `/report`, `/history` and `/stats` need an API token:

```
Authorization: Bearer <token>
```

"Bearer" may be in any letter case. The token is checked before the request body is read. Only `/health` is public. Create a token with `scripts/create_token.py`.

**Rate limits** are counted per token owner:

| Limit | Applies to |
|-------|------------|
| `rate_limit_rpm` of the token, or `RATE_LIMIT_PER_MINUTE` (default 30) if it is not set | All protected routes together |
| `RATE_LIMIT_PER_DAY` (default 500) | All protected routes together |
| 10 per minute (only when the token has no `rate_limit_rpm`) and 100 per day | `/scan` |
| 20 per hour | `/report` |

Failed token checks are limited per IP address (`AUTH_FAILURE_LIMIT`, default 20 per minute). A valid token keeps working from an address that is over that limit.

**Errors shared by the protected routes**

| Code | Meaning |
|------|---------|
| `401` | Token missing, malformed, wrong or inactive. The answer has a `WWW-Authenticate` header and does not say which of these it was. |
| `429` | A limit was reached. |
| `503` | The database or the rate-limit store cannot be reached. The request is not let through. |

**Other websites.** Browsers may call the API from another origin only if it is listed in `CORS_ALLOWED_ORIGINS`. The list is empty by default.

---

### `POST /api/v1/scan`

Checks a URL, a message, or both.

**Request Body**

```json
{
  "url": "http://paypal-secure-login.tk/verify",
  "message": "Your PayPal account needs attention. Click here immediately.",
  "include_features": false
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `url` | string | Conditional | URL to analyse (max 2,048 characters). At least one of `url` or `message` must be present. |
| `message` | string | Conditional | Email or message body to analyse (max 10,000 characters). |
| `include_features` | boolean | No | If `true`, include the 23 raw XGBoost features in the response. Default `false`. |

**Response — 200 OK** (example values)

```json
{
  "scan_id": 42,
  "verdict": "HIGH_RISK",
  "combined_score": 0.9921,
  "scan_type": "combined",
  "cues_detected": ["URGENCY", "IMPERSONATION"],
  "timestamp": "2026-06-05T10:00:00+00:00",
  "checks_requested": ["url", "message"],
  "checks_completed": ["url", "message"],
  "checks_failed": [],
  "partial": false,
  "url_result": {
    "url_score": 0.9993,
    "features": null,
    "whois": {
      "domain_age_days": 12,
      "days_until_expiry": 340,
      "registrar": "NameCheap",
      "is_recently_registered": 1
    },
    "dns": {
      "has_a_record": 1,
      "has_mx_record": 0,
      "has_ns_record": 1,
      "ns_count": 2,
      "a_record_ttl": 120,
      "ip_address": "104.21.5.10",
      "ip_country_code": "",
      "is_fast_flux": 1
    }
  },
  "nlp_result": {
    "nlp_score": 0.983,
    "nlp_label": "phishing",
    "mode": "neural",
    "cues": {
      "URGENCY": true,
      "IMPERSONATION": true,
      "FEAR": false,
      "REWARD_BAITING": false
    },
    "cue_keywords_found": {
      "URGENCY": ["immediately"],
      "IMPERSONATION": ["paypal"],
      "FEAR": [],
      "REWARD_BAITING": []
    },
    "embedded_urls": []
  },
  "similarity_result": {
    "similarity_score": 0.9201,
    "is_known_threat": true,
    "best_match_text": null
  }
}
```

**Verdict tiers**

| Score Range | Verdict |
|-------------|---------|
| < 0.40 | `LOW_RISK` |
| 0.40 – 0.70 | `MEDIUM_RISK` |
| > 0.70 | `HIGH_RISK` |

**When a check cannot run**

Only trained models count: XGBoost for the URL, and the fine-tuned DistilBERT for the message. Keyword scores and similarity alone do not count.

- One of two checks ran: `200`, with `partial: true` and the missing check in `checks_failed`. The verdict covers only the part that was checked.
- No requested check ran: `503`. No verdict is given and no scan is saved.

A model score outside 0 to 1 also counts as a failed check. `similarity_result` is `null` when the message check did not complete.

WHOIS and DNS only add details, so a failed lookup is not a failed check. Internal names and addresses, such as `localhost`, `*.local`, `*.internal`, names without a dot and private IP ranges, are not looked up at all. The answer then has the same values as when nothing is found. If a public name points to an internal address, `ip_address` is returned empty.

`ip_country_code` is always empty unless a GeoLite2 file is configured. `best_match_text` is always `null`, because the matched text could be another user's message.

**Other error codes:** `413` (body over 1 MB), `422` (empty, invalid or non-JSON body), `500` (internal error).

---

### `POST /api/v1/report`

Records your answer on one of your own scans. `confirmed: true` adds the threat to the community store.

**Request Body**

```json
{
  "scan_id": 42,
  "confirmed": true
}
```

**Response — 201 Created**

```json
{
  "success": true,
  "message": "Report saved. Thank you for helping protect the community.",
  "report_id": 21
}
```

`confirmed: false` returns `200` and adds nothing to the community store.

Each scan can be answered once, whichever answer was given; a second attempt returns `409`. An unknown scan and another user's scan both return `404`.

A confirmed report stores the URL, the scores, the cue labels and the message embedding in the community store. The embedding is included only if the message check completed for that scan. The message text is not included.

If the URL is already stored, the existing report is updated and its `report_id` is returned. `report_count` goes up only the first time a token owner confirms that URL. A stored embedding is never replaced; only a missing one is filled in.

---

### `GET /api/v1/history`

Returns the caller's own recent scans. Scans made before tokens had owners are not returned to anyone.

**Query Parameters**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `limit` | int | 10 | Max records to return (clamped to 1–100). |
| `verdict` | string | — | Filter by `"phishing"` or `"legitimate"`. |

**Response — 200 OK**

```json
{
  "count": 1,
  "scans": [
    {
      "id": 42,
      "url_scanned": "http://paypal-secure-login.tk/verify",
      "message_scanned": null,
      "url_score": 0.9993,
      "nlp_score": null,
      "similarity_score": null,
      "combined_score": 0.9993,
      "verdict": "phishing",
      "cues_detected": [],
      "scan_type": "url",
      "scanned_at": "2026-06-05T10:00:00+00:00",
      "checks_failed": [],
      "partial": false
    }
  ]
}
```

`checks_failed` lists the checks (`"url"`, `"message"`) that were asked for but not completed, and `partial` is `true` when there is one. `verdict` has only two values here: `"phishing"` when the combined score is 0.70 or more, otherwise `"legitimate"`. For a partial scan it covers only the part that was checked.

---

### `GET /api/v1/stats`

Totals for the dashboard. These are counts over **all** users, not only the caller. No URLs or messages are included.

**Response — 200 OK**

```json
{
  "total_scans": 42,
  "total_phishing_scans": 28,
  "total_legitimate_scans": 14,
  "phishing_rate": 0.6667,
  "total_confirmed_threats": 20,
  "most_common_attack_type": "URGENCY",
  "total_reports": 23
}
```

---

### `GET /api/v1/health`

Public status check. Returns `200` if all subsystems are healthy; `503` if any are degraded.

**Response — 200 OK**

```json
{
  "status": "ok",
  "database": true,
  "distilbert_loaded": true,
  "sentence_encoder_loaded": true,
  "xgboost_loaded": true,
  "version": "1.0.0"
}
```

`status` values: `"ok"` (all healthy) · `"degraded"` (some up) · `"error"` (all down).

---

## 4. Database Schema

**Database:** PostgreSQL 16  
**ORM:** SQLAlchemy 2.x with `declarative_base()`  
**Connection pool:** QueuePool — `pool_size=5`, `max_overflow=10`, `pool_recycle=1800 s`, `pool_pre_ping=True`

---

### Table: `phishing_reports`

Confirmed phishing threats reported by users or inserted by `scripts/seed_database.py`. The `message_embedding` column powers the real-time similarity pipeline.

| Column | Type | Nullable | Description |
|--------|------|----------|-------------|
| `id` | INTEGER PK | No | Auto-increment primary key. |
| `url` | VARCHAR(2048) | Yes | Phishing URL (nullable for text-only reports). |
| `message_text` | TEXT | Yes | Text of the seeded samples. Empty for new user reports; reports made by older versions may still hold text, which the API never returns. |
| `message_embedding` | JSON | Yes | 384-dim float list from Sentence Transformer. |
| `attack_types` | JSON | No | List of cue labels e.g. `["URGENCY", "FEAR"]`. |
| `url_score` | FLOAT | Yes | XGBoost P(phishing) 0–1. |
| `nlp_score` | FLOAT | Yes | DistilBERT P(phishing) 0–1. |
| `combined_score` | FLOAT | Yes | Weighted fusion 0–1. |
| `confidence` | FLOAT | No | Overall phishing confidence. |
| `report_count` | INTEGER | No | Number of different token owners who confirmed this URL, plus 1 for a seeded row. Counts carried over from older versions may be higher, because repeated reports were counted. A report without a URL always gets its own row. |
| `source` | VARCHAR(32) | No | `"scan"` \| `"community"` \| `"seed"`. |
| `created_at` | TIMESTAMPTZ | No | Set by PostgreSQL `now()`. |
| `updated_at` | TIMESTAMPTZ | No | Updated by SQLAlchemy when the row changes. |

**Indexes:** `ix_phishing_reports_url`, `ix_phishing_reports_confidence`

---

### Table: `scan_records`

Every completed scan. The owner can read it through `/history`. Rows are not deleted automatically.

| Column | Type | Nullable | Description |
|--------|------|----------|-------------|
| `id` | INTEGER PK | No | Auto-increment primary key. |
| `url_scanned` | VARCHAR(2048) | Yes | Submitted URL (null if text-only scan). |
| `message_scanned` | VARCHAR(1000) | Yes | First 1000 chars of submitted message. |
| `url_score` | FLOAT | Yes | XGBoost probability (null if the URL check did not run). |
| `nlp_score` | FLOAT | Yes | DistilBERT probability (null if the message check did not run). |
| `similarity_score` | FLOAT | Yes | Cosine similarity to nearest known threat (null if there was no result or the message check did not run). |
| `combined_score` | FLOAT | No | Weighted fusion (always present). |
| `verdict` | VARCHAR(16) | No | `"phishing"` when `combined_score` is 0.70 or more, otherwise `"legitimate"`. |
| `cues_detected` | JSON | No | List of active cue labels. |
| `scan_type` | VARCHAR(16) | No | `"url"` \| `"text"` \| `"combined"`. |
| `ip_address` | VARCHAR(45) | Yes | Client IP (IPv4 or IPv6). |
| `scanned_at` | TIMESTAMPTZ | No | Set by PostgreSQL `now()`. |
| `consumer_id` | INTEGER FK | Yes | Token owner (`api_consumers.id`). Null for scans made before owners existed. |
| `reported_at` | TIMESTAMPTZ | Yes | When the owner answered the report question. Null = not yet. |
| `report_confirmed` | BOOLEAN | Yes | The owner's answer: true = phishing, false = false alarm. Null = not answered yet. |

**Indexes:** `ix_scan_records_scanned_at`, `ix_scan_records_verdict`, `ix_scan_records_url`, `ix_scan_records_consumer_scanned`

---

### Table: `api_consumers`

Token owners. The tokens themselves are not stored.

| Column | Type | Nullable | Description |
|--------|------|----------|-------------|
| `id` | INTEGER PK | No | Auto-increment primary key. |
| `token_hash` | VARCHAR(64) UNIQUE | No | SHA-256 hash of the token, as 64 hex characters. |
| `org_name` | VARCHAR(256) | No | Organisation or user name. |
| `email` | VARCHAR(256) | Yes | Contact email. |
| `is_active` | BOOLEAN | No | Set `false` to revoke without deleting. |
| `rate_limit_rpm` | INTEGER | Yes | Requests per minute for this owner (null = global defaults). |
| `total_requests` | BIGINT | No | Running count, incremented on each valid request. |
| `created_at` | TIMESTAMPTZ | No | Set by PostgreSQL `now()`. |
| `last_seen_at` | TIMESTAMPTZ | Yes | Updated on each valid authenticated request. |

**Indexes:** `ix_api_consumers_is_active`  
**Constraints:** `uq_api_consumers_token_hash` (unique on `token_hash`)

---

## 5. ML Models

### 5.1 XGBoost URL Classifier

| Property | Value |
|----------|-------|
| Algorithm | XGBoost gradient-boosted trees (`xgb.train`) |
| Objective | `binary:logistic` |
| Tree method | `hist` (Apple M1 / arm64 compatible) |
| Model file | `models/xgboost_url_classifier.json` |
| Training data | Evaluated version: 10,000 phishing URLs and 500 built-in legitimate URLs before the 80/20 split. The committed `url_features.csv` now has 10,000 and 1,283. |
| Class imbalance handling | `scale_pos_weight` clamped to `[0.1, 10.0]` |

**23 input features (in column order)**

| # | Feature | Description |
|---|---------|-------------|
| 0 | `url_length` | Total character count of the URL |
| 1 | `domain_length` | Character count of the domain/netloc |
| 2 | `has_ip_address` | 1 if host is a raw IPv4 address |
| 3 | `has_https` | 1 if scheme is `https` |
| 4 | `has_http` | 1 if scheme is `http` |
| 5 | `num_dots` | Count of `.` characters in URL |
| 6 | `num_hyphens` | Count of `-` characters in URL |
| 7 | `num_underscores` | Count of `_` characters in URL |
| 8 | `num_slashes` | Count of `/` characters in URL |
| 9 | `num_special_chars` | Count of `@`, `%`, `=`, `?`, `&` |
| 10 | `num_digits` | Count of digit characters in URL |
| 11 | `num_subdomains` | Number of subdomain levels |
| 12 | `has_suspicious_keywords` | 1 if any of 16 keywords is found |
| 13 | `suspicious_keyword_count` | Count of phishing keywords found |
| 14 | `has_url_shortener` | 1 if domain is a known shortener (15 services) |
| 15 | `url_entropy` | Shannon entropy of URL string (randomness measure) |
| 16 | `has_at_symbol` | 1 if URL contains `@` (hides true domain) |
| 17 | `has_double_slash` | 1 if path contains `//` |
| 18 | `domain_has_digits` | 1 if the main domain label contains a digit |
| 19 | `path_length` | Character count of the URL path |
| 20 | `query_length` | Character count of the query string |
| 21 | `has_port` | 1 if URL specifies a non-standard port |
| 22 | `has_free_hosting` | 1 if the host is on a known free hosting platform (29 listed) |

**Suspicious keywords checked (16):** `login`, `verify`, `secure`, `bank`, `update`, `confirm`, `account`, `password`, `signin`, `webscr`, `ebayisapi`, `click`, `free`, `lucky`, `service`, `access`  
**URL shortener services checked (15):** `bit.ly`, `tinyurl.com`, `goo.gl`, `t.co`, `ow.ly`, `short.link`, `buff.ly`, `rebrand.ly`, `is.gd`, `clck.ru`, `shorte.st`, `adf.ly`, `bc.vc`, `cutt.ly`, `shorturl.at`

---

### 5.2 DistilBERT NLP Classifier

| Property | Value |
|----------|-------|
| Base model | `distilbert-base-uncased` (66M parameters, 6 layers) |
| Fine-tuned model | `models/distilbert_phishing/` |
| Task | Binary sequence classification (`legitimate` / `phishing`) |
| Max token length | 512 tokens |
| Dataset | 500 synthetic rows (250 phishing, 250 legitimate) made of 10 different sentences, split 80/20 into training and test |
| Epochs | 3 (with early stopping, patience=2) |
| Batch size | 8 |
| Learning rate | 2e-5 with linear warmup (10% of steps) |
| Weight decay | 0.01 |
| Device | Apple MPS, CUDA or CPU, whichever is available |

**Phishing cue detection (keyword-based, runs alongside DistilBERT)**

| Cue Type | Trigger Phrases (examples) |
|----------|---------------------------|
| `URGENCY` | "immediately", "within 24 hours", "act now", "expires today", "suspended" |
| `IMPERSONATION` | Names such as PayPal, Apple, Amazon, Microsoft, Google, HMRC; "your bank" |
| `FEAR` | "legal action", "fraud", "unauthorised", "unusual activity" |
| `REWARD_BAITING` | "you've won", "gift card", "congratulations", "claim your" |

**Model loading**
1. Fine-tuned checkpoint at `DISTILBERT_MODEL_PATH`. Only this counts as an analysis.
2. Without it, a keyword score. The API does not accept that score, so the message check is reported as failed.

`DISTILBERT_BASE_MODEL` is used only as the starting point for training.

---

### 5.3 Sentence Transformer (Similarity Pipeline)

| Property | Value |
|----------|-------|
| Model | `all-MiniLM-L6-v2` (Sentence Transformers) |
| Embedding dimensions | 384 |
| Similarity metric | Cosine similarity via vectorised matrix multiplication |
| Threat threshold | 0.80 (configurable via `SIMILARITY_THRESHOLD` in `.env`) |
| Embedding store | Loaded from `phishing_reports.message_embedding` at scan time |
| Seeded threats | 20 sample phishing messages (covering all 4 cue types) |

---

## 6. Component Integration

### How All Components Connect

```
.env ──────────────────► config/settings.py (Settings singleton)
                                │
                    ┌───────────┼───────────────────┐
                    ▼           ▼                   ▼
            db_connector.py Model paths         Thresholds
                    │           │                   │
                    ▼           ▼                   ▼
             PostgreSQL    XGBoost JSON      SIMILARITY_THRESHOLD
             (QueuePool)   DistilBERT ckpt
                    │           │
                    ▼           ▼
            community_db/   backend/nlp_engine/
            db_connector.py distilbert_classifier.py
            models.py       sentence_encoder.py
            queries.py              │
                    │               │
                    └───────┬───────┘
                            ▼
                     backend/api/routes.py
                     (Flask Blueprint /api/v1)
                            │
                    ┌───────┴───────┐
                    ▼               ▼
             POST /scan        GET /health
             POST /report      GET /stats
                               GET /history
                            │
                            ▼
                     backend/app.py
                     create_app() factory
                            │
                            ▼
                     Flask server :5000
                            │
                    ┌───────┴───────┐
                    ▼               ▼
             frontend/          REST clients
             templates/         (curl, Postman,
             static/            scripts)
```

### Score Fusion Formula

```
combined = (url_score × 0.5 + nlp_score × 0.4 + similarity_score × 0.1)
           ─────────────────────────────────────────────────────────────
                   sum of weights for pipelines that ran
```

When only one pipeline runs, its score becomes the combined score. When two run, their weights are scaled up in proportion. Similarity is added only when the message check completed, so a scan where only the URL check ran uses the URL score alone.

Similarity can raise the combined score but never lower it, because a message that does not resemble a known threat is not proof of safety. The score is calculated with and without similarity, and the higher one is used. For example, a message score of 0.42 with a similarity of 0.10 stays at 0.42 (`MEDIUM_RISK`), while 0.38 with a similarity of 0.95 rises to 0.494. A similarity of exactly 0 means "no result" and is not shown or saved.

### Startup Sequence (create_app)

1. Read settings from the environment and `.env`
2. Check the settings; stop if they are unsafe (see section 9)
3. Set up CORS, the proxy setting, the token check, rate limiting and security headers
4. Create missing database tables, and check whether the schema needs migrating
5. Load the XGBoost model, the fine-tuned DistilBERT and the Sentence Transformer
6. Register the API routes at `/api/v1`, the pages and the error handlers

The app also starts when the database or a model is missing. Requests that need the missing part then get `503`, or a partial result, instead of a guessed verdict.

---

## 7. Evaluation Results

These figures come from the original record, `data/processed/evaluation_results.txt`, created on 2026-06-05 and kept unchanged. They were not measured again after the security hardening. The two test sets below are weak, so **neither result shows how accurate the system is on real traffic**.

### XGBoost URL Classifier

**Test set:** 2,100 URLs: 2,000 phishing and 100 legitimate.

**Always guessing "phishing" would score 95.2% accuracy on this test set.** Accuracy therefore says little here. The confusion matrix is more useful: 9 of the 100 legitimate URLs were wrongly flagged.

|  | Pred: Legitimate | Pred: Phishing |
|--|-----------------|----------------|
| **Actual: Legitimate** | 91 (TN) | 9 (FP) |
| **Actual: Phishing** | 34 (FN) | 1,966 (TP) |

| Metric | Recorded score |
|--------|-------|
| Accuracy | 97.95% (always guessing phishing: 95.2%) |
| Precision (phishing) | 99.54% |
| Recall (phishing) | 98.30% |
| F1-Score (phishing) | 98.92% |
| Precision (legitimate) | 0.73 |
| Recall (legitimate) | 0.91 |
| AUC-ROC | 99.06% |

- The legitimate URLs come from a list built into the training script, not from real traffic.
- The record cannot be reproduced from the committed data. It used 100 legitimate test URLs, but `url_features.csv` was later extended to 1,283 legitimate rows.
- The record mentions 22 features and the code now has 23. The model file is not in the repository, so it is not known which version was measured.

The record also lists a published result (Alsariera et al. 2024). It was measured on different data, so the two numbers cannot be compared directly.

---

### DistilBERT NLP Classifier

**This test does not measure real-world accuracy.** The recorded score was perfect (100 of 100), but the test set was 100 built-in synthetic emails, and they are not independent of the training data:

- `scripts/train_distilbert.py` falls back to 10 hand-written sentences, each repeated 50 times.
- `data/processed/email_dataset.csv` holds exactly these 500 rows and 10 different texts.
- The rows are split at random into 400 for training and 100 for testing. Rebuilding that split from the committed file shows that all 100 test emails also appear, word for word, in the training part.

The model was tested on sentences it had already seen. A useful result needs real emails that were not used for training. No such test has been done.

The recorded result should not be compared with published models such as Atawneh & Aljehani (2023), which were tested on other data.

---

### End-to-End Pipeline

**10 hand-written samples — 7 of 10 correct (70%).** Three of the five legitimate samples were flagged as phishing. This test ran the models directly with a 0.5 cut-off; it did not go through the API, WHOIS, DNS or the similarity check.

| # | Input | Expected | Got | Score |
|---|-------|----------|-----|-------|
| ✓ 1 | `paypal-secure-login.tk/verify` | phishing | phishing | 0.999 |
| ✓ 2 | Apple ID locked email | phishing | phishing | 0.983 |
| ✓ 3 | Amazon gift card email | phishing | phishing | 0.967 |
| ✓ 4 | `192.168.1.1/admin/login.php` | phishing | phishing | 0.993 |
| ✓ 5 | Bank unauthorised access email | phishing | phishing | 0.976 |
| ✗ 6 | `bbc.co.uk/news/technology` | legitimate | phishing | 0.502 |
| ✓ 7 | Quarterly sales report email | legitimate | legitimate | 0.052 |
| ✗ 8 | `github.com/login?return_to=...` | legitimate | phishing | 0.549 |
| ✓ 9 | Amazon order confirmation email | legitimate | legitimate | 0.047 |
| ✗ 10 | `stackoverflow.com/questions/...` | legitimate | phishing | 0.954 |

---

## 8. Known Limitations

### L1 — Few legitimate URLs in training and testing

**Observed:** In the 10-sample test, `bbc.co.uk` scored 0.502 and `github.com/login` 0.549, both flagged as phishing at the 0.5 cut-off.  
**Cause:** The evaluated data had 10,000 phishing URLs but only 500 legitimate ones, and the legitimate ones came from a built-in list.  
**Next step:** Train and test on a large, varied and balanced set of real legitimate URLs.

### L2 — Long legitimate URLs can look like phishing

**Observed:** `stackoverflow.com/questions/12345/how-...` scored 0.954.  
**Cause:** The model sees only the text of the URL, such as its length, slashes and entropy. It does not see the page or the reputation of the domain.  
**Next step:** Add domain reputation or page content.

### L3 — The URL model can measure the wrong host

**Observed:** `feature_extractor.py` takes the part of the address before the first `:`. For `http://google.com:80@evil.com` the host features describe `google.com`, although the browser goes to `evil.com`. IPv6 addresses are also cut wrongly.  
**Effect:** Features such as domain length, subdomains, shortener and free hosting can be wrong for these URLs. `has_at_symbol` is still set. WHOIS and DNS are not affected; they use the hostname a browser would use.  
**Next step:** Fix the feature code and retrain the model, because the model was trained with the current behaviour.

`feature_extractor.py` also writes full URLs to the log at DEBUG level, and at WARNING level when a feature fails. The log file can therefore contain everything in a URL, including a user name and password (`http://user:password@host`) and parameters.

### L4 — The email model has not been tested on real emails

**Cause:** See section 7: the training and test emails are the same 10 synthetic sentences.  
**Effect:** Its accuracy on real, varied or non-English email is unknown.  
**Next step:** Retrain and test with a real email collection, keeping test emails out of the training set.

### L5 — WHOIS and DNS slow down a URL scan

**Cause:** Both run during the request: WHOIS waits up to 4 s, and each of the three DNS queries up to 5 s. The limits are constants in the code; `REQUEST_TIMEOUT` is not used.  
**Next step:** Run the lookups in parallel or after the answer. Repeated domains are already cached while the app runs.

WHOIS and DNS results are shown to the user but do not change the score.

### L6 — Community reports are trusted

Any token owner can confirm their own scan as phishing, and nobody reviews it. A false report can raise the similarity score of other users' messages, and with it their combined score. Similarity has a weight of 0.1 in the combined score.

A report cannot replace the message embedding another user stored for the same URL, and one token owner cannot raise the count of a URL more than once. The first stored embedding for a URL is kept. If it came from a misleading message, a later genuine message for that URL is not stored, although the later user's report still counts.

### L7 — Weak similarity can raise a score

A similarity below the threshold is not reported as a known threat, but it still raises the combined score when it is higher than the model score. For example, a message score of 0.30 with a similarity of 0.50 gives 0.34. Similarity never lowers a score.

### L8 — Statistics cover all users

`/stats` shows totals over all token owners. A user can see how many scans exist in total, but not whose they are or what they contain.

### L9 — Dashboard health panel

`/health` returns `503` when any part is missing. The dashboard then shows "Could not reach health endpoint" instead of naming the missing part.

### L10 — A user can find out that something was already reported

`/report` returns the existing `report_id` when the URL is already stored, so an unexpectedly low number shows that the URL was reported before. A `similarity_score` of 1.0 suggests that the same text was already reported. Neither shows who reported it.

---

## 9. Security and Operation

### Tokens

Tokens are random (32 bytes) and shown once by `scripts/create_token.py`. Only the SHA-256 hash is stored, and tokens are not written to the log. A lost token cannot be recovered; issue a new one. To revoke a token, set `is_active` to `false` in `api_consumers`.

### Production start-up

`FLASK_ENV` values other than `development` and `testing` count as production, also when `FLASK_ENV` is missing or empty. Development must be chosen explicitly, as `.env.example` does. Production refuses to start when:

- `FLASK_SECRET_KEY` is empty or one of a few known placeholder values, including the default, or has fewer than 32 characters
- `RATE_LIMIT_STORAGE_URI` is empty or in-memory (use a shared store such as Redis)
- `FLASK_DEBUG` is on
- `CORS_ALLOWED_ORIGINS` contains `*`

The error message names the setting but never shows the key. The app checks only the length, not whether the key is random, so create a random one.

`python backend/app.py` starts Flask's development server on `127.0.0.1`. Use a production WSGI server for a real deployment; none is included in `requirements.txt`. The app does not redirect HTTP to HTTPS, so put it behind a proxy that does, because tokens are sent with every request.

In production, session cookies are marked `Secure`, and answers to HTTPS requests carry `Strict-Transport-Security: max-age=31556926`. Browsers then use only HTTPS for this host for a year, so make sure HTTPS works before you switch to production. Subdomains are not included. Behind a proxy, the header is sent only if the proxy sets `X-Forwarded-Proto: https`. Neither applies in development or testing.

Behind a proxy, set `TRUSTED_PROXY_COUNT` to the number of proxies you run. With the default 0, `X-Forwarded-For` is ignored and every client appears to have the proxy's address.

### Updating an existing database

The app does not change existing tables. With an older database, the protected routes answer `503` until it is migrated.

1. Back up the database and stop the app.
2. Run `python scripts/migrate_database.py`.
3. Start the app again.

The script hashes existing tokens, so they keep working, with one exception: tokens that contain whitespace are no longer accepted. The script lists the consumer ids of these tokens; issue new ones with `scripts/create_token.py`. It also adds the new columns to `scan_records` (`consumer_id`, `reported_at` and `report_confirmed`). It switches off the fixed test token that was published in older source code; issue a new one if you used it. Older scans stay stored but have no owner, so the API does not show them. The changes are made together or not at all, and the script can be run again safely.

**Backups and PostgreSQL archives made before the migration still contain the old tokens in plain text.** Older log files can contain the last 8 characters of rejected tokens and the start of submitted messages. Delete or protect these files, and replace the old tokens if others could have read them.

### What is stored and logged

Scans are stored with the URL, the first 1,000 characters of the message and the client's IP address. Only the token owner can read them through the API; anyone with database access can read them all. Message text is not written to the log. URLs are normally logged as a hostname only; see L3 for the exception. An unhandled error is logged by type and place only, but `FLASK_DEBUG` is for local use only: with it on, Flask shows or prints full error details, which can include submitted text.

---

*Document end — PhishGuard Pro Technical Summary v1.0*
