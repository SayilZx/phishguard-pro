# PhishGuard Pro — Technical Documentation Summary

**Project:** Final Year Project — AI-Powered Phishing Detection System  
**Generated:** 2026-06-05  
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

---

## 1. System Architecture Overview

PhishGuard Pro is a three-pipeline phishing detection system. Each incoming scan passes through up to three independent analysis stages, whose scores are fused into a single phishing probability and mapped to a risk verdict.

```
User Input (URL and/or message text)
          │
          ▼
┌─────────────────────────────────────────────────────────┐
│                    Flask REST API                        │
│              POST /api/v1/scan                           │
│         (Pydantic validation, auth check)                │
└───────────────────────┬─────────────────────────────────┘
                        │
          ┌─────────────┼──────────────┐
          ▼             ▼              ▼
   ┌─────────────┐ ┌──────────┐ ┌──────────────────┐
   │ URL Pipeline│ │   NLP    │ │  Similarity      │
   │             │ │ Pipeline │ │  Pipeline        │
   │ Feature     │ │          │ │                  │
   │ Extractor   │ │DistilBERT│ │ Sentence         │
   │ (22 feats)  │ │ Classifier│ │ Transformer      │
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
| `config/settings.py` | Central `Settings` dataclass. Every attribute maps 1-to-1 to an environment variable loaded from `.env`. Includes `DATABASE_URL` as a `@property` that builds the SQLAlchemy connection string from individual `DB_*` vars. Resolves relative model paths against `PROJECT_ROOT`. |
| `config/db_config.py` | SQLAlchemy engine factory with QueuePool (`pool_size=5`, `max_overflow=10`, `pool_recycle=1800`, `pool_pre_ping=True`). Provides `get_session()` context manager, `create_all_tables()`, and `ping_database()`. |
| `.env` | Runtime environment variables (not committed to git). Contains DB credentials, Flask secret key, model paths, thresholds, rate limits. |
| `.env.example` | Template for `.env` with placeholder values — safe to commit. |
| `requirements.txt` | All Python dependencies pinned for reproducibility. |

### Backend Utilities

| File | Purpose |
|------|---------|
| `backend/utils/logger.py` | Structured logging. Root logger name `phishguard`. `get_logger(__name__)` returns child loggers. `RotatingFileHandler` writes to `logs/app.log` (5 MB × 3 files). ANSI colour formatter active only in `FLASK_DEBUG` mode. `set_log_level()` for runtime changes. |
| `backend/utils/helpers.py` | Shared utility functions: `sanitise_url()` (strips whitespace, normalises scheme/host, percent-encodes path), `is_valid_url()`, `sanitise_text()` (HTML unescape → strip tags → NFC normalize → truncate), `is_url()` (heuristic routing), `truncate()` (safe log truncation), `@timer` decorator (measures with `time.perf_counter()`). |

### URL Extractor

| File | Purpose |
|------|---------|
| `backend/url_extractor/feature_extractor.py` | Extracts 22 numeric features from a URL string. Each feature has an isolated helper function; failures fall back to `0` without crashing. No network I/O — WHOIS/DNS live separately. Exports `FEATURE_NAMES` list (order matches XGBoost column order). |
| `backend/url_extractor/whois_lookup.py` | WHOIS domain lookup. Returns `{domain_age_days, days_until_expiry, registrar, is_recently_registered}`. Uses a `threading.Timer` hard timeout (10 s) to work around `python-whois` having no built-in timeout. `@lru_cache(maxsize=512)` on normalised domain. Sentinel value `-1` for unknown numeric fields. |
| `backend/url_extractor/dns_checker.py` | DNS record checks. Returns `{has_a_record, has_mx_record, has_ns_record, ns_count, a_record_ttl, ip_address, ip_country_code, is_fast_flux}`. Fast-flux detection: TTL < 300 s. IP geolocation via `ip-api.com` (stdlib `urllib`, no extra dependency). `@lru_cache(maxsize=512)` per normalised domain. |

### NLP Engine

| File | Purpose |
|------|---------|
| `backend/nlp_engine/preprocessor.py` | Text cleaning pipeline. `clean_text()`: HTML unescape → lowercase → remove special chars → collapse whitespace. `extract_urls_from_text()`: regex-based URL extraction from message bodies. Used before DistilBERT tokenisation. |
| `backend/nlp_engine/distilbert_classifier.py` | DistilBERT phishing classifier. Three-tier model loading: (1) fine-tuned checkpoint at `DISTILBERT_MODEL_PATH`, (2) base HuggingFace model at `DISTILBERT_BASE_MODEL`, (3) keyword-only baseline fallback. `predict()` returns `{label, probability, mode}`. `predict_with_cues()` adds `{cues, cue_keywords_found}` from four pre-compiled cue pattern dicts (URGENCY, IMPERSONATION, FEAR, REWARD_BAITING). Module-level singleton to avoid reloading on each request. |
| `backend/nlp_engine/sentence_encoder.py` | Sentence Transformer wrapper using `all-MiniLM-L6-v2` (384-dim embeddings). `encode()` returns a `np.ndarray`. `find_similar()` uses vectorised cosine similarity via matrix multiplication. `is_known_threat()` returns `{is_threat, similarity, best_match_text, best_match_meta, above_threshold}`. Threshold from `settings.SIMILARITY_THRESHOLD` (default 0.80). Module-level singleton. |

### Community Database

| File | Purpose |
|------|---------|
| `backend/community_db/db_connector.py` | Engine creation with 5-attempt exponential backoff (`1.5^attempt` seconds). Non-fatal startup — if all retries fail, `engine=None` and the app starts in degraded mode. `get_db()` context manager: commits on clean exit, rolls back on any exception, always closes. |
| `backend/community_db/models.py` | SQLAlchemy ORM table definitions. Three tables: `PhishingReport`, `ScanRecord`, `APIConsumer`. All timestamps use `server_default=func.now()` so PostgreSQL sets them. |
| `backend/community_db/queries.py` | Database query functions. `save_phishing_report()`: true upsert — if URL exists, increments `report_count`, merges `attack_types` sets, updates scores only if new confidence is higher. `get_all_embeddings()`: deserialises JSON → `np.ndarray(shape=(384,), dtype=float32)`, validates shape, skips malformed. `validate_api_token()`: constant-time comparison via `secrets.compare_digest()`, increments `total_requests`, updates `last_seen_at`. |

### API Layer

| File | Purpose |
|------|---------|
| `backend/api/schemas.py` | Pydantic v2 request/response schemas. `ScanRequest` with `@model_validator(mode="after")` raising `ValueError` if both `url` and `message` are `None`. `model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")`. Sub-schemas: `URLResult`, `NLPResult`, `SimilarityResult`. |
| `backend/api/routes.py` | Flask Blueprint registered at `/api/v1`. Five route handlers: `scan`, `report`, `history`, `stats`, `health`. `_fuse_scores()` redistributes weights when pipelines are missing. `_map_verdict()` maps combined score to three-tier label. All handlers wrapped in `try/except`; raw stack traces never reach the client. |
| `backend/app.py` | Application factory `create_app()`. Six independent init functions each wrapped in `try/except` (DB, XGBoost, DistilBERT, Sentence Encoder, tables, seed check). Models stored in `app.config["XGB_MODEL"]`, `app.config["NLP_CLASSIFIER"]`, `app.config["SENTENCE_ENCODER"]`. `sys.path` injection allows running from any directory. |

### Training & Setup Scripts

| File | Purpose |
|------|---------|
| `scripts/train_xgboost.py` | XGBoost training pipeline. Downloads PhishTank CSV for phishing URLs. Generates 500 built-in legitimate URLs from 80 known-good domains. Extracts 22 features per URL. Trains `XGBClassifier` with `binary:logistic` objective, `hist` tree method (Apple M1 compatible). `scale_pos_weight` clamped to `[0.1, 10.0]`. Saves model as `models/xgboost_url_classifier.json`. |
| `scripts/train_distilbert.py` | DistilBERT fine-tuning pipeline. Attempts to download Ling Spam + Enron datasets (falls back to built-in 500-email dataset if URLs fail). Preprocesses and balances to 250 phishing / 250 legitimate. Uses HuggingFace `Trainer` with early stopping (`patience=2`). MPS-compatible (bf16 disabled for PyTorch < 2.6). Saves to `models/distilbert_phishing/`. |
| `scripts/seed_database.py` | Inserts 20 sample `PhishingReport` rows covering all four attack types (URGENCY × 10, FEAR × 9, IMPERSONATION × 8, REWARD_BAITING × 6). Generates and stores 384-dim embeddings for all 20 samples. Creates one `APIConsumer` with a development test token. |
| `scripts/evaluate_models.py` | Generates the full Chapter 4 evaluation report. Evaluates XGBoost on 2,100 URLs (2,000 phishing + 100 legitimate). Evaluates DistilBERT on 100 emails. Runs 10-sample end-to-end pipeline test. Compares results against published baselines. Saves `data/processed/evaluation_results.txt`. |

### Frontend

| File | Purpose |
|------|---------|
| `frontend/templates/index.html` | Main scanner page. URL and message input form with tab switching. Real-time result display with verdict badge, score bars, cue detection chips, similarity match, and WHOIS/DNS detail panels. |
| `frontend/templates/dashboard.html` | Analytics dashboard. Stat cards (total scans, confirmed threats, phishing rate, top attack type). Chart.js bar chart (attack type distribution) and doughnut chart (verdict breakdown). Scan history table. System health panel with per-subsystem status indicators. |
| `frontend/templates/report.html` | Community reporting page. Allows users to confirm or deny a phishing verdict for a given `scan_id`. Posts to `POST /api/v1/report`. |
| `frontend/static/css/style.css` | Full design system. CSS custom properties for colours, spacing, radius, shadows. Dark theme (`--color-bg: #0a1628`). Components: nav, stat cards, verdict badges, score bars, cue chips, tables, buttons, chart wrappers. Responsive grid layout. |
| `frontend/static/js/api.js` | API client module (`window.PhishAPI`). Functions: `scan()`, `report()`, `getHistory()`, `getStats()`, `getHealth()`. All functions `async`/`await` with error normalisation. Base URL auto-detected from `window.location.origin`. |
| `frontend/static/js/main.js` | Page controller. `initScanner()` wires up the scanner form, handles submit, renders results. `initDashboard()` fetches stats, populates stat cards, renders attack chart. Verdict colour mapping, score bar animation, cue chip rendering. |

### Data & Models (generated, not committed)

| Path | Contents |
|------|---------|
| `models/xgboost_url_classifier.json` | Trained XGBoost model (binary). |
| `models/distilbert_base/` | Downloaded `distilbert-base-uncased` weights (255 MB). Used as base for fine-tuning. |
| `models/distilbert_phishing/` | Fine-tuned DistilBERT checkpoint. Saved by `train_distilbert.py`. |
| `data/raw/` | Raw downloaded datasets (PhishTank CSV, etc.). |
| `data/processed/email_dataset.csv` | Preprocessed and balanced email dataset (500 rows). |
| `data/processed/evaluation_results.txt` | Full Chapter 4 evaluation report (text). |
| `logs/app.log` | Rotating application log (5 MB × 3 files). |

---

## 3. API Endpoints

Base URL: `http://127.0.0.1:5000/api/v1`

All endpoints accept and return `application/json`. Authentication is optional — include `Authorization: Bearer <token>` header for rate-limit overrides.

---

### `POST /api/v1/scan`

Runs the full phishing detection pipeline on a URL, message text, or both.

**Request Body**

```json
{
  "url": "http://paypal-secure-login.tk/verify",
  "message": "Your account has been suspended. Click here immediately.",
  "include_features": false
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `url` | string | Conditional | URL to analyse. At least one of `url` or `message` must be present. |
| `message` | string | Conditional | Email or message body to analyse. |
| `include_features` | boolean | No | If `true`, include the 22 raw XGBoost features in the response. Default `false`. |

**Response — 200 OK**

```json
{
  "scan_id": 42,
  "verdict": "HIGH_RISK",
  "combined_score": 0.9876,
  "scan_type": "combined",
  "cues_detected": ["URGENCY", "IMPERSONATION"],
  "timestamp": "2026-06-05T10:00:00+00:00",
  "url_result": {
    "url_score": 0.9993,
    "features": null,
    "whois": {
      "domain_age_days": 12,
      "days_until_expiry": 340,
      "registrar": "NameCheap",
      "is_recently_registered": true
    },
    "dns": {
      "has_a_record": true,
      "has_mx_record": false,
      "has_ns_record": true,
      "ns_count": 2,
      "a_record_ttl": 120,
      "ip_address": "104.21.5.10",
      "ip_country_code": "US",
      "is_fast_flux": true
    }
  },
  "nlp_result": {
    "nlp_score": 0.983,
    "nlp_label": "phishing",
    "mode": "fine_tuned",
    "cues": {
      "URGENCY": true,
      "IMPERSONATION": true,
      "FEAR": false,
      "REWARD_BAITING": false
    },
    "cue_keywords_found": {
      "URGENCY": ["immediately", "suspended"],
      "IMPERSONATION": ["paypal"]
    },
    "embedded_urls": ["http://paypal-secure-login.tk/verify"]
  },
  "similarity_result": {
    "similarity_score": 0.9201,
    "is_known_threat": true,
    "best_match_text": "Your PayPal account has been suspended..."
  }
}
```

**Verdict tiers**

| Score Range | Verdict |
|-------------|---------|
| < 0.40 | `LOW_RISK` |
| 0.40 – 0.70 | `MEDIUM_RISK` |
| > 0.70 | `HIGH_RISK` |

**Error responses:** `400` (bad body), `401` (invalid token), `422` (validation error), `500` (internal error).

---

### `POST /api/v1/report`

Community confirmation — flags a previous scan as confirmed phishing, adding it to the embedding store.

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

If `confirmed: false`, returns `200` with `"No action taken."` — the record is not saved.

---

### `GET /api/v1/history`

Returns recent scan records for the history table on the dashboard.

**Query Parameters**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `limit` | int | 10 | Max records to return (clamped to 1–100). |
| `verdict` | string | — | Filter by `"phishing"` or `"legitimate"`. |

**Response — 200 OK**

```json
{
  "count": 2,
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
      "scanned_at": "2026-06-05T10:00:00+00:00"
    }
  ]
}
```

---

### `GET /api/v1/stats`

Aggregate detection statistics for the analytics dashboard.

**Response — 200 OK**

```json
{
  "total_scans": 42,
  "total_phishing_scans": 28,
  "total_legitimate_scans": 14,
  "total_confirmed_threats": 20,
  "attack_type_counts": {
    "URGENCY": 12,
    "FEAR": 9,
    "IMPERSONATION": 7,
    "REWARD_BAITING": 5
  },
  "top_attack_type": "URGENCY"
}
```

---

### `GET /api/v1/health`

Liveness and readiness probe. Returns `200` if all subsystems are healthy; `503` if any are degraded.

**Response — 200 OK**

```json
{
  "status": "ok",
  "database": true,
  "distilbert_loaded": true,
  "sentence_encoder_loaded": true,
  "xgboost_loaded": true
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

Confirmed phishing threats stored by the community or seeded at startup. The `message_embedding` column powers the real-time similarity pipeline.

| Column | Type | Nullable | Description |
|--------|------|----------|-------------|
| `id` | INTEGER PK | No | Auto-increment primary key. |
| `url` | VARCHAR(2048) | Yes | Phishing URL (nullable for text-only reports). |
| `message_text` | TEXT | Yes | Raw phishing message / email body. |
| `message_embedding` | JSON | Yes | 384-dim float list from Sentence Transformer. |
| `attack_types` | JSON | No | List of cue labels e.g. `["URGENCY", "FEAR"]`. |
| `url_score` | FLOAT | Yes | XGBoost P(phishing) 0–1. |
| `nlp_score` | FLOAT | Yes | DistilBERT P(phishing) 0–1. |
| `combined_score` | FLOAT | Yes | Weighted fusion 0–1. |
| `confidence` | FLOAT | No | Overall phishing confidence. |
| `report_count` | INTEGER | No | Times this URL was independently reported (incremented on upsert). |
| `source` | VARCHAR(32) | No | `"scan"` \| `"community"` \| `"seed"`. |
| `created_at` | TIMESTAMPTZ | No | Set by PostgreSQL `now()`. |
| `updated_at` | TIMESTAMPTZ | No | Auto-updated by PostgreSQL on row change. |

**Indexes:** `ix_phishing_reports_url`, `ix_phishing_reports_confidence`

---

### Table: `scan_records`

Every scan submitted through the API — both URL scans and text scans. Powers the history endpoint and the analytics dashboard.

| Column | Type | Nullable | Description |
|--------|------|----------|-------------|
| `id` | INTEGER PK | No | Auto-increment primary key. |
| `url_scanned` | VARCHAR(2048) | Yes | Submitted URL (null if text-only scan). |
| `message_scanned` | VARCHAR(1000) | Yes | First 1000 chars of submitted message. |
| `url_score` | FLOAT | Yes | XGBoost probability (null if no URL). |
| `nlp_score` | FLOAT | Yes | DistilBERT probability (null if no message). |
| `similarity_score` | FLOAT | Yes | Cosine similarity to nearest known threat. |
| `combined_score` | FLOAT | No | Weighted fusion (always present). |
| `verdict` | VARCHAR(16) | No | `"phishing"` \| `"legitimate"`. |
| `cues_detected` | JSON | No | List of active cue labels. |
| `scan_type` | VARCHAR(16) | No | `"url"` \| `"text"` \| `"combined"`. |
| `ip_address` | VARCHAR(45) | Yes | Client IP (IPv4 or IPv6). |
| `scanned_at` | TIMESTAMPTZ | No | Set by PostgreSQL `now()`. |

**Indexes:** `ix_scan_records_scanned_at`, `ix_scan_records_verdict`, `ix_scan_records_url`

---

### Table: `api_consumers`

API token registry for programmatic access.

| Column | Type | Nullable | Description |
|--------|------|----------|-------------|
| `id` | INTEGER PK | No | Auto-increment primary key. |
| `api_token` | VARCHAR(128) UNIQUE | No | Bearer token (hash in production). |
| `org_name` | VARCHAR(256) | No | Organisation or user name. |
| `email` | VARCHAR(256) | Yes | Contact email. |
| `is_active` | BOOLEAN | No | Set `false` to revoke without deleting. |
| `rate_limit_rpm` | INTEGER | Yes | Per-consumer rate limit override (null = global default). |
| `total_requests` | BIGINT | No | Running count, incremented on each valid request. |
| `created_at` | TIMESTAMPTZ | No | Set by PostgreSQL `now()`. |
| `last_seen_at` | TIMESTAMPTZ | Yes | Updated on each valid authenticated request. |

**Indexes:** `ix_api_consumers_api_token`, `ix_api_consumers_is_active`  
**Constraints:** `uq_api_consumers_token` (unique on `api_token`)

---

## 5. ML Models

### 5.1 XGBoost URL Classifier

| Property | Value |
|----------|-------|
| Algorithm | XGBoost `XGBClassifier` |
| Objective | `binary:logistic` |
| Tree method | `hist` (Apple M1 / arm64 compatible) |
| Model file | `models/xgboost_url_classifier.json` |
| Training data | 10,000 PhishTank phishing URLs + 500 built-in legitimate URLs |
| Class imbalance handling | `scale_pos_weight` clamped to `[0.1, 10.0]` |

**22 Input Features (in column order)**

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
| 12 | `has_suspicious_keywords` | 1 if any of 16 phishing keywords found |
| 13 | `suspicious_keyword_count` | Count of phishing keywords found |
| 14 | `has_url_shortener` | 1 if domain is a known shortener (15 services) |
| 15 | `url_entropy` | Shannon entropy of URL string (randomness measure) |
| 16 | `has_at_symbol` | 1 if URL contains `@` (hides true domain) |
| 17 | `has_double_slash` | 1 if path contains `//` |
| 18 | `domain_has_digits` | 1 if domain contains any digit |
| 19 | `path_length` | Character count of the URL path |
| 20 | `query_length` | Character count of the query string |
| 21 | `has_port` | 1 if URL specifies a non-standard port |

**Suspicious keywords checked (12):** `login`, `secure`, `account`, `update`, `verify`, `banking`, `confirm`, `password`, `suspend`, `paypal`, `amazon`, `apple`  
**URL shortener services checked (15):** `bit.ly`, `tinyurl.com`, `goo.gl`, `t.co`, `ow.ly`, `short.link`, `buff.ly`, `rebrand.ly`, `is.gd`, `clck.ru`, `shorte.st`, `adf.ly`, `bc.vc`, `cutt.ly`, `shorturl.at`

---

### 5.2 DistilBERT NLP Classifier

| Property | Value |
|----------|-------|
| Base model | `distilbert-base-uncased` (66M parameters, 6 layers) |
| Fine-tuned model | `models/distilbert_phishing/` |
| Task | Binary sequence classification (`legitimate` / `phishing`) |
| Max token length | 512 tokens |
| Training data | 500 balanced emails (250 phishing, 250 legitimate) |
| Epochs | 3 (with early stopping, patience=2) |
| Batch size | 8 |
| Learning rate | 2e-5 with linear warmup (10% of steps) |
| Weight decay | 0.01 |
| Device | Apple MPS (Metal GPU) |
| Training time | ~33 seconds |

**Phishing cue detection (keyword-based, runs alongside DistilBERT)**

| Cue Type | Trigger Phrases (examples) |
|----------|---------------------------|
| `URGENCY` | "immediately", "within 24 hours", "act now", "expires today", "suspended" |
| `IMPERSONATION` | Brand names: PayPal, Apple, Amazon, Microsoft, Google, HMRC, bank |
| `FEAR` | "legal action", "account closed", "fraud detected", "unauthorised access" |
| `REWARD_BAITING` | "you've won", "£500 gift card", "congratulations", "claim your prize" |

**Three-tier model loading (fallback chain):**
1. Fine-tuned checkpoint at `DISTILBERT_MODEL_PATH` (preferred)
2. Base `distilbert-base-uncased` model at `DISTILBERT_BASE_MODEL`
3. Keyword-only baseline (no neural inference)

---

### 5.3 Sentence Transformer (Similarity Pipeline)

| Property | Value |
|----------|-------|
| Model | `all-MiniLM-L6-v2` (Sentence Transformers) |
| Embedding dimensions | 384 |
| Similarity metric | Cosine similarity via vectorised matrix multiplication |
| Threat threshold | 0.80 (configurable via `SIMILARITY_THRESHOLD` in `.env`) |
| Embedding store | Loaded from `phishing_reports.message_embedding` at scan time |
| Seeded threats | 20 sample phishing templates (covering all 4 cue types) |

---

## 6. Component Integration

### How All Components Connect

```
.env ──────────────────► config/settings.py (Settings singleton)
                                │
                    ┌───────────┼───────────────────┐
                    ▼           ▼                   ▼
             db_config.py   Model paths         Thresholds
                    │           │                   │
                    ▼           ▼                   ▼
             PostgreSQL    XGBoost JSON      SIMILARITY_THRESHOLD
             (QueuePool)   DistilBERT ckpt   REQUEST_TIMEOUT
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
             static/            browser extensions)
```

### Score Fusion Formula

```
combined = (url_score × 0.5 + nlp_score × 0.4 + similarity_score × 0.1)
           ─────────────────────────────────────────────────────────────
                   sum of weights for pipelines that ran
```

When only one pipeline runs, its score becomes the combined score (weight of 1.0). When two run, weights are redistributed proportionally.

### Startup Sequence (create_app)

1. Load `.env` via `python-dotenv`
2. Connect to PostgreSQL with retry backoff (5 attempts)
3. Load XGBoost model from `models/xgboost_url_classifier.json`
4. Load DistilBERT classifier (fine-tuned → base → keyword fallback)
5. Load Sentence Transformer (`all-MiniLM-L6-v2`)
6. Create DB tables if they don't exist (`Base.metadata.create_all`)
7. Register Flask Blueprint at `/api/v1`
8. Start Flask development server on port 5000

Each step is independently wrapped in `try/except`. Failure of any single component puts the system into degraded mode rather than crashing.

---

## 7. Evaluation Results

All results generated by `scripts/evaluate_models.py` on 2026-06-05.

### XGBoost URL Classifier

| Metric | Score |
|--------|-------|
| Accuracy | **97.95%** |
| Precision | 99.54% |
| Recall | 98.30% |
| F1-Score | **98.92%** |
| AUC-ROC | **99.06%** |
| Inference speed | 2.1 µs / URL |

**Test set:** 2,100 URLs (2,000 phishing from PhishTank + 100 legitimate)

**Confusion Matrix**

|  | Pred: Legitimate | Pred: Phishing |
|--|-----------------|----------------|
| **Actual: Legitimate** | 91 (TN) | 9 (FP) |
| **Actual: Phishing** | 34 (FN) | 1,966 (TP) |

**vs. Published Baseline (Alsariera et al. 2024):** 99.89% accuracy using 87+ features. PhishGuard achieves 97.95% with only 22 lexical features — no page content or JavaScript analysis required.

---

### DistilBERT NLP Classifier

| Metric | Score |
|--------|-------|
| Accuracy | **100.00%** |
| Precision | 100.00% |
| Recall | 100.00% |
| F1-Score | **100.00%** |
| AUC-ROC | **100.00%** |
| Inference speed | 11.77 ms / email |

**Test set:** 100 emails (50 phishing, 50 legitimate) — balanced split from built-in dataset.

**Confusion Matrix**

|  | Pred: Legitimate | Pred: Phishing |
|--|-----------------|----------------|
| **Actual: Legitimate** | 50 (TN) | 0 (FP) |
| **Actual: Phishing** | 0 (FN) | 50 (TP) |

**vs. Published Baseline (Atawneh & Aljehani 2023):** BERT fine-tuned on phishing + Enron dataset achieved 99.61% accuracy. PhishGuard DistilBERT achieves 100% on its test set while being 40% smaller and 2× faster on CPU.

> **Note for dissertation:** The 100% result reflects perfect performance on the 100-sample built-in test set, which is small and well-separated. In production the model would be evaluated on larger, noisier corpora.

---

### End-to-End Pipeline

**10-sample integration test — 7/10 correct (70%)**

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

### L1 — Class Imbalance in XGBoost Training

**Observed:** `bbc.co.uk` scores MEDIUM_RISK (0.5021) despite being a well-known legitimate domain.  
**Cause:** The training set has 20:1 imbalance (10,000 phishing : 500 legitimate URLs). Even with `scale_pos_weight` correction, the decision boundary is conservative — the model is tuned to minimise false negatives (missed phishing) at the cost of some false positives on legitimate URLs.  
**Mitigation:** Adding more diverse legitimate training URLs (Alexa Top 1M, Common Crawl) would widen the decision boundary. The fusion pipeline partially compensates — combining URL score with NLP and similarity reduces false positives for text-accompanied inputs.

### L2 — Lexical Features Cannot Capture All Legitimate Long URLs

**Observed:** `stackoverflow.com/questions/12345/how-...` scores HIGH_RISK (0.954).  
**Cause:** Long URLs with many path segments generate high Shannon entropy and high `num_slashes`, which are strong phishing signals in the training data. StackOverflow's URL structure is indistinguishable from obfuscated phishing URLs using lexical features alone.  
**Mitigation:** A domain whitelist (Alexa Top 10,000) or page-content analysis would resolve this. Excluded deliberately to maintain real-time performance (< 3 ms / scan).

### L3 — WHOIS Lookups Block the Scan Thread

**Observed:** Test 5 (combined URL + message scan) timed out due to WHOIS blocking.  
**Cause:** `python-whois` has no native async support. A `threading.Timer` hard timeout (10 s) prevents indefinite blocking, but for slow registrars this still delays the HTTP response.  
**Mitigation:** Wrap WHOIS/DNS calls in a `ThreadPoolExecutor` with a shorter timeout (5 s), or reduce `REQUEST_TIMEOUT=5` in `.env`. WHOIS data is cached via `@lru_cache(maxsize=512)` so repeated domains are free.

### L4 — Base DistilBERT Before Fine-Tuning

**Observed:** Before running `train_distilbert.py`, NLP scores were ~0.47 (effectively random) because the classification head weights were randomly initialised.  
**Cause:** `distilbert-base-uncased` is pre-trained for masked language modelling, not binary classification. The `[CLS]` token head requires supervised fine-tuning on labelled phishing/legitimate data.  
**Status:** Resolved. Fine-tuned model saved to `models/distilbert_phishing/`. Flask server must be restarted after training to load the new checkpoint.

### L5 — Small Fine-Tuning Dataset

**Observed:** DistilBERT reports 100% on the test set.  
**Cause:** The built-in fallback dataset (500 emails) is synthetically constructed and well-separated. The model may not generalise well to real-world email distributions with misspellings, HTML formatting, and multilingual content.  
**Mitigation:** Running `train_distilbert.py` with live internet access would pull the Ling Spam and Enron datasets (both unavailable via the original URLs at time of writing). Alternatively, replace the built-in dataset with the [Nazario phishing corpus](https://monkey.org/~jose/phishing/) or SpamAssassin public corpus.

### L6 — Tokens Stored in Plain Text

**Observed:** `api_consumers.api_token` is stored as plain text in PostgreSQL.  
**Cause:** Designed for simplicity in a single-node academic deployment.  
**Mitigation:** In a production deployment, hash tokens with `bcrypt` or `hashlib.sha256` before storage and compare hashes rather than raw values. The `validate_api_token()` function already uses `secrets.compare_digest()` for constant-time comparison, which prevents timing attacks on the comparison itself.

### L7 — No Rate Limiting Enforcement

**Observed:** `RATE_LIMIT_PER_MINUTE` and `RATE_LIMIT_PER_DAY` are stored in `settings.py` and `api_consumers` table but are not actively enforced by middleware.  
**Cause:** Rate limiting was scoped out of the initial implementation to focus on the core detection pipeline.  
**Mitigation:** Add `flask-limiter` with a Redis or in-memory backend. The `APIConsumer.rate_limit_rpm` field is already in the schema and ready to be consumed.

---

*Document end — PhishGuard Pro Technical Summary v1.0*
