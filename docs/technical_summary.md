# Tabbas — Technical Documentation Summary

**Project:** Final Year Project — AI-Powered Phishing Detection System  
**Generated:** 2026-06-05 · **Updated:** 2026-12-29 (feedback on results, corrections, daily limits)  
**Stack:** Python 3.11 · Flask · XGBoost · DistilBERT · Sentence Transformers · PostgreSQL 16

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

Tabbas checks links and messages for signs of phishing. Each scan passes through the checks that fit its input. The highest score of the completed checks becomes the risk score, and warning rules can only raise it.

A verdict is only given when a trained model analysed the input. If neither requested check could run, the API answers `503` and saves nothing. Rules and similarity alone never produce a verdict.

**The message model and the Sentence Transformer are off at the moment**, because no committed record approves them (section 5).

```
User Input (URL and/or message text)
          │
          ▼
POST /api/v1/scan   (token check → rate limit → Pydantic validation)
          │
          ├─ URL ──────► link model 3.1 (2.1 as the fallback) → url_score
          │              (WHOIS and DNS details are shown, not scored)
          │
          └─ Message ──► DistilBERT, if approved → nlp_score
                    ├──► its links, up to 300 → the same link model → a score for each link
                    │    (from the text alone: not opened, no WHOIS, no DNS)
                    ├──► rules: misleading link, claimed company, job message
                    └──► Sentence Transformer, if approved:
                         seeded examples and attack stories
          │
          ▼
combined_score = highest of all these scores,
                 lifted to at least 0.40 if a rule or a comparison found something
          │
          ▼
< 0.40 → LOW_RISK     0.40–0.70 → MEDIUM_RISK     > 0.70 → HIGH_RISK
          │
          ▼
Save ScanRecord to PostgreSQL
          │
          ▼
a correction by an admin can show another level (nothing saved changes)
          │
          ▼
return ScanResponse (JSON)
```

---

## 2. Complete File Reference

### Configuration

| File | Purpose |
|------|---------|
| `config/settings.py` | Central `Settings` dataclass, read from environment variables and `.env`. `DATABASE_URL` is built from the `DB_*` values. `validate()` refuses unsafe settings at start-up (see section 9). |
| `config/product.py` | The product name, `PRODUCT_NAME`. The pages, scripts, API messages and start-up log line all read it from here. |
| `config/db_config.py` | A second SQLAlchemy engine with `get_session()`, `create_all_tables()` and `ping_database()`. No other file in the repository imports it; the application uses `backend/community_db/db_connector.py`. |
| `.env` | Runtime environment variables (not committed to git). Contains DB credentials, Flask secret key, model paths, thresholds, rate limits. |
| `.env.example` | Lists every variable that `config/settings.py` and `admin/settings.py` read, with placeholder values only — safe to commit. |
| `requirements.txt` | What the live app needs, with exact versions, also of the packages that these bring in. |
| `requirements-training.txt` | Adds the packages for training and evaluation, such as pandas, PyTorch and transformers. The app starts and checks links without them. |
| `requirements-dev.txt` | Adds pytest and Playwright for the tests. |
| `requirements-server.txt` | For a Linux server with Python 3.11: every package of `requirements.txt` in the same version, gunicorn and greenlet, with the checksums of the wheels for ARM and Intel/AMD. Made by `scripts/lock_server_requirements.py`. |
| `config/private_log.py` | Keeps the words of errors out of the output of a server: whatever libraries, warnings, threads or gunicorn print is cut down to type and place. |
| `config/web_server.py` | The gunicorn settings that both apps share, with the reasons. |
| `deploy/gunicorn_web.py`, `deploy/gunicorn_admin.py` | The gunicorn file of each app: its socket and its threads. |
| `backend/wsgi.py`, `admin/wsgi.py` | The `app` that gunicorn runs. |

### Backend Utilities

| File | Purpose |
|------|---------|
| `backend/utils/logger.py` | Logging. Root logger name `phishguard`. Writes to the console and to `logs/app.log` (5 MB, 3 older files kept), or to the console only with `LOG_TO_FILE=off`. Colours only when `FLASK_DEBUG` is on. `describe_exception()` names an error by type and place, without its message, because messages can quote user input. |
| `backend/utils/helpers.py` | Shared helpers. `extract_hostname()` returns the host a browser would connect to: `http://google.com:80@evil.com` and `http:///evil.com` both give `evil.com`. International names are returned in ASCII form (IDNA 2008), and other spellings of an IPv4 address (one number, hexadecimal, octal or shortened) in the normal dotted form. `is_internal_host()` recognises private names and addresses. `loggable_host()` reduces a URL to its host for log lines. Also `sanitise_url()`, `is_valid_url()`, `sanitise_text()`, `is_url()`, `truncate()` and the `@timer` decorator. |

### URL Extractor

| File | Purpose |
|------|---------|
| `backend/url_extractor/feature_extractor.py` | Extracts 23 numeric features from a URL string from the host a browser would open. A feature that fails is recorded as `0`. `extract_model_features` prepares a URL for the model: without the query and a leading `www.`, and with `https` if no scheme was typed. No network access. Exports `FEATURE_NAMES`, the model's column order. |
| `backend/url_extractor/link_model.py`, `link_text_model.py`, `link_signals.py` | Link model 3: trees on numbers about the link, and a model that reads its characters. `link_signals.reasons()` also words what can be seen in an address, for either model. No network access. |
| `backend/url_extractor/approved_link_model.py` | Loads link model 3 if a committed record approves it (section 5.1). |
| `backend/url_extractor/time_limit.py` | Runs lookups at the same time under one time limit (4 s), and at most 40 of them at once. |
| `backend/url_extractor/url_risk.py` | Converts the raw model output to the app's risk scale and checks that the details file belongs to the model file. |
| `backend/url_extractor/link_notes.py` | One sentence on how to read the level of a short link, a site on shared hosting, a shared file or a low score with a name like a company's. Changes no score. |
| `backend/link_rules/rules.py` | `judge(links, model_scores)`: facts about each link and, if they are approved, the rules for short links, lookalike names, company sites and shared places (section 5.1). Needs no Flask and no network. |
| `backend/link_rules/names_before_at.json` | Well-known names that count before an @ only. No other rule reads them. |
| `backend/link_rules/before_at.py` | Finds text before an @ in the site part of a link, also a disguised @, and writes such a link so that the link model can read it. |
| `backend/link_rules/names.py`, `places.py` | What the rules look for: imitated names; short links, shared places, proven company sites and tricks in links to them. |
| `backend/link_rules/shared_places.json` | Services where anyone can make a page: who runs each, and the evidence. |
| `backend/link_rules/approval.py` | Turns the rules on only if a committed record approves them. |
| `backend/url_extractor/whois_lookup.py` | WHOIS lookup of the real hostname. Returns `{status, domain_age_days, days_until_expiry, registrar, is_recently_registered}`; `-1`, or an empty registrar, means unknown. Internal names and addresses are not looked up. Answers are cached per domain (`lru_cache`, 512 entries), failed lookups are not. |
| `backend/url_extractor/dns_checker.py` | DNS lookups of the real hostname (A, MX and NS records, 3.5 s together). Returns `{status, has_a_record, has_mx_record, has_ns_record, ns_count, a_record_ttl, ip_address, ip_country_code, is_fast_flux}`. Fast-flux flag: TTL < 300 s. Internal names and addresses are not looked up, and if a public name points to an internal address, `ip_address` and `ip_country_code` are left empty. The country comes from a local GeoLite2-Country file named in `GEOLITE2_DB_PATH`; without one it is an empty string. No geolocation service is contacted. Complete answers are cached per domain (`lru_cache`, 512 entries). |

### NLP Engine

| File | Purpose |
|------|---------|
| `backend/nlp_engine/preprocessor.py` | `clean_text()`: HTML unescape → strip HTML → Unicode NFC → remove control characters → collapse whitespace (lowercase only on request). `extract_urls_from_text()` finds URLs in message bodies. |
| `backend/nlp_engine/distilbert_classifier.py` | DistilBERT phishing classifier. Loads the model at `DISTILBERT_MODEL_PATH` if the committed record approves it. Otherwise it uses a keyword score and reports `mode: "keyword_baseline"`, which the API does not accept as an analysis. The untrained base model is never used for scores. `predict_with_cues()` also reports the cues found (URGENCY, IMPERSONATION, FEAR, REWARD_BAITING). |
| `backend/nlp_engine/sentence_encoder.py` | Sentence Transformer wrapper (`all-MiniLM-L6-v2`, 384 dimensions). Loads `models/base/all-MiniLM-L6-v2/` if the committed record turns it on. Never downloads anything. `is_known_threat()` gives the closest stored threat by cosine similarity. Threshold: `SIMILARITY_THRESHOLD` (default 0.80). |
| `backend/nlp_engine/approval.py` | Reads the approval records and compares the checksum of every model file. Its docstring describes both formats. |
| `backend/nlp_engine/attack_stories.py` | Compares a message with invented attack stories and genuine lookalikes. |

### Message Checks

| File | Purpose |
|------|---------|
| `backend/message_checks/links.py` | Finds the links of a message in plain text, HTML and Markdown, also when written like `hxxp` or `[.]`, and unpacks known mail wrappers. No network request. |
| `backend/message_checks/companies.py`, `companies.json` | Compares the words of a link with its address, and each company a message claims to come from with the links. For every domain the list gives the kind of evidence and the date it was checked. It is not complete. |
| `backend/message_checks/user_pages.py`, `user_pages.json` | Tells whether an address is in a place where anyone can make a page, such as `sites.google.com` or a Facebook page. |
| `backend/message_checks/job_requests.py` | Notices job messages that ask to download, install, open or run something. |
| `backend/message_checks/run.py` | Runs these checks, has up to 300 links scored in one batch and words the results. |

### Community Database

| File | Purpose |
|------|---------|
| `backend/community_db/db_connector.py` | Database engine and sessions. Connects on demand with a 3 s connect timeout, so the app can start without a database and recovers when it returns. `get_db()` commits on success and rolls back on any error. `init_db()` creates missing tables, one process at a time, and reports when an older schema needs migrating. |
| `backend/community_db/models.py` | ORM table definitions: `PhishingReport`, `GenuineReport`, `SiteCorrection`, `ScanRecord`, `APIConsumer`, `User`, `UserSession`, `EmailLink`, `KnownBrowser`, `GivenUpAddress`, `LimitHits`. |
| `backend/community_db/queries.py` | Database queries. Tokens: `hash_api_token()`, `create_api_consumer()`, `validate_api_token()` (looks up the SHA-256 hash). Ownership: `get_recent_scans()` and `get_owned_scan()` return only the caller's scans. `save_phishing_report()` adds the seeded examples. |
| `backend/community_db/feedback.py` | What people answer about their own scans: `save_answer()` saves or changes an answer, counts each person once for a link, and `take_back_all()` takes the answers back when scans or an account are deleted. |
| `backend/corrections.py` | What an admin decided about a site: which addresses can be entered, which links a correction holds for, and the words that people see. Used by the API and by the admin site. |

### The check against Google's list

Off by default, and production refuses to switch it on for now. The whole design is in [known_lists.md](known_lists.md).

| File | Purpose |
|------|---------|
| `backend/known_lists/switch.py` | Its settings. A mistake in them turns this check off and nothing else. |
| `backend/known_lists/address.py`, `backend/known_lists/path_words.json` | What may be sent of a link, and for links that programs read differently both places, the browser's first. |
| `backend/known_lists/public.py` | Whether every address of a site is public. |
| `backend/known_lists/keeper.py` | Counts each call before it is made, keeps the limits and makes the call. |
| `backend/known_lists/google.py`, `backend/known_lists/stand_in.py` | The client for Google Web Risk, and invented answers for development and tests. |
| `backend/known_lists/tables.py`, `backend/known_lists/upkeep.py` | Hashes, counts and matches, and once a minute the deletion of what has run out. |
| `backend/known_lists/check.py`, `backend/known_lists/pages.py`, `backend/known_lists/wording.py` | What scans and the history use, the choice of a person, and every text. |

### The CERT Polska Warning List

Off by default, and `on` is refused until there is a job that downloads the list. The whole design is in [known_lists.md](known_lists.md).

| File | What it does |
|---|---|
| `backend/known_lists/cert/switch.py` | Its settings. A mistake in them turns this list off and nothing else. |
| `backend/known_lists/cert/fetch.py` | The download, with the standard library only. Locked: it has never asked the real address. |
| `backend/known_lists/cert/list_file.py` | Checks a list and replaces the file in one step, refuses too large a change, and lets a person accept one. |
| `backend/known_lists/cert/held_back.py`, `backend/known_lists/cert/shared_services.json` | Entries that don't count, because they would hit everybody on a shared service or a company's own site. |
| `backend/known_lists/cert/links.py` | The sites that a link or a message can lead to. |
| `backend/known_lists/cert/reader.py` | The copy in memory, until it is 24 hours old. |
| `backend/known_lists/cert/check.py`, `backend/known_lists/cert/wording.py` | What scans, the history and the admin site use, and every text. |
| `scripts/cert_list.py` | Shows the list in use and a refused one, accepts that one, and makes lists of invented entries. |

### API Layer

| File | Purpose |
|------|---------|
| `backend/api/schemas.py` | Pydantic v2 request and response models. Unknown fields are rejected, and so are URLs without a usable host. |
| `backend/api/routes.py` | The five API routes and their rate limits. `_check_url()` and `_check_message()` return a result only when a trained model ran. A link inside a message is scored from its text only. |
| `backend/api/guidance.py` | Decides once whether we are not sure about a result, and words what people can do about it, for `guidance` in `/scan` and `/history`. The pages show it as it is. While a list of somebody else has the link, `backend/known_lists/on_a_list.py` does this. All approved texts are in [wording.md](wording.md). |
| `backend/api/reasons.py` | Words everything that is told about a scan, for `reasons` in `/scan` and `/history`. The pages show that list as it is. |
| `backend/community_db/shared_link.py` | Shortens a reported link to its site and path. |
| `backend/api/combine.py` | The combined score and the floors of the warning rules, with their reasons. |
| `backend/api/auth.py` | Finds out who sent a request, before the rate limiter and before the body is read. A bearer token or a session is accepted. Every API route is protected unless listed as public; only `/health` is. |
| `backend/extensions.py` | The shared rate limiter. Counts per account or token on protected routes and per IP address on public ones. |
| `backend/limit_hits.py` | Counts for each day how often a limit refused a request. Collected in memory and written in the background at most every 5 seconds. |
| `backend/open_pages.py` | Keeps the landing page, About, Credits and the privacy page open while the rate-limit store or the database is down, and counts their visitors in memory for that time. |
| `backend/app.py` | Application factory `create_app()`: checks the settings, then sets up CORS, the proxy setting, authentication, rate limiting, security headers, database, models, routes and error handlers. |

### Accounts

| File | Purpose |
|------|---------|
| `backend/accounts/pages.py` | The account pages and what their forms do. |
| `backend/accounts/store.py` | Reads and writes accounts, email links, known browsers and account tokens. Changes to one account wait for each other. |
| `backend/accounts/sessions.py`, `cookies.py`, `csrf.py` | Sessions, the three cookies, and the protection of forms against other websites. |
| `backend/accounts/passwords.py` | Password rules, scrypt, and the list in `common_passwords/`. |
| `backend/accounts/invitations.py` | Makes, reserves, uses up and cancels invitations, for as long as signing up needs one. |
| `backend/accounts/limits.py`, `keyed.py` | Limits for sign-up, sign-in, reset and emails. Accounts are counted under their number, addresses under a keyed hash. |
| `backend/accounts/jobs.py`, `background.py` | Work done after the answer, so that its time tells nothing about an address. |
| `backend/accounts/mail.py` | Sends the emails, or saves them in `MAIL_FOLDER` during development. |

### Admin Site

An app of its own (section 9). The public app never imports it.

| File | Purpose |
|------|---------|
| `admin/app.py` | `create_app()` and the start on `127.0.0.1`: host check, headers, error pages. |
| `admin/settings.py` | The `ADMIN_*` settings, the checks for production, and the keys that development makes for itself. |
| `admin/log_file.py` | Sends the log lines of this app to `logs/admin.log`, or to the console only with `LOG_TO_FILE=off`. |
| `admin/models.py` | The tables of the admin site and the triggers that protect the action log. |
| `admin/pages.py` | The routes. A new one needs a session unless it is listed as public. |
| `admin/changes.py` | Every change goes through `run()`: one transaction with its log entry. Also signing in. |
| `admin/codes.py`, `tries.py`, `sessions.py`, `names.py` | Codes from an authenticator app and recovery codes, limits, sessions, and the rules for names and passwords. |
| `admin/forms.py` | Cookies, protection of the forms, reasons and other fields. |
| `admin/lookups.py`, `text.py`, `health.py` | What the pages show, invisible characters made visible, and the state of the public site. |
| `admin/templates/`, `admin/static/` | The pages. They have no scripts. |

### Training & Setup Scripts

| File | Purpose |
|------|---------|
| `scripts/build_url_dataset.py` | `download`, `pages` and `build`: fetches the URL sources, removes repeated and conflicting rows and splits by registered domain and time. Never opens a URL from the data. |
| `scripts/train_xgboost.py` | `check` looks for shortcuts in the data; `train` trains the XGBoost model and chooses the risk cut-offs on the validation set. Cannot read the test set. Saves `models/xgboost_url_classifier.json`. |
| `scripts/evaluate_url_model.py` | The one test of version 2, kept as a record. It needs the feature code of commit `49d427f`. |
| `scripts/evaluate_url_model_v2_1.py` | The one fresh test of version 2.1. Refuses to run again once a result is recorded. |
| `scripts/build_url_dataset_v3.py` | Builds the data of version 3: collects links, reserves the new test first, then splits by registered domain and time. `check` repeats the shortcut and leakage checks. Never opens a link from the data. |
| `scripts/train_url_model_v3.py` | `compare` tries text models and mixes, `train` trains version 3 and chooses its cut-offs on validation data. Cannot read the new test. |
| `scripts/url_plan_v3.py` | The measurements of the test plan, for validation and for the test. |
| `scripts/evaluate_url_model_v3.py` | The one test of versions 2.1 and 3.1 together. Refuses to run again, or if anything in the lock file has changed. |
| `scripts/evaluate_link_rules.py` | Test 1 of the plan for everyday links: the link rules with version 3.1. `lock` divides the sealed links and records every checksum, `test` runs once. |
| `scripts/evaluate_link_rules_1_1.py` | The test of link rules 1.1 against 1.0, on invented tricks and on links without the trick. `lock` takes the file with the tricks and records every checksum, `test` runs once. `link_rules_answers.py` is its helper that runs one version. |
| `scripts/evaluate_everyday_links.py` | Test 2 of the same plan: a new link model against version 3.1. Needs the result of test 1 and a lock of its own. `dry-run` uses validation links only. |
| `scripts/committed_files.py` | Checks that files are committed as they are. |
| `scripts/everyday_split.py` | Which sealed link belongs to which of the two tests, and the checks that make each usable once. |
| `scripts/collect_site_records.py` | Study of website age: asks the registries when a site name was registered. Not part of the score. |
| `scripts/fresh_test_sites.py` | The ordinary sites of the fresh test, fixed before the test. |
| `scripts/url_metrics.py` | Measurements and confidence intervals shared by the URL training and evaluation scripts. |
| `scripts/train_message_model.py` | Trains the message model that could be approved. Does not train while the shortcut check of the data has failed. |
| `scripts/train_distilbert.py` | The first training script, kept as a record and replaced by `train_message_model.py`. Its data falls back to 10 sentences repeated 50 times. Saves to `models/distilbert_phishing/` and stops if that folder already holds anything. Its output is never approved for the app. |
| `scripts/seed_database.py` | Inserts 20 sample `PhishingReport` rows (URGENCY × 10, FEAR × 9, IMPERSONATION × 8, REWARD_BAITING × 6; a row can have several). Creates one development consumer with a random token, printed once. Safe to run again; a later run adds missing embeddings for the sample URLs, even if a user reported the URL first, if the Sentence Transformer is available. |
| `scripts/measure_checks.py` | Prints the time per check and the memory used. |
| `scripts/approve_link_model.py` | Writes the approval record of link model 3 (section 5.1). |
| `scripts/approve_link_rules.py` | Writes the approval record of the link rules (section 5.1). |
| `scripts/create_token.py` | Issues an API token (`--org`, optional `--email` and `--rpm`) and prints it once. |
| `scripts/admin_accounts.py` | Makes and looks after admins, in Terminal only (section 9). |
| `scripts/check_models.py` | Compares the five model files of the live app and the approved code with the committed checksums. `--folder` looks somewhere else, `--list` prints the five names. Needs no package. |
| `scripts/check_health.py` | Asks the running app over its Unix socket whether it is ready with the approved versions. Needs no package. |
| `scripts/migrate_database.py` | Updates a database made by an older version (see section 9). |
| `scripts/evaluate_models.py` | Writes the Chapter 4 evaluation report to `data/processed/evaluation_results.txt`, replacing the file. For the URL model it repeats the recorded test results. Also prints how many test emails repeat training emails. |

### Frontend

| File | Purpose |
|------|---------|
| `frontend/templates/base.html` | Header, footer and head shared by all pages. |
| `frontend/templates/index.html` | Landing page (`/`): link reader, examples, test results and what is kept. |
| `frontend/templates/check.html` | Scan page (`/check`): scan form, result and recent scans. "Message" and "Both" say "Coming soon" unless `/health` reports that an approved DistilBERT is loaded. |
| `frontend/templates/history.html` | The caller's own scans (`/history`), with a filter by risk level. `/dashboard` redirects here. |
| `frontend/templates/result.html` | Every check of the last result in this tab (`/result`). |
| `frontend/templates/privacy.html` | What is stored and what is looked up outside the app (`/privacy`). |
| `frontend/templates/too_many.html` | Shown with status 429 after the same page was loaded more than 60 times in a minute. The API answers in JSON. |
| `frontend/templates/_app_scripts.html` | The script list shared by the check, scans and result pages. |
| `frontend/templates/sign_up.html`, `sign_in.html`, `account.html` and the other account pages | One template for each account page. `problem.html` shows errors that have no form. |
| `frontend/static/css/style.css` | Styles for all pages. |
| `frontend/static/js/link.js` | Finds the real site in a link, in the browser and without a network request. Gives the same site as the backend. |
| `frontend/static/js/landing.js` | The link reader and the animations of the landing page. |
| `frontend/static/js/api.js` | API client (`window.PhishAPI`). Uses the session of the signed-in person with a CSRF token, and turns 401, 429 and 503 answers into plain messages. |
| `frontend/static/js/google.js`, `frontend/templates/_google_question.html` | Only while the check against Google's list is in use: the question, the choice, and the end of a warning on an open page. |
| `frontend/static/js/session.js` | Runs on every page. Removes a token that an older version saved, and drops the last result when another person or nobody is signed in. Keeps a typed link in this tab for up to 1 hour while somebody signs in. |
| `frontend/static/js/account.js` | Takes the code of an email link out of the address, and helps with the account forms. |
| `frontend/static/js/main.js` | Page logic of the check, scans and result pages. Adds text only as text, never as HTML. Partial scans are marked everywhere. |
| `frontend/static/vendor/tldts-icann-7.0.0/` | Public Suffix List library for `link.js`, unchanged. See `CREDITS.md` for this, the font and the photo. |

### Data & Models (`models/`, `data/raw/` and logs are not committed)

| Path | Contents |
|------|---------|
| `models/xgboost_url_classifier.json` | Trained XGBoost model, version 2.1. |
| `models/xgboost_url_classifier.details.json` | Its checksum, features and risk cut-offs. The app needs this file. |
| `models/url_model_v3.1.details.json`, `url_model_v3.1_trees.json`, `url_model_v3.1_text.safetensors` | Link model 3.1: inputs, weights and cut-offs, the trees, and the model that reads characters. |
| `models/distilbert_base/` | Optional local copy of `distilbert-base-uncased`, the starting point for fine-tuning. |
| `models/message_model_v1/` | Default place of the message model (`DISTILBERT_MODEL_PATH`). Loaded only with an approval record. |
| `models/distilbert_phishing/` | Output of the old `scripts/train_distilbert.py`. Never approved and not used by the app. |
| `data/raw/` | Raw downloaded datasets. `url_v2/` holds the URL dataset and the lists of mistakes. |
| `data/processed/url_dataset_v2.json` | Sources, dates, checksums and counts of the URL dataset. No URLs. |
| `data/processed/url_shortcut_check.json` | Differences between the classes and the score of every feature alone. |
| `data/processed/url_model_v2.1.json` | Settings, cut-offs and validation results of URL model 2.1. `url_shortcut_check_v2.1.json` is its shortcut check. |
| `data/processed/url_evaluation_v2.1.json` | The one fresh test of model 2.1, next to version 2. |
| `data/processed/url_fresh_test_v2.1.json` | Sources, counts and site names of the fresh test. No URLs from the data. |
| `data/processed/url_model_v2_cutoffs.json` | Cut-offs for version 2 by the rule of 2.1, for the comparison. |
| `data/processed/url_model_v2.json` | Settings, thresholds and validation results of version 2. |
| `data/processed/url_evaluation_v2.json` | The one test of version 2. |
| `data/processed/url_evaluation_v3.json` | The one test of versions 2.1 and 3.1 on the same links. |
| `data/processed/url_test_plan_v3.json`, `url_lock_v3.1.json` | The rules of that test, written before it, and the checksums it depended on. |
| `data/processed/url_model_v3_approval.json` | The approval record of version 3.1. |
| `data/processed/url_model_v3.1.json` | Settings, cut-offs and validation results of version 3.1. `url_design_v3.json` and `url_signals_v3.json` hold the comparisons behind the design. |
| `data/processed/url_dataset_v3.1.json`, `url_dataset_v3.json` | Counts, dates and checksums of its data. `url_shortcut_check_v3.1.json` is the shortcut and leakage check. |
| `data/processed/site_records_check_v3.json` | Results of the website age study. |
| `data/link_sources_v3.json` | Every source of links that was looked at, with the words of its licence and the decision. |
| `data/processed/url_features.csv` | Data of the earlier URL model, kept for the comparison. |
| `data/processed/email_dataset.csv` | Email dataset: 500 rows, but only 10 different sentences, each repeated 50 times. |
| `data/processed/evaluation_results.txt` | Original evaluation record of 2026-06-05, kept unchanged. Read it together with section 7. |
| `logs/app.log` | Application log. |

---

## 3. API Endpoints

Base URL: `http://127.0.0.1:5000/api/v1`

The API returns JSON, and `POST` bodies must be JSON.

**Authentication.** `/scan`, `/report`, `/history` and `/stats` need an API token, or the session of a signed-in person:

```
Authorization: Bearer <token>
```

"Bearer" may be in any letter case. The token is checked before the request body is read. Only `/health` is public. Create a token on the account page, or one without an account with `scripts/create_token.py`.

If a request has an `Authorization` header, its cookies are ignored. A `POST` with a session also needs the CSRF token of the page in the header `X-CSRF-Token`; without it the answer is `403`.

**Rate limits** are counted per account, for the website and all of its tokens together, or per token if it has no account. A new email address does not start them anew (section 9):

| Limit | Applies to |
|-------|------------|
| `rate_limit_rpm` of the token, or `RATE_LIMIT_PER_MINUTE` (default 30) if it is not set. For an account, at least the checks per minute that an admin set | All protected routes together |
| `RATE_LIMIT_PER_DAY` (default 500), plus every check a day above 100 that an admin allowed | All protected routes together |
| 10 per minute, or what an admin set for the account (only when the token has no `rate_limit_rpm`) | `/scan` |
| 100 per day, or what an admin set for the account or the key | `/scan` |
| 20 per hour and 50 per day | `/report` |

The limits per minute and per day do not depend on each other. A check that one of them refuses does not count for the other limit of `/scan`. When an admin changes a daily limit, the checks of that day are counted from zero again.

Failed token checks are limited per IP address (`AUTH_FAILURE_LIMIT`, default 20 per minute). A valid token keeps working from an address that is over that limit.

**Errors shared by the protected routes**

| Code | Meaning |
|------|---------|
| `401` | Token or session missing, malformed, wrong, ended or inactive. The answer has a `WWW-Authenticate` header and does not say which of these it was. |
| `403` | A `POST` with a session has no valid CSRF token, or an admin has paused the account. A token of a paused account gets `401`, like an unknown one. |
| `429` | A limit was reached. |
| `503` | The database or the rate-limit store cannot be reached. The request is not let through. |

**Page security.** The `Content-Security-Policy` header lets the pages load scripts, styles, fonts, images and data only from the app itself. Inline scripts and styles are blocked, and no other site can show the pages in a frame.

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
  "guidance": null,
  "url_result": {
    "url_score": 0.9993,
    "features": null,
    "whois": {
      "status": "completed",
      "domain_age_days": 12,
      "days_until_expiry": 340,
      "registrar": "NameCheap",
      "is_recently_registered": 1
    },
    "dns": {
      "status": "completed",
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
  },
  "checks": {
    "url": {"status": "completed", "score": 0.9993, "verdict": "HIGH_RISK",
            "reasons": ["The link model found strong warning signs in the address."]},
    "message_links": {"status": "not_run", "score": null, "verdict": null,
                      "reasons": ["No links were found in the message."]}
  },
  "reasons": ["The link model found strong warning signs in the address.", "The site name has the name PayPal together with a word such as ..."],
  "warnings": [],
  "message_links": {"found": 0, "checked": 0, "not_checked": 0, "limit": 300, "links": []},
  "notices": ["Links behind words or buttons are lost when a message is copied as plain text. ..."],
  "model_versions": {"url": "3.1", "message": "1.0", "attack_stories": null, "link_rules": "1.0"},
  "link_signs": ["The site name has the name PayPal together with a word such as “login” or “support”. This address is not one of the PayPal sites that we know, but our list is not complete."],
  "link_note": null,
  "destination_hidden": false,
  "link_service": null,
  "link_company": null,
  "link_site_of": null,
  "link_model_score": 0.9993,
  "link_rules": [],
  "own_verdict": "HIGH_RISK",
  "correction": null,
  "shares": {
    "phishing": "paypal-secure-login.tk/verify",
    "genuine": "paypal-secure-login.tk/verify"
  }
}
```

The example shows how an answer looks with an approved message model, and leaves out some entries of `checks`. While the model is off, `nlp_result` and `similarity_result` are `null`.

**Fields added for the message checks.** Every earlier field keeps its name, type and place. `combined_score` is no longer a weighted average (section 6).

| Field | Meaning |
|-------|---------|
| `checks` | Result of each check: `url`, `message`, `message_links`, `link_text`, `claimed_company`, `run_request`, `community_reports`, `attack_stories`. Each has `status` (`completed`, `failed` or `not_run`), `score`, `verdict` and `reasons`. Without a result, `verdict` is `null` and `reasons` says why. Rules have no score, and never say `LOW_RISK`. |
| `reasons` | Every reason that the pages show, in the same words. First the reasons of the checks that say `MEDIUM_RISK` or `HIGH_RISK`, and a sentence if the result is `MEDIUM_RISK` with links that were not checked. Then what we noticed in the address, the message and the registration of the site, which is no proof. To tell the two apart, read `checks.<name>.reasons` for why, and `link_signs` for what we noticed in the address. **Changed:** the list used to be empty for `LOW_RISK`. Now it holds what we noticed, so use `verdict` to tell the level. Each row of `/history` has the reasons that can be read again from what is saved. |
| `warnings` | Rules that found something: `LINK_TEXT_MISMATCH`, `COMPANY_MISMATCH` or `RUN_REQUEST`, with a text. |
| `message_links` | Links found in the message, how many were checked and not checked, the limit (300), and the result of each chosen link. `null` without a message. |
| `notices` | What was not checked, and what the result does not mean. |
| `model_versions` | Version of each model, `null` when it is off. `url` is the link model that scored every link of this scan. `link_rules` has "preview" in it if they are only tried out. |
| `link_signs` | What can be seen in the submitted address, in plain words. These are facts, not proof and not the reasons for the score: the model does not tell which of them mattered. An empty list means that nothing was noticed, `null` that there was no link or that the list could not be made. |
| `link_note` | How to read the level of the submitted link, or `null`. It is set for a warning on a short link, a start page on shared hosting or a shared file, because genuine ones often get a warning too, and for a low score when the name is like that of a listed company. It changes no score. Each row of `/history` has it as well. |
| `destination_hidden` | `true` if the submitted link is a short link, so that nobody can tell where it goes. `null` without a link. Also in each row of `/history` and for each link of `message_links`. |
| `link_service` | `{name, run_by, what}` if anyone can make a page in this place, else `null`. `run_by` is `null` if we do not know who runs it. Also in `/history`; for a link in a message the field is called `service`. |
| `link_company` | `{name, site}` if the link is on a proven site of a listed company and has no trick in it, else `null`. Also in `/history`. |
| `link_site_of` | `{name, site}` instead of `link_company` if the site is a proven one of a listed company, but the link has something in it that may lead elsewhere, or a user may have made the page. Then `link_note` says so for a warning. Also in `/history`. |
| `link_model_score` | Score of the link model alone. `url_result.url_score` is the score after the link rules. |
| `link_rules` | Link rules that changed the score: `short_link`, `shared_place`, `company_site`, `lookalike`, `words_before_at`. Empty while the rules are off. |

`checks_requested`, `checks_completed` and `checks_failed` still describe only the two main checks. `partial` is also `true` when a link in the message was not checked, because it was above the limit or could not be scored. The result is then at least `MEDIUM_RISK`, and `message_links.not_checked` gives the number. The history does not keep this number: there, `partial` covers only the two main checks.

**Verdict tiers**

| Score Range | Verdict |
|-------------|---------|
| < 0.40 | `LOW_RISK` |
| 0.40 – 0.70 | `MEDIUM_RISK` |
| > 0.70 | `HIGH_RISK` |

**When a check cannot run**

Only trained models count: a link model for the URL, and an approved DistilBERT for the message. Keyword scores, rules, similarity and the links inside a message do not count, so a message sent alone gets `503` while the message model is off.

- One of two checks ran: `200`, with `partial: true` and the missing check in `checks_failed`. The verdict covers only the part that was checked. If the message model is off, the links and rules of the message are still checked and can raise the result.
- No requested check ran: `503`. No verdict is given and no scan is saved.

A model score outside 0 to 1 also counts as a failed check. `similarity_result` is `null` when the message check did not complete.

WHOIS and DNS only add details, so a failed lookup is not a failed check, and no lookup changes a score. Each has a `status`:

| `status` | Meaning |
|---|---|
| `completed` | There is an answer. |
| `partial` | DNS only: some of the questions were answered. |
| `failed` | Could not be checked: too slow, refused, broken, or no WHOIS record. This says nothing about the site. |
| `not_run` | Internal names and addresses, such as `localhost`, `*.local`, `*.internal`, names without a dot and private IP ranges, are not looked up at all. |

What could not be checked is `null` in `has_a_record`, `has_mx_record`, `has_ns_record` and `is_fast_flux`, and `-1` or empty in the other fields. There, `0` means that the DNS answered and there is no such record. If a public name points to an internal address, `ip_address` is returned empty.

`ip_country_code` is always empty unless a GeoLite2 file is configured. `best_match_text` is always `null`, because the matched text could be another user's message.

**Other error codes:** `413` (body over 1 MB), `422` (empty, invalid or non-JSON body), `500` (internal error).

**Fields added for feedback and corrections**

| Field | Meaning |
|-------|---------|
| `verdict` | The level that people see. It is another one than our own only if `correction` is not `null`. |
| `own_verdict` | The level of our own result. `combined_score`, `url_score` and the reasons always belong to this one. |
| `correction` | What an admin decided about the submitted link (section 9): `kind` (`phishing` or `reviewed`), `reviewed_on` (a date in UTC) and `text`, the sentence to show with it. Otherwise `null`. Links inside a message are not corrected. |
| `shares` | What the answers `phishing` and `genuine` would count for: the site and path of the submitted link, or `null` if nothing would be shared. |

**Field added for what to do**

`guidance` says what people can do about a result, in the words that the pages show. It changes no score and no level, and every other field keeps its meaning. It is also in each row of `/history`. For a link that is `MEDIUM_RISK` only because of its score:

```json
"guidance": {
  "code": "NOT_SURE",
  "title": "Be careful with this link",
  "text": "It has some warning signs, but we can't tell if it's genuine. Don't sign in or pay through it.",
  "steps": [
    "Type the official address into your browser yourself, or open the official app.",
    "Contact the organisation using a number or app you already trust."
  ]
}
```

| `code` | When | `title` |
|---|---|---|
| `NOT_SURE` | `MEDIUM_RISK`, and we found nothing that we can name: the score alone decided, or only links in the message that were not checked. In the second case `text` does not speak of warning signs. | "Be careful with this link", or "message" |
| `BEFORE_YOU_TRUST_IT` | `MEDIUM_RISK` with a named warning sign, or `LOW_RISK` for a short link. | `null`: the usual title of the result stays. |
| `PARTLY_CHECKED` | `LOW_RISK` with `partial: true`. | `null` |
| `ON_A_LIST` | A list of somebody else has the link: `known_lists.google.state` or `known_lists.cert.state` is `match`. Then `verdict` is always `HIGH_RISK`. `text` is the main sentence, and `steps` is empty. | "Don't open this link", or "Don't open any link in this message" |

**`guidance` is no longer always `null` for `HIGH_RISK`.** `ON_A_LIST` comes with `HIGH_RISK`, also for a corrected result. It means that a list has the link, not that the link is certainly dangerous: the list can be wrong or out of date. It can appear only while one of the lists is in use, and both are off today. If the match is Google's, `known_lists.google.after_expiry.guidance` takes its place when Google's answer ends.

Without a list match it is `null` for `HIGH_RISK`, for a corrected result, and for a complete `LOW_RISK`. A named warning sign is anything of this kind that we found: a sign in the address (also a word such as "login", or http), a note in `link_note`, a site that was registered recently, pressure in the wording, an entry in `warnings`, or likeness to a known message or story. A registration, DNS record or country that could not be looked up is none, and does not make a result partial.

`steps` leaves out what `text`, or `link_note` about this very link, already says, so show all of them. A message has steps of its own.

Why a scan was `MEDIUM_RISK` is saved with it in one word, so that the history says the same as the new result. For scans from before this was saved, `guidance` is `null` if they are `MEDIUM_RISK`, and the pages show their earlier wording.

---

### `POST /api/v1/report`

Saves what you say about one of your own scans. Send it again to change the answer.

**Request Body**

```json
{
  "scan_id": 42,
  "answer": "phishing",
  "may_improve": false
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `scan_id` | int | Yes | One of your own scans. An unknown scan and another user's scan both return `404`. |
| `answer` | string | Yes | `"phishing"`, `"genuine"` or `"unsure"`. |
| `may_improve` | bool | No | Your consent to use this answer to improve the checks. `false` if it is left out. The response says `false` too when the answer shares no link. Only `true` and `false` are accepted. |

**Response — 201 Created** if the answer is counted for a link where yours did not count before, otherwise **200 OK**

```json
{
  "success": true,
  "message": "Report saved. Thank you for helping protect the community.",
  "report_id": 21,
  "answer": "phishing",
  "may_improve": false,
  "shared_link": "paypal-secure-login.tk/verify"
}
```

**What is counted.** `phishing` and `genuine` count for the site and the path of the submitted link, each in a table of its own. Both tables hold that address and two numbers: how many people said so, and how many of them gave their consent. For `phishing` there are also the scores of the scan that was surest and the kinds of pressure found in messages (such as `URGENCY`). They are not taken out again while somebody else still calls the link phishing. Neither table says who it was. One account with all of its tokens counts once for a link, however many scans of it were answered, and so does a key without an account. `unsure` counts for nothing. A row whose last answer is changed or taken back is deleted; a seeded example stays.

**Taking it back.** Deleting your scans or your account, also when an admin deletes the account, takes your answers out of the counts.

`https://ada:pw@Site.example/Login?id=1#top` is counted as `site.example/Login`: without `https://`, a user name before an @, and everything after a `?` or `#`. The path can still hold something personal. The caller's own scan keeps the full link. An email address is not shared, because the list would then name the site of the mail service. Reports made with an earlier version were not changed and may hold full links.

**When nothing is shared.** If a scan had a link and a message, `phishing` counts for the link only if its own score was at least 0.40. Otherwise a harmless link sent with a dangerous message would be listed as phishing. A scan without a link, or with one that cannot be shared, counts for nothing either. The answer stays with the scan, `shared_link` and `report_id` are `null`, and the code is `200`. The text of a message and the links in it are never shared, and no fingerprint (embedding) of it is saved.

**The older form** `{"scan_id": 42, "confirmed": true}` still works, once for each scan; a second attempt returns `409`. `true` means `phishing`. `false` stays with the scan and is not counted. `answer` and `confirmed` cannot be sent together, and `may_improve` does not go with `confirmed`.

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
      "partial": false,
      "feedback": "phishing",
      "may_improve": false,
      "shares": {
        "phishing": "paypal-secure-login.tk/verify",
        "genuine": "paypal-secure-login.tk/verify"
      },
      "correction": null,
      "risk_level": "HIGH_RISK"
    }
  ]
}
```

The example leaves out `guidance`, `link_note`, `reasons`, `destination_hidden`, `link_service`, `link_company` and `link_site_of`. They mean the same as in `/scan` and are worked out again from the saved scan.

`checks_failed` lists the checks (`"url"`, `"message"`) that were asked for but not completed, and `partial` is `true` when there is one. `verdict` has only two values here: `"phishing"` when the combined score is above 0.70, otherwise `"legitimate"`. For a partial scan it covers only the part that was checked.

`feedback` is your answer (`phishing`, `genuine`, `unsure`, or `null` if there is none), and `may_improve` your consent. `correction` and `risk_level` are those of now, not of the day of the scan: when an admin makes or ends a correction, older scans show it too. `verdict` and the scores stay as they were saved.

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

Public status check for a hosting service. Returns `200` while links can be checked and `503` while they cannot. **Changed on 2026-12-28:** before, it also returned `503` while the message check was off, although links were checked.

**Response — 200 OK**

```json
{
  "status": "ok",
  "database": true,
  "distilbert_loaded": false,
  "sentence_encoder_loaded": false,
  "xgboost_loaded": true,
  "link_model_version": "3.1",
  "link_model_fallback": false,
  "link_rules_version": "1.1",
  "link_rules_failed": false,
  "version": "1.0.0"
}
```

`xgboost_loaded` is `true` when a link model is loaded, and `link_model_version` names the one in use. `link_model_fallback` is `true` when link model 3 is approved but could not be loaded, so the older one is used. `link_rules_version` is `null` while the link rules change no score, and `link_rules_failed` is `true` when they should be in use but a file was changed or is damaged. `distilbert_loaded` and `sentence_encoder_loaded` belong to the message check. They are `false` while it is off, and do not change `status`.

`status` values:

- `"ok"`, `200`: the database and a link model are ready.
- `"degraded"`, `200`: links are checked, but `link_model_fallback` or `link_rules_failed` is `true`. Look at the log: without the link rules, tricks such as a name before an @ can get a low score.
- `"error"`, `503`: the database cannot be reached or no link model is loaded.

If the store of the rate limits cannot be reached, this address answers `503` like all others.

---

## 4. Database Schema

**Database:** PostgreSQL 16  
**ORM:** SQLAlchemy 2.x with `declarative_base()`  
**Connection pool:** QueuePool — `pool_size=5`, `max_overflow=10`, `pool_recycle=1800 s`, `pool_pre_ping=True`

---

### Table: `phishing_reports`

Links that people called phishing, and the examples of `scripts/seed_database.py`. The similarity check compares messages with the embeddings of the examples only.

| Column | Type | Nullable | Description |
|--------|------|----------|-------------|
| `id` | INTEGER PK | No | Auto-increment primary key. |
| `url` | VARCHAR(2048) | Yes | Site and path of the phishing link, such as `site.example/login` (null for text-only reports). Seeded rows and reports made with an earlier version may hold the full link. |
| `message_text` | TEXT | Yes | Text of the seeded samples. Empty for new user reports; reports made by older versions may still hold text, which the API never returns. |
| `message_embedding` | JSON | Yes | 384-dim float list from Sentence Transformer, for the seeded examples. New reports have none. Those of older reports stay stored but are not used any more. |
| `attack_types` | JSON | No | List of cue labels e.g. `["URGENCY", "FEAR"]`. |
| `url_score` | FLOAT | Yes | Risk score of the URL, 0–1. |
| `nlp_score` | FLOAT | Yes | Risk score of the message text, 0–1. |
| `combined_score` | FLOAT | Yes | Combined score of the scan, 0–1. |
| `confidence` | FLOAT | No | Overall phishing confidence. |
| `report_count` | INTEGER | No | Number of different accounts, and keys without an account, that called this site and path phishing. A seeded example counts as one more. Seeded rows and reports made with an earlier version keep the full link, so a new report of the same page gets its own row beside them. Counts carried over from older versions may be higher, because repeated reports were counted. |
| `improve_count` | INTEGER | No | How many of them agreed that it may be used to improve the checks. |
| `reviewed_at` | TIMESTAMPTZ | Yes | When an admin marked it as reviewed. Null = not yet. |
| `source` | VARCHAR(32) | No | `"scan"` \| `"community"` \| `"seed"`. |
| `created_at` | TIMESTAMPTZ | No | Set by PostgreSQL `now()`. |
| `updated_at` | TIMESTAMPTZ | No | Updated by SQLAlchemy when the row changes. |

**Indexes:** `ix_phishing_reports_url`, `ix_phishing_reports_confidence`

---

### Table: `genuine_reports`

Links that people called genuine: `url` (site and path, unique), `report_count`, `improve_count`, `reviewed_at`, `created_at` and `updated_at`, with the same meaning as above. Nothing else is stored, and nothing about who it was.

### Table: `site_corrections`

What admins decided about a site (section 9).

| Column | Type | Nullable | Description |
|--------|------|----------|-------------|
| `id` | INTEGER PK | No | Auto-increment primary key. The action log names only this number. |
| `kind` | VARCHAR(16) | No | `"phishing"` or `"reviewed"`. |
| `host` | VARCHAR(255) | No | The site, in small letters; foreign names in their `xn--` form. |
| `path` | VARCHAR(2048) | Yes | The part of the site it holds for. Null = the whole site. |
| `created_at` | TIMESTAMPTZ | No | When it was made. |
| `expires_at` | TIMESTAMPTZ | Yes | When it ends by itself: after 90 days for `reviewed`, null for `phishing`. |
| `ended_at` | TIMESTAMPTZ | Yes | When it ended. Rows are kept. |

**Index:** `uq_site_corrections_open` allows one open correction for each site and path.

---

### Table: `scan_records`

Every completed scan. The owner can read it through `/history`. Rows are not deleted automatically.

| Column | Type | Nullable | Description |
|--------|------|----------|-------------|
| `id` | INTEGER PK | No | Auto-increment primary key. |
| `url_scanned` | VARCHAR(2048) | Yes | Submitted URL (null if text-only scan). |
| `message_scanned` | VARCHAR(1000) | Yes | First 1000 chars of submitted message. |
| `url_score` | FLOAT | Yes | Risk score of the URL, converted from the XGBoost output (null if the URL check did not run). |
| `nlp_score` | FLOAT | Yes | Risk score of the message text, converted from the DistilBERT output (null if the message check did not run). |
| `similarity_score` | FLOAT | Yes | Cosine similarity to nearest known threat (null if there was no result or the message check did not run). |
| `combined_score` | FLOAT | No | Highest score of the completed checks, raised by warnings (always present). It can be above both other scores: which link or rule raised it is not stored. Older rows hold a weighted average. |
| `verdict` | VARCHAR(16) | No | `"phishing"` when `combined_score` is above 0.70 (HIGH_RISK), otherwise `"legitimate"`. |
| `cues_detected` | JSON | No | List of active cue labels. |
| `scan_type` | VARCHAR(16) | No | `"url"` \| `"text"` \| `"combined"`. |
| `ip_address` | VARCHAR(45) | Yes | Client IP (IPv4 or IPv6). |
| `scanned_at` | TIMESTAMPTZ | No | Set by PostgreSQL `now()`. |
| `consumer_id` | INTEGER FK | Yes | Token owner (`api_consumers.id`) if the token has no account. Null for scans made before owners existed. |
| `user_id` | INTEGER FK | Yes | Account that made the scan (`users.id`), on the website or with a token. Deleted with the account. |
| `reported_at` | TIMESTAMPTZ | Yes | When the owner last answered what the scan really was. Null = not yet. |
| `report_confirmed` | BOOLEAN | Yes | The owner's answer: true = phishing, false = genuine. Null = not sure, or not answered yet (then `reported_at` is null too). |
| `feedback_link` | VARCHAR(2048) | Yes | The site and path that this answer is counted for. Null = it counts for nothing. |
| `feedback_may_improve` | BOOLEAN | Yes | The owner's consent to use the answer to improve the checks. |
| `medium_because` | VARCHAR(16) | Yes | Why our own result is `MEDIUM_RISK`: `signs` (something that we can name), `score` or `unchecked_links`. Null for other levels and for scans from before this was saved. |

**Indexes:** `ix_scan_records_scanned_at`, `ix_scan_records_verdict`, `ix_scan_records_url`, `ix_scan_records_consumer_scanned`, `ix_scan_records_feedback_link`

---

### Table: `api_consumers`

Token owners. The tokens themselves are not stored.

| Column | Type | Nullable | Description |
|--------|------|----------|-------------|
| `id` | INTEGER PK | No | Auto-increment primary key. |
| `token_hash` | VARCHAR(64) UNIQUE | No | SHA-256 hash of the token, as 64 hex characters. |
| `org_name` | VARCHAR(256) | No | Organisation or user name. |
| `email` | VARCHAR(256) | Yes | Contact email. |
| `contact_note` | VARCHAR(200) | Yes | Who to talk to, written on the admin site. |
| `user_id` | INTEGER FK | Yes | Account that the token belongs to (`users.id`). Null for tokens without an account. Deleted with the account. |
| `is_active` | BOOLEAN | No | Set `false` to revoke without deleting. |
| `rate_limit_rpm` | INTEGER | Yes | Requests per minute for this owner (null = global defaults). |
| `checks_per_day` | INTEGER | Yes | Checks a day for a key without an account, set by an admin (null = 100). |
| `total_requests` | BIGINT | No | Running count, incremented on each valid request. |
| `created_at` | TIMESTAMPTZ | No | Set by PostgreSQL `now()`. |
| `last_seen_at` | TIMESTAMPTZ | Yes | Updated on each valid authenticated request. |

**Indexes:** `ix_api_consumers_is_active`  
**Constraints:** `uq_api_consumers_token_hash` (unique on `token_hash`)

---

### Tables for accounts

Rows of `user_sessions`, `email_links` and `known_browsers` belong to an account and are deleted with it.

| Table | Holds |
|--------|-------------|
| `users` | Email address in lower case (unique), scrypt hash of the password, when the address was confirmed (null = not yet), when the account was made. `limit_key` and `limit_key_until`: the count that the account uses, if that is not its own number (section 9). `paused_at`: when an admin paused the account (null = not paused). `checks_per_minute` and `checks_per_day`: set by an admin (null = the standard). |
| `user_sessions` | SHA-256 hash of the session id, when it began, when it was last used and when it ends. |
| `email_links` | SHA-256 hash of the code in the link, its purpose (`confirm`, `reset` or `change`), when it ends and when it was used. For `change` also the new address (`new_email`). |
| `known_browsers` | SHA-256 hash of a random id of a browser that has signed in to this account, and when it ends. |
| `given_up_addresses` | Keyed hash of an address that an account no longer uses, the count of that account, and when the row ends (2 days later). |

### Table: `invitations`

One row for each invitation that an admin made. Nothing in it says which account used it, but `used_at` is the moment at which that account was confirmed.

| Column | Holds |
|--------|-------------|
| `id` | Its number, also in the action log. |
| `code_hash` | SHA-256 hash of the code in the link (unique). |
| `created_at`, `expires_at` | When it was made, and when it ends: 7 days later. |
| `reserved_hash`, `reserved_until` | Keyed hash of the address that somebody signed up with, and the end of the reservation, 24 hours later. Emptied when it is used or cancelled, or by the first clean-up after its end. |
| `used_at`, `cancelled_at` | When it was used up or cancelled. |

### Table: `limit_hits`

How often a limit refused a request: `day` (in UTC), `kind` (`checks`, `api`, `tokens`, `sign-in`, `forms` or `pages`) and `count`. One row for each day and kind, and nothing about who it was.

### Tables for the check against Google's list

`known_list_usage`, `known_list_account_usage`, `known_list_counts`, `known_list_state` and `known_list_matches`, and the column `google_check` of `users` (null = not asked yet). What each holds and for how long is in section 5 of [known_lists.md](known_lists.md). They are empty while the check is off, apart from one row of state and earlier totals. The CERT list uses `known_list_state` and `known_list_counts` too, under names of its own.

### Tables of the admin site

Only `scripts/migrate_database.py` makes them. The public app does not know them.

| Table | Holds |
|--------|-------------|
| `admins` | Name (unique, in any letter case), scrypt hash of the password, whether the admin is active, and when they were added. |
| `admin_authenticators` | Key of the authenticator app, encrypted with AES-256-GCM, and the time step of the newest code that was used. `kind` leaves room for other ways to sign in. |
| `admin_recovery_codes` | Keyed hash of each recovery code, and when it was used. |
| `admin_sessions` | SHA-256 hash of the session id, when it began, was last used and ends, and the account that is open in it. |
| `admin_log` | Time, number of the admin, action, what it was about (kind and number), a detail and the reason. No foreign keys, so an entry stays when an account is deleted. |

The triggers `admin_log_no_change` and `admin_log_no_truncate` refuse to change, delete or empty the log.

---

## 5. ML Models

### 5.1 Link models

**Which one is used.** The app uses version 3.1, because `data/processed/url_model_v3_approval.json` says `"approved": true`. Version 2.1 is always loaded too, if its files are there, as the fallback. The record lists the SHA-256 of the details file, the trees and the text model; the details file names the other two again. It also lists the SHA-256 of every code and list file that decides a score. `backend/url_extractor/approved_link_model.py` describes the format.

| What happens | Link model |
|--|--|
| No record, or `"approved": false` | 2.1 |
| Approved, and all three files are the approved ones | 3, with 2.1 as the fallback |
| Approved, but a model, code or list file is missing, damaged or changed, or the model cannot score a trial link | 2.1, with an error in the log and `link_model_fallback: true` in `/health` |
| `LINK_MODEL=2.1` is set | 2.1; version 3 is not opened |
| Neither can be loaded | None: the link check is unavailable |

- Each model file is read once, and the model is built from the bytes that were checked.
- **Any edit of a listed code or list file needs a new approval**, because the model learned from the numbers these files gave. That includes comments, a new company in `companies.json` and the wording of the reasons, which is also in `link_signals.py`. Only line endings do not count. The list is `CODE_FILES` in `approved_link_model.py`.
- The record also holds the versions of Python, XGBoost, scikit-learn, NumPy, tldextract (with its Public Suffix List) and idna. If one differs, the log gets a warning and version 3 stays in use.
- `scripts/approve_link_model.py` writes the record from the files on disk. It says `"approved": false` unless `--approve` is given, and replaces an existing record only with `--replace`.
- **One scan, one model.** The two models have their own cut-offs, so their scores are not mixed. If version 3 fails for the submitted link, version 2.1 scores that link and the links in the message, and `model_versions.url` says so. If version 3 cannot score a link inside a message, that link counts as not checked.
- A version 3 whose text model needs PyTorch is refused, because PyTorch and XGBoost can crash each other on a Mac.
- The model version of a scan is not saved. Saved scores of different versions stand side by side in the history without a mark.

#### Rules for everyday links

**In use with version 3.1.** They change scores only because `data/processed/link_rules_approval.json` approves them, and only together with the link model it names. Version 1.0 (points 1 to 4) was approved on 2026-12-27, after it passed test 1 of `data/processed/url_test_plan_everyday_2.json` (see "The two tests" below). Version 1.1 adds point 5. Its test has a plan of its own, `data/processed/url_test_plan_link_rules_1_1.json`: every invented trick must reach its level, and no other link may get another result than with version 1.0. It passed on 2026-12-28 (see "The test of version 1.1" below). With `LINK_RULES=off` they change no score, but the facts they find are still shown. The landing page quotes the test of version 3.1 as a test of the model on its own, and the tests of the rules in a separate paragraph. The figures are not combined, because the whole app was not measured.

They work on the app's scale, in this order:

1. **Short link:** 0.55 (`MEDIUM_RISK`). A higher score of the model stays only if there is text before an @ or a company is imitated in a name in front, as in `paypal-login.page.link`. The service's own start page does not count.
2. **Shared place:** the score is converted with the limits in `backend/link_rules/settings.json`. They are the usual ones at present, because validation gave no reason for others, so this step changes nothing. They never lower a link with words before an @ or an imitated name.
3. **Proven company site:** at most 0.70. Only for ordinary pages: a path and values of short words and numbers. Anything else, such as words before an @, a dot or a code in a value, a name such as `redirect`, an unusual port or a page that users write, leaves the score as it is. The same goes for paths that count clicks (`/slink`), and for names in front and paths where others may write (`api.whatsapp.com`, `/pay/...`). Only common names in front, such as `support` or `login`, are vouched for. So 38% of the genuine links on proven sites in the training and validation data, shared places left out, do not get this limit.
4. **Lookalike:** at least 0.40, also on a shared place. An address in the long company list counts as a name only if it agrees with the spoken name of the company, so `customs` and `postoffice` do not.
5. **Words before an @** (new in version 1.1): in `paypal.com@example.net/login` everything before the @ is ignored, and the site is `example.net`. A link with any text before an @ in the site part is at least 0.55 (`MEDIUM_RISK`). If the text looks like a website or has the name of a known company, also a clear imitation of a listed one, the link is at least 0.85 (`HIGH_RISK`). This rule comes last and never lowers a score, so no other rule takes its levels away.

**Text before an @** (`backend/link_rules/before_at.py`). The site part ends at the first slash, question mark or hash. An @ behind it changes nothing: `tiktok.com/@name`, or an email address in a path, a query or a fragment. Three forms are told apart, because they do not lead to the same place, and each has its own sentence in `reasons`:

| Form | Example | Where it leads |
|--|--|--|
| Plain | `https://paypal.com@example.net` | To `example.net` |
| Coded | `https://paypal.com%40example.net`, `%2540`, a wide `＠` | Browsers refuse it. Programs that read the code as an @ go to `example.net` |
| Backslash | `https://paypal.com\@example.net` | Browsers open `paypal.com`, other programs may open `example.net` |

- The coded form was refused as invalid before version 1.1. Now it is scored in the spelling with a plain @, by the link model as well, also with `LINK_RULES=off`. The address is saved as it was entered.
- In the coded and the backslash form, a site name with a dot or an IP address must follow the @. So `tiktok.com\@name` is no trick, and `https://google.com%40/` is still refused.
- Any text counts, also a password (`user:paypal.com@`), several @ signs and characters that nobody can see. Only `https://@example.net`, with nothing before the @, and `mailto:` links stay as they were.
- A harmless link with a user name (`https://bob@files.example/`) is MEDIUM_RISK too. That is intended.
- For this rule only, the names in `backend/link_rules/names_before_at.json` count beside those of the two company lists. The list is made by hand, not complete, and without common first names and surnames. A name that is missing leaves the link at MEDIUM_RISK. A wrong letter in one of these names is noticed only if it is a digit or a foreign letter that looks alike.
- Names of companies that are also words or short codes count here (`https://line@example.net` is HIGH_RISK), and so does a name such as `maria.it`, because `.it` is a real ending.
- An email address typed into the API as `url` counts as a link with text before an @. The page asks for a link instead, unless the part before the @ looks like a website.
- In a message, `paypal.com@example.net/login` without a scheme is now read as one link with the text before the @, and so is `https:/paypal.com@example.net` with too few slashes. Plain email addresses are still no links. Nor are git and scp addresses (`git@github.com:name/repo`), `xmpp:` addresses, shared folders and `name@firm.com?subject=…`, unless a website (for a shared folder: a company) stands before the @.
- Not covered: an HTML code typed into the link box (`paypal.com&#64;example.net`; in a message it is decoded). In the plain text of a message, wide punctuation before the @ (`https://paypal.com，x@example.net`) ends the link if no path or port follows, because it could be a sentence with an email address. With one (`…@example.net/login`), or with a wide colon and a port number before the @, it is read as one link. Invisible text before `@name.example` without a scheme and a path is taken for a mention.

**Genuine names that are raised.** The rule for lookalikes warns at MEDIUM_RISK about most names made of a well-known brand and a word such as `support` or `service`. Genuine repair shops, dealers and couriers use such names too: of 68 invented names of this kind, 46 were raised.

**Lookalikes that are still missed.** Names that are also ordinary words or short codes (Chase, Visa, Wise, Target) are kept strict, because many genuine firms use such words. They count beside words that ask for a sign-in, such as `login`, but not beside `support` or, mostly, `payment`: of 368 such names, `NAME-support.com` is raised for 77, `NAME-payment.com` for 139, `NAME-login.com` for 366 and `NAME.secure-login.xyz` for 323. An address in front written with hyphens (`chase-com.example.xyz`) is missed for most of them, an accent (`visà`) for many, and `NAMEsupport.com` in one word for all. A whole address with its dots in front of another site is raised for practically every listed company. Some short names with a letter left out (`reddt`, `fibit`) and names one letter away that could be a firm of their own (`coincase`) are missed too. Also missed are names of ordinary-word brands with one more ordinary word, such as `zoom-meeting-login.com` or `dhl-parcel-fee.com`. `limited` at the end of a name counts as part of a company's full name, so `login.paypal-limited.com` does not trigger the rule either; the link model still scores it.

**The two tests.** `data/processed/url_test_plan_everyday_2.json` replaced the first plan (`url_test_plan_everyday.json`, kept unchanged) before any test was run. The first plan judged the rules and version 3.2 as one. The new one was written with the validation results in view. Test 1 was run on 2026-12-27. Test 2 has not been run.

| | Test 1: the link rules | Test 2: link model 3.2 |
|--|--|--|
| Compares | Version 3.1 alone with version 3.1 and the rules | Version 3.1 with version 3.2, both with the rules if test 1 approves them, otherwise both without |
| Script | `scripts/evaluate_link_rules.py` | `scripts/evaluate_everyday_links.py` |
| Sealed links | Short links, both sets of names, one third of the random pages | Two thirds of the random pages, shared hosting, favoured endings, and new phishing links |
| Decides by | Points 1 to 5 | Rules a, b and d |
| When | After its lock and a review | After test 1, a lock of its own and 3 to 5 weeks of collecting |

`scripts/everyday_split.py` divides the sealed links with a fixed seed when test 1 is locked. Each test runs once, and counts as used from the moment it starts.

**Result of test 1** (`data/processed/url_evaluation_link_rules.json`). All five points hold, so the rules were approved:

| Point | Limit | Version 3.1 alone | With the rules |
|--|--|--|--|
| 1. Genuine short links rated HIGH | at most 1% | 1,353 of 1,500 | 0 of 1,500 |
| 2. Clear lookalikes at MEDIUM or HIGH | at least 95% | 665 of 1,020 | 1,020 of 1,020 |
| 3. Genuine similar names raised by the lookalike rule | at most 1% | – | 13 of 2,000 (0.65%; 95% interval 0.35–1.05) |
| 4. Random genuine pages raised by the lookalike rule | at most 0.1% | – | 0 of 2,000 |
| 5. Random genuine pages rated HIGH | not one more | 13 of 2,000 | 13 of 2,000 |

**Do not read point 2 as "catches every lookalike".** The lookalike rule itself noticed 1,017 of the 1,020; version 3.1 already warned about the other three. On practice names from the same program, but of other companies, the rule noticed 470 of 480, a larger difference than chance alone would easily give. A check of the work on the rule found no sign that its author had seen the sealed names. Lists that a reviewer wrote separately gave 173 of 180 for distinctive names and 65 of 78 for well-known names that are also words, which is a better guide.

All warnings on the genuine similar names together went from 52 to 65 of 2,000. The rule for shared places and the one for company sites changed no link in this test.

**The test of version 1.1** was run once, on 2026-12-28 (`data/processed/url_evaluation_link_rules_1_1.json`), and all four points of its plan hold:

- 486 of 486 invented tricks reached their level: 407 HIGH_RISK, 79 at least MEDIUM_RISK, 78 of them in a message.
- 22,421 genuine links, 2,421 of them with an @ behind the site part, and 20,544 other links got the same result as with version 1.0. So did 45,000 judgements with made-up model scores.

The tricks were made by a program, so the test does not show how many tricks of other kinds are missed. It compares the scan with the history; that the pages show the same reasons as the API is checked by the unit tests (`tests/test_same_reasons.py`, `tests/test_words_before_at.py`). The lock lists the files as they were tested. Four of them changed afterwards. `backend/api/routes.py`: version 2.1 no longer uses pandas, and `/health` answers for the link check alone. `backend/api/schemas.py`: the description of `/health`. `run.py` and `companies.py` in `backend/message_checks/`: links with an impossible site name are no longer scored in a message. No other score changed.

**Test 2 needs a new plan.** The planned test of version 3.2 is tied to the lock of link rules 1.0, which are no longer in use.

**What test 1 does not show.** The clear lookalikes were made from distinctive names only, so passing says nothing about names that are also words. The sealed short links were found with the project's own list of short-link services, so the test cannot show how many services are missing from that list. It has too few pages on companies' own sites to judge that rule, and no new phishing links.

**Short links that are not known.** The list of short-link services is not complete. A link of a service that is not on it is scored like any other link and is not marked as hidden. A service is added only from a source that the project has approved. Known gaps: `j.mp`, `goo.su`, `dub.co`, `bit.do`, `lihi.cc`, `tinu.be`, `urlzs.com`, `ln.run` and `qr.link`. The approved sources do not say what these are.

A record that does not match the code, the lists or the link model turns all of them off, with an error in the log. If version 2.1 has to step in for a link, its score stays as it is. `scripts/approve_link_rules.py` writes the record. It approves only a version whose committed test result says that it passed, with the code that was locked for it.

#### Version 3.2 (trained, not in use)

**Version 3.2 is not in use, and it is no clear overall gain.** It has the inputs and the recipe of version 3.1. It learned from 133,161 more links, mostly genuine sites on endings that phishing prefers and on shared hosting, with other weights for the sources.

Compared on validation links of September and October 2026, together with the rules for everyday links (`url_validation_everyday.json`):

| Validation, version 3.1 → version 3.2 with the rules | MEDIUM or HIGH | HIGH |
|--|--|--|
| Phishing caught, mean of homepages and links with a path | 66.7% → 67.7% | 44.2% → 44.7% |
| Phishing caught, homepages (4,811) | 64.6% → **62.8%** | 44.6% → **41.8%** |
| Phishing caught, links with a path (317) | 68.8% → 72.6% | 43.8% → 47.6% |
| Phishing caught, plain count of all links | 64.9% → **63.4%** | 44.5% → **42.2%** |
| False alarms, random genuine pages | 4.15% → 4.10% | 0.81% → 0.79% |
| False alarms, genuine shared hosting | 81.7% → 12.4% | 43.9% → 3.1% |
| False alarms, genuine sites on favoured endings | 18.4% → 8.8% | 4.4% → 2.0% (plain count) |

- The gain is in false alarms on shared hosting and favoured endings. The differences in the first row and on random pages are within chance.
- **It catches fewer phishing homepages**, and nearly all newly listed phishing links are homepages.
- These figures flatter it: 20 weightings were tried on the same rows, and the lookalike rule was tuned on its practice names.
- The chance that it passes rules a, b and d (test 2 of `url_test_plan_everyday_2.json`) was estimated at about 9%, by drawing from the validation rows. A second calculation gave 6% to 9%, and 1% to 6% after allowing for the choice among 20 weightings. That test has not been run. It needs new links, about 3 to 5 weeks of them.
- Validation has no genuine links on the companies' own sites, no phishing on shared files and no phishing short links.

#### Version 3.1 (trees and characters)

Two models score the text of a link, and their results are added up:

| Part | What it reads |
|--|--|
| Trees (XGBoost, 300 trees of depth 8), weight 1/3 | Numbers about the link: 20 of the 23 features below, without `has_http`, `has_https` and `query_length`, and the signals of `link_signals.py`: lookalike names, places where anyone can make a page, hidden destinations and misleading parts of an address |
| Groups of characters (a linear model), weight 2/3 | Every group of 2 to 5 characters in the site name and the path |

- Neither part sees whether a link uses `http` or `https`, or a leading `www.`. The lists of phishing links do not record these reliably. The character model does not read the query either.
- Trained on 192,889 phishing and 237,081 genuine links (`url_dataset_v3.1.json`).
- Both cut-offs were chosen on validation links of September and October 2026, for at most 4% (MEDIUM_RISK) and 0.75% (HIGH_RISK) false alarms: 0.7853 and 0.9413. They are converted to 0.40 and 0.70 in the app, as described for version 2.1.

**What helped, each measured alone** on the validation links of the new period, as phishing caught at 5% false alarms (`url_signals_v3.json`). This was measured on the training data of version 3.0, before the choice of training links was corrected for version 3.1:

| Added to the features of version 2.1 (25.5% caught) | Change | Without phishing that uses company names |
|--|--|--|
| Groups of characters | +42.3 points | +38.2 points |
| Lookalike names | +10.4 points | +3.5 points |
| Misleading parts of an address | +9.1 points | +10.0 points |
| Hidden destinations | +0.2 points, within chance | +0.2 points, within chance |
| Pages anyone can make | -0.9 points, within chance | -0.9 points, within chance |

A small neural network that reads characters caught less than the groups of characters (`url_design_v3.json`) and was left out.

#### Version 2.1 (XGBoost), the fallback

| Property | Value |
|----------|-------|
| Algorithm | XGBoost gradient-boosted trees (`xgb.train`) |
| Objective | `binary:logistic` |
| Tree method | `hist` (Apple M1 / arm64 compatible) |
| Model file | `models/xgboost_url_classifier.json` |
| Training data | 52,277 phishing and 127,631 legitimate URLs from PhreshPhish (see section 7) |
| Class imbalance handling | Row weights: both classes count the same among homepages and among other pages |
| Depth and trees | 8 and 324, chosen on the validation set |
| Version | 2.1 |
| Details file | `models/xgboost_url_classifier.details.json`: checksum of the model, features and risk cut-offs |

**From raw score to risk level**

The raw output of the model has no fixed meaning, so `backend/url_extractor/url_risk.py` converts it to the scale of the app. Both cut-offs are the lowest that keep false alarms on the validation set within a limit:

| Level | Limit | Raw cut-off | Score in the app | Validation: false alarms | Validation: phishing caught |
|--|--|--|--|--|--|
| MEDIUM_RISK or higher | 10% | 0.544 | from 0.40 | 9.98% | 78.6% |
| HIGH_RISK | 2% | 0.826 | above 0.70 | 1.99% | 52.0% |

- The conversion is a straight line between 0, the two cut-offs and 1, so it keeps the order of the scores. The result has four decimals and is a risk score, not a probability.
- Only the converted score is combined, shown and saved. Scans saved by an earlier version keep their old raw score.
- If the details file is missing, damaged or belongs to another model file, this model is not used.

**23 input features (in column order)**

For the model, the query and a leading `www.` are removed first, so lengths and counts leave them out and `query_length` is always 0.

| # | Feature | Description |
|---|---------|-------------|
| 0 | `url_length` | Total character count of the URL |
| 1 | `domain_length` | Character count of the domain/netloc |
| 2 | `has_ip_address` | 1 if host is an IPv4 or IPv6 address |
| 3 | `has_https` | 1 if scheme is `https` |
| 4 | `has_http` | 1 if scheme is `http` |
| 5 | `num_dots` | Count of `.` characters in URL |
| 6 | `num_hyphens` | Count of `-` characters in URL |
| 7 | `num_underscores` | Count of `_` characters in URL |
| 8 | `num_slashes` | Count of `/` characters in URL |
| 9 | `num_special_chars` | Count of `@`, `%`, `=`, `?`, `&` |
| 10 | `num_digits` | Count of digit characters in URL |
| 11 | `num_subdomains` | Number of parts before the registered domain; 0 for an IP address |
| 12 | `has_suspicious_keywords` | 1 if any of 16 keywords is found |
| 13 | `suspicious_keyword_count` | Count of phishing keywords found |
| 14 | `has_url_shortener` | 1 if domain is a known shortener (15 services) |
| 15 | `url_entropy` | Shannon entropy of URL string (randomness measure) |
| 16 | `has_at_symbol` | 1 if URL contains `@` (hides true domain) |
| 17 | `has_double_slash` | 1 if path contains `//` |
| 18 | `domain_has_digits` | 1 if the name in front of the public suffix contains a digit; always 1 for an IP address |
| 19 | `path_length` | Character count of the URL path |
| 20 | `query_length` | Character count of the query string |
| 21 | `has_port` | 1 if URL specifies a non-standard port |
| 22 | `has_free_hosting` | 1 if the registered domain is a known free hosting platform (29 listed) |

The registered domain comes from the Public Suffix List packaged with `tldextract` (ICANN part). No download is needed.

**Suspicious keywords checked (16):** `login`, `verify`, `secure`, `bank`, `update`, `confirm`, `account`, `password`, `signin`, `webscr`, `ebayisapi`, `click`, `free`, `lucky`, `service`, `access`  
**URL shortener services checked (15):** `bit.ly`, `tinyurl.com`, `goo.gl`, `t.co`, `ow.ly`, `short.link`, `buff.ly`, `rebrand.ly`, `is.gd`, `clck.ru`, `shorte.st`, `adf.ly`, `bc.vc`, `cutt.ly`, `shorturl.at`

---

### 5.2 DistilBERT NLP Classifier

| Property | Value |
|----------|-------|
| Base model | `distilbert-base-uncased` (66M parameters, 6 layers) |
| Fine-tuned model | None is approved. The values below describe the old model of `scripts/train_distilbert.py` in `models/distilbert_phishing/`, which the app does not use |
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
1. The committed record `data/processed/message_model_v1.json` must exist, say `"approved": true`, and hold the version, the cut-offs, the text preparation and the SHA-256 checksum of every file in the model folder.
2. The folder must hold exactly these files. Only safetensors weights are accepted, because other formats can run code when loaded. Files are read locally, and code from a model folder is never run.
3. Otherwise the model stays off. The keyword score that remains is not accepted by the API.

The raw output is converted to the app's risk scale with the cut-offs in the record, as for the URL model. **There is no approval record, so "Message" and "Both" are off in the pages.** The email data collected for a new model failed its shortcut check: phishing and ordinary mail could be told apart by shape and source alone, without understanding the text (`data/processed/message_shortcut_check_v1.json`).

`DISTILBERT_BASE_MODEL` is used only as the starting point for training.

---

### 5.3 Sentence Transformer (Similarity Pipeline)

| Property | Value |
|----------|-------|
| Model | `all-MiniLM-L6-v2` (Sentence Transformers) |
| Embedding dimensions | 384 |
| Similarity metric | Cosine similarity via vectorised matrix multiplication |
| Threat threshold | 0.80 (configurable via `SIMILARITY_THRESHOLD` in `.env`) |
| Embedding store | Loaded from `phishing_reports.message_embedding` at scan time, without the reports of users |
| Seeded threats | 20 sample phishing messages (covering all 4 cue types) |
| Attack stories | `data/attack_stories_v1.json`, invented examples of 8 kinds of attack and of genuine messages that resemble them |

The encoder and the stories load only if `data/processed/attack_stories_v1.json` says `"enabled": true`, its checksums match, and it holds a cut-off measured on real mail. **It says `false` at the moment**, so neither comparison runs.

**What the attack stories showed.** They were tried on invented messages only, never on real mail:

| | Attacks caught (of 64) | False alarms (of 80) |
|---|---|---|
| Stories, at the cut-off that was chosen beforehand | 10 | 6 |
| Keywords, at their own cut-off | 2 | 1 |
| Keywords, allowed the same 6 false alarms | 9 | 6 |

The stories have some ability to rank these messages, but no useful gain over keywords was shown. They stay off.

### 5.4 Rules for messages

| Rule | Warns when | Known gaps |
|------|------------|------------|
| Misleading link | The words of a link name one site and its address belongs to another. Links of known mail services do not warn; the answer says that their end is unknown. | Needs HTML, Markdown or a similar form. Text copied from a mail program usually has lost it, and the answer says so. |
| Claimed company | The message claims to come from a company on our list, or speaks of your account with it, and a link does not belong to that company. Details below. | English wording and listed companies only. |
| Job message | A message about a job asks to download, install, clone, open or run something, to paste a line into a terminal or the Windows Run box, or to get a linked repository working on your own computer. "Install" counts only with a word for software. | English wording. Needs words about a job. Genuine coding tests ask for the same. **Tabbas does not scan the code or files.** |

An address such as `https://paypal.com@evil.example/login` also counts as a misleading link: it goes to `evil.example`. The link rules rate it HIGH_RISK (section 5.1).

**How the claimed company is compared.** Each claimed company is judged on its own, so a Google footer says nothing about a PayPal claim. For one company, a link

- *belongs* if it is on a domain of the company for which we have evidence;
- is *unclear* if it is on a domain that is probably the company's but unproven, on the site of another listed company, or on a mail service that counts clicks. It neither vouches nor warns. The site of a public authority (such as `actionfraud.police.uk`) is also unclear, but only beside a genuine link of the company, if the message reports no trouble with your account, because such sites get broken into;
- is *foreign* otherwise. Short links and pages that anyone can make are always foreign, also on the company's own site (`sites.google.com`, `*.sharepoint.com`, `t.me`, a Facebook page). The warning says that anyone can make a page there.

A foreign link causes a warning if no link belongs to the claimed company. (A company named only as "your X card" is excused if the sender's own link is there: a PayPal receipt names your Visa card.) If one does, the foreign link causes a warning only when the message asks you to act on it. That is:

- a request about something of value in the words around it ("Release the funds", "Submit your ID"), or words such as verify, sign in or "or lose access";
- a word such as `login` in its address;
- any foreign link in a message that reports trouble with your account ("your account is suspended"), unless the link is there to be read ("Read our tips") or only names someone ("Corner Books").

A link you cannot see in the text, such as a picture without words, a form or a wrapped address, is judged by the whole message. The same rules hold for social pages, and for documents or repositories on the company's own site. They keep most newsletters and receipts, which link to partners and social pages, free of warnings.

An invoice page on paypal.com is a real PayPal page, but anyone can write the request on it. It is not counted as proof. If the message also asks for something, such as paying it, a warning says so, for genuine invoices too. **Calm wording gives no warning**, for example "You have a new invoice from Shop. View it", although this is a known scam.

Without a warning, the answer still names the foreign sites, and never says that the links fit.

**Evidence for a domain.** `companies.json` was checked on 2026-12-27 without opening a site, except for its public certificate. The kinds are: the certificate names the company; Wikidata gives it as the official website; one certificate covers it and a confirmed domain; it runs on the company's own name servers; the ending belongs to the company. Domains without such evidence are listed as unconfirmed. Names are sold and lapse, so the list has to be checked again from time to time.

**What these rules still miss**

- Messages in other languages. The answer says that the checks are made for English.
- Company names written with lookalike letters, and companies that are not on the list.
- A foreign link beside a genuine one, when the message reports no trouble and the request is general ("Fix the problem", "Contact our agent"), or when it reports trouble but the link looks like something to read or a plain name. It is named, but does not raise the result.
- Pages of other listed companies that pass the reader on, such as a Bing or Google Translate address.
- Links whose target is decided by a script. The answer says that the target could not be read.
- Links and words in pictures and attachments.
- A hacked site of a public authority, beside a genuine link in a message that reports no trouble, even if it says "Verify your account". Warning there would also flag a bank's genuine fraud advice.
- A scam link beside a genuine one that is labelled as something to read ("Learn how to fix this") or like an office we do not know ("Dispute Office").
- Job messages that call a program a document ("Download the app guide. Then run it").

Wrongly flagged: a shop that writes about a failed payment of another company, a GitHub message whose issue title says "verify", and "Read why tokens expire" beside a genuine link, because of the word "expire". Also a bank that blocked your card and links to a police site, and a job message that says "download the application guide and run through it".

How this was measured, on invented messages. Every scam message also had a genuine link of the claimed company; the ordinary ones did not always have one. A reviewer who did not write the rules made 30 new requests and tried each in five forms (plain text, HTML link, picture, form, wrapped address):

| Group, reviewer's messages | Result |
|---|---|
| Scam request in a message about a limited account | 148 of 150 caught |
| The same requests in a message that reports no trouble | **20 of 150 caught (13%)** |
| Ordinary newsletters, receipts, HR, recruiter and bank mail | 0 of 33 wrongly flagged |

So beside a genuine link, these rules are of little use unless the message reports trouble. The author's own phrases gave better results, which shows how much the figures depend on who writes the messages:

| Group, author's messages | Result |
|---|---|
| Scam request in a message about a suspended account | 25 of 25 caught |
| The same requests in a message that reports no trouble | 14 of 25 caught |
| Request after the link | 4 of 4 caught |
| Picture, form, link words and Safe Links | 3 of 4 caught |
| Ordinary newsletters, receipts and notices | 1 of 25 wrongly flagged |

These counts are small and say little about real mail.

The rules were tried on invented messages only. Their hit rate and false alarm rate on real mail are unknown.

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

### Combined Score

```
combined = max(url_score, nlp_score, score of every checked link in the message)
combined = max(combined, 0.40)   if a rule or a comparison found something
```

An average would hide danger: a link at 0.90 and a message at 0.10 gave about 0.54. Now they give 0.90, whichever part is the dangerous one.

The rules, the seeded examples and the attack stories lift the score to the start of `MEDIUM_RISK` and no further, also when several of them agree. All of them also occur in genuine messages. What users report changes no score. The floors are in `backend/api/combine.py`.

A similarity below the threshold has no effect. A similarity of exactly 0 means "no result" and is not shown or saved.

### Startup Sequence (create_app)

1. Read settings from the environment and `.env`
2. Check the settings; stop if they are unsafe (see section 9)
3. Set up CORS, the proxy setting, the token check, rate limiting and security headers
4. Create missing database tables, and check whether the schema needs migrating
5. Load link model 2.1, and the link model 3.1, DistilBERT, Sentence Transformer and attack stories that a committed record approves
6. Register the API routes at `/api/v1`, the pages and the error handlers

The app also starts when the database or a model is missing. Requests that need the missing part then get `503`, or a partial result, instead of a guessed verdict.

---

## 7. Evaluation Results

The link model in use is version 3.1, tested once on 2026-12-27 together with version 2.1. The tests of version 2.1 and version 2 of 2026-12-26 follow as history. The email model, the ten samples and the published comparisons come from the original record, `data/processed/evaluation_results.txt`, created on 2026-06-05 and kept unchanged. **The email model has no meaningful accuracy score yet, and no result here shows how accurate the whole system is on real traffic.**

### Link model, version 3.1

**Version 3.1 is better than version 2.1, but it is still one weak signal. At MEDIUM_RISK it misses more than a third of phishing links (by plain count 1,719 of 4,455, or 39%), so LOW_RISK never means safe.**

Measured once by `scripts/evaluate_url_model_v3.py`, by a plan written before the training. Version 3.1 was locked and reviewed before the test. Neither model had seen the 4,455 phishing and 5,600 genuine links or their registered domains. Each rate is the mean of the rate for homepages and the rate for pages with a path; 95% intervals are in brackets, in percent. All numbers are in `data/processed/url_evaluation_v3.json`.

| Metric | v3.1 | v2.1 |
|--|--|--|
| MEDIUM or HIGH: phishing caught | 65.6% (63.2–68.1) | 46.5% (43.9–49.3) |
| MEDIUM or HIGH: false alarms | 4.1% (3.5–4.5) | 15.4% (14.5–16.4) |
| HIGH: phishing caught | 40.6% (37.7–43.5) | 18.6% (16.1–21.0) |
| HIGH: false alarms | 0.6% (0.4–0.8) | 3.5% (3.0–4.0) |

- **Rule:** version 3.1 replaces version 2.1 only if it catches at least as many with fewer false alarms at both levels. It does.
- **Target:** at MEDIUM_RISK at least 75% caught and at most 5% false alarms; at HIGH_RISK at most 1% false alarms. **The target for phishing caught was missed (65.6%).** Both targets for false alarms were met.

**By part**

| Links | Phishing / genuine | MEDIUM or HIGH: caught, v3.1 | v2.1 | MEDIUM or HIGH: false alarms, v3.1 | v2.1 |
|--|--|--|--|--|--|
| Homepages | 4,106 / 2,362 | 60.6% | 32.1% | 5.4% | 11.5% |
| With a path | 349 / 3,238 | 70.5% | 61.0% | 2.7% | 19.4% |

Only 349 phishing links have a path, but they make up half of the caught rate.

**Where false alarms are common**

These genuine links are not in the headline numbers.

| Genuine links | Number | MEDIUM or HIGH: v3.1 | v2.1 | HIGH: v3.1 | v2.1 |
|--|--|--|--|--|--|
| Sites on endings that phishing prefers | 2,400 | **29.3%** | 26.2% | 7.9% | 9.3% |
| Of these, homepages | 1,605 | **43.1%** | 28.2% | 11.0% | 10.4% |
| Short links | 1,490 | 96.1% | 99.3% | 87.0% | 98.3% |
| Customer sites on shared hosting, homepages | 372 | 83.9% | 90.1% | 43.5% | 43.0% |
| Shared files | 664 | 42.6% | 49.5% | 24.4% | 38.9% |

- **On endings that phishing prefers, such as `.shop`, version 3.1 is worse than version 2.1 at MEDIUM_RISK.**
- A warning says little about a short link, a customer site on shared hosting or a shared file. The app says so beside the result. The short links come from only 6 services and the shared files from 7.
- On shared hosting, version 3.1 caught 94.5% of 1,480 phishing homepages at MEDIUM_RISK (v2.1: 69.6%).

**Other parts**

- **`http` pages:** of 1,312 genuine pages scored as collected, with `http`, version 3.1 warned about 20.0% and version 2.1 about 95.0%. Version 3.1 gives the same answer for `http` and `https`. With the same pages written with `https`, as in the headline, version 2.1 warned about 28.0%.
- **Lookalikes and company names:** version 3.1 caught 57 of 64, version 2.1 caught 39. This is a small and rough count.
- **Login pages:** too few for a rate. Of 32 phishing links version 3.1 caught 28 and version 2.1 caught 21; of 26 genuine ones they flagged 6 and 15.

**What these numbers do not show**

- **They cannot be compared with the 63.1% and 12.5% of version 2.1 below.** That was another test with other links. Only models measured on the same links can be compared.
- The genuine links come from the Common Crawl index. They are assumed to be genuine; nobody checked them by hand.
- The genuine validation links on "same endings" were picked with a list of endings from the test period. They did not set the cut-offs.
- One WhatsApp campaign is 668 of the 5,630 new phishing links in validation. Validation without company names, where version 3.1 caught 63.3% at MEDIUM_RISK, was the better guide to the test than the full set (66.6%).
- `micros0ft.com` itself scores LOW_RISK, although the app names the lookalike.
- The model sees only the text of a link, not the page.

**Data**

| Set | Phishing | Genuine | Dates of the phishing links |
|--|--|--|--|
| Training | 192,889 | 237,081 | to August 2026; one source has no dates |
| Validation | 18,300 | 47,045 | to October 2026 |
| Test, headline | 4,455 | 5,600 | November and December 2026 |

- A registered domain is in one set only. Customer sites on shared hosting count separately and have their own group.
- Sources and licences are in `CREDITS.md`; the exact words and the decisions are in `data/link_sources_v3.json`. Two terms need attention. The authors of PhreshPhish add to its CC BY 4.0 licence that the data "should only be used for anti-phishing research". The terms of Common Crawl make the user cover its costs if a third party makes a claim about the use, and name training a model as such a use.

**Website age and certificate history are not in the score**

- Age looks useful: in a separate study (`site_records_check_v3.json`), phishing sites had a median age of 2.8 days and random genuine sites of 2,725 days. A missing record alone did not give the answer away there: the registries answered that they had no such name for 0.2% of the phishing sites and 0.0% of the random genuine ones that they answered for.
- It is left out because it could not be measured fairly. The genuine sites come from a web crawl, which cannot contain sites that are only days old, so nobody knows how many honest new sites an age signal would flag. The model also learns from links that are months or years old, whose sites are often deleted, and nobody recorded their age when they were listed. The lookups also fail often: the registries refused 80 of the 649 phishing names, and 261 of the 1,000 random genuine names have an ending without a server to ask.
- Certificate history could not be measured. The public certificate log service failed on all five requests, so we stopped asking.
- To use them later, the age and the first certificate must be recorded for phishing and genuine links on the day each link is collected, with failed lookups kept apart from missing records.

### Earlier: XGBoost URL Classifier, version 2.1

Version 2.1 was the link model until version 3.1 replaced it, and is now the fallback. This is its own test, on other links.

**The URL model is one weak signal, not a reliable detector.** On new domains it misses 36.9% of phishing URLs, and at HIGH_RISK it misses 57.6%. A LOW_RISK answer does not mean that a URL is safe.

Version 2.1 uses the data, split and training recipe of version 2. The first change was prompted by the results of version 2 on its test, so version 2.1 needed fresh rows. Two things are new:

- Three features use the registered domain from the Public Suffix List, so `cbn.gov.ng` no longer counts as a subdomain of `gov.ng`.
- The risk levels come from two cut-offs chosen on the validation set (section 5.1).

**Fresh test**

Measured once, on 2026-12-26, by `scripts/evaluate_url_model_v2_1.py`: 27,683 phishing and 21,419 legitimate URLs on 35,561 domains that were never in training, validation or an earlier test. The cut-offs, the site list and the checksums of the model and the rows were committed first; the model and the rows themselves are not in git. All numbers are in `data/processed/url_evaluation_v2.1.json`; 95% intervals are in brackets, in percent.

| Metric | v2.1 | v2, as used before | v2, new cut-offs |
|--|--|--|--|
| MEDIUM or HIGH: false alarms | 12.5% (12.1–12.9) | 20.4% (19.8–20.9) | 12.7% (12.3–13.2) |
| MEDIUM or HIGH: phishing caught | 63.1% (61.6–64.6) | 72.5% (71.1–73.7) | 64.8% (63.2–66.2) |
| MEDIUM or HIGH: balanced accuracy | 75.3% (74.5–76.1) | 76.0% (75.3–76.7) | 76.0% (75.2–76.7) |
| MEDIUM or HIGH: precision | 86.7% (85.9–87.5) | 82.1% (81.2–83.0) | 86.8% (86.0–87.5) |
| HIGH: false alarms | 2.7% (2.5–2.9) | 6.5% (6.2–6.8) | 2.5% (2.3–2.8) |
| HIGH: phishing caught | 42.4% (40.5–44.2) | 54.4% (52.6–56.1) | 44.0% (42.2–45.8) |
| HIGH: balanced accuracy | 69.8% (68.9–70.7) | 73.9% (73.0–74.8) | 70.8% (69.8–71.6) |
| AUC-ROC | 84.2% (83.3–84.8) | 85.0% (84.2–85.6) | 85.0% (84.2–85.6) |
| MEDIUM or HIGH: TN / FP / FN / TP | 18,741 / 2,678 / 10,203 / 17,480 | 17,054 / 4,365 / 7,627 / 20,056 | 18,693 / 2,726 / 9,758 / 17,925 |
| HIGH: TN / FP / FN / TP | 20,845 / 574 / 15,959 / 11,724 | 20,024 / 1,395 / 12,623 / 15,060 | 20,874 / 545 / 15,491 / 12,192 |

Always guessing "phishing" would score 56.4% accuracy here; at MEDIUM or HIGH the model scores 73.8%.

- *v2, as used before* is the earlier model with its raw score at 0.40 and 0.70. *v2, new cut-offs* has cut-offs chosen by the rule of v2.1 (0.543 and 0.821). It separates the effect of the new cut-offs from the effect of the corrected features and the retraining, which also chose the depth and number of trees again.
- **The corrected features and the retraining did not make the model better overall.** Against v2 with cut-offs by the same rule, AUC-ROC changed by -0.8 points (-1.0 to -0.6), phishing caught at MEDIUM or HIGH by -1.6 points (-2.1 to -1.2) and at HIGH by -1.7 points (-2.2 to -1.3). The changes in false alarms (-0.2 points (-0.5 to +0.1) and +0.1 points (-0.0 to +0.3)) are within chance: both ranges include zero. The ranges do not include the variation between training runs. By part, AUC-ROC was higher on homepages (77.3% against 75.3%) and lower on pages with a path (87.6% against 89.4%) and on `https` (79.7% against 80.7%). The changes and their ranges were calculated after the test and changed nothing.
- **The app gives fewer false alarms because of the new cut-offs, and it also catches less.** Compared with v2 as used before, false alarms at MEDIUM or HIGH went from 20.4% to 12.5% and phishing caught from 72.5% to 63.1%.
- **The limits set on validation data were not met here.** They were 10% and 2% false alarms; the fresh test gave 12.5% and 2.7%.
- Version 2.1 stayed in the app at that time. It was fixed before the test, and choosing between the models now would use up the test.

**Parts of the fresh test, version 2.1**

| Rows | Phishing / legitimate | MEDIUM or HIGH: false alarms | MEDIUM or HIGH: caught | HIGH: false alarms | HIGH: caught | Balanced accuracy (MEDIUM) | AUC-ROC |
|--|--|--|--|--|--|--|--|
| `https` | 20,575 / 21,172 | 11.6% (11.2–12.1) | 50.6% (48.6–52.6) | 1.9% (1.7–2.1) | 24.8% (22.8–27.3) | 69.5% (68.5–70.5) | 79.7% (78.6–80.5) |
| `http` | 7,108 / 247 | 87.8% (83.6–91.8) | 99.3% (99.1–99.5) | 68.0% (62.4–72.9) | 93.1% (92.4–93.9) | 55.7% (53.7–57.9) | 76.8% (73.6–80.0) |
| With a path | 14,983 / 16,839 | 13.1% (12.6–13.6) | 70.8% (69.1–72.8) | 2.7% (2.4–2.9) | 42.6% (40.3–45.0) | 78.8% (77.9–79.8) | 87.6% (86.8–88.6) |
| Homepages | 12,700 / 4,580 | 10.2% (9.4–11.1) | 54.1% (51.7–56.3) | 2.6% (2.1–3.1) | 42.0% (39.4–44.4) | 71.9% (70.6–73.1) | 77.3% (76.0–78.6) |

`http` still counts as strong evidence: 217 of 247 legitimate `http` URLs got a warning, 168 of them at HIGH_RISK. On `https` alone, HIGH_RISK catches only 24.8%.

**110 ordinary pages** (one random page from each new site; wrong warnings, 95% intervals in brackets)

| Model | Nigerian, MEDIUM or HIGH | Nigerian, HIGH | Other, MEDIUM or HIGH | Other, HIGH |
|--|--|--|--|--|
| v2.1 | 8 of 72 (6–20%) | 4 of 72 (2–13%) | 8 of 38 (11–36%) | 1 of 38 (0–14%) |
| v2, as used before | 13 of 72 (11–28%) | 4 of 72 (2–13%) | 12 of 38 (19–47%) | 2 of 38 (1–17%) |
| v2, new cut-offs | 7 of 72 (5–19%) | 2 of 72 (1–10%) | 4 of 38 (4–24%) | 1 of 38 (0–14%) |

All sites that version 2.1 wrongly warned about. Only the site is named, because a page address can hold personal data:

| Group | Site | Score | Level |
|--|--|--|--|
| Nigerian bank or fintech | ecobank.com | 0.714 | HIGH |
| Nigerian university | lautech.edu.ng | 0.906 | HIGH |
| Nigerian university | unizik.edu.ng | 0.875 | HIGH |
| Nigerian government | budgetoffice.gov.ng | 0.594 | MEDIUM |
| Nigerian government | nigerianstat.gov.ng | 0.503 | MEDIUM |
| Nigerian government | health.gov.ng | 0.461 | MEDIUM |
| Nigerian news | pulse.ng | 0.474 | MEDIUM |
| Other Nigerian | wakanow.com | 0.745 | HIGH |
| Other university | uonbi.ac.ke | 0.653 | MEDIUM |
| Other university | unimelb.edu.au | 0.466 | MEDIUM |
| Other news | japantimes.co.jp | 0.470 | MEDIUM |
| Other news | news24.com | 0.480 | MEDIUM |
| Other news | the-star.co.ke | 0.549 | MEDIUM |
| Other technology or reference | php.net | 0.544 | MEDIUM |
| Other technology or reference | freebsd.org | 0.772 | HIGH |
| Other technology or reference | haskell.org | 0.669 | MEDIUM |

- At MEDIUM or higher, Nigerian sites were warned about less often than the others (8 of 72 against 8 of 38), but at HIGH_RISK more often (4 of 72 against 1 of 38). The groups are too small to say whether there is a real difference.
- The sites were taken in a fixed order from `scripts/fresh_test_sites.py`, skipping sites in earlier data and sites for which no page was found in the parts of the Common Crawl index that were searched. Three Nigerian news sites fewer than planned were found.

**Why these numbers cannot be compared with the first test below**

- The first test took one quarter of all domains. The fresh test has the domains that belong to training or validation by the split rule but first appeared in the source's newer part, so well-known sites that were already in training are missing.
- 56.4% of the rows are phishing, against 36.4% in the first test, and 21.4% of the legitimate rows are homepages, against 10.8%.
- The ordinary pages are from other sites, and more of them are Nigerian.

Only models measured on the same rows can be compared.

### Earlier still: first test, of version 2

This part describes version 2, which the app no longer uses. The data, credits and shortcuts below also apply to version 2.1.

Measured once, on 2026-12-26, by `scripts/evaluate_url_model.py`. All numbers are in `data/processed/url_evaluation_v2.json`. **The model is a weak signal, not a reliable detector:** at the app's cut-off it misses about 3 in 10 phishing URLs of the test set and warns about 1 in 6 legitimate ones.

**Data**

| Source | Used for | Rows |
|--|--|--|
| PhreshPhish (Hugging Face, fixed revision, July 2024 to December 2025) | Training, validation, test | 666,315 |
| Phishing.Database (dates of the links not stated) | Separate check: phishing | 785,729 |
| Common Crawl, December 2026 | Separate check: legitimate, and the 50 ordinary pages | 900,447 |

After removing repeated URLs, URLs with both labels, and more than 100 rows per domain, label and set:

| Set | Phishing | Legitimate | Domains | Dates |
|--|--|--|--|--|
| Train | 52,277 | 127,631 | 82,743 | 2024-07-02 to 2025-09-08 |
| Validation | 12,671 | 33,218 | 20,867 | 2024-07-03 to 2025-09-08 |
| Test | 10,396 | 18,199 | 16,294 | 2025-09-08 to 2025-12-16 |

- No registered domain is in two sets, and the test set comes from the newer part of the source. The two parts share one day, 8 September 2025.
- Early stopping, the tree depth and the thresholds were chosen on the validation set. The settings, the thresholds and the checksum of the model were committed before the test set was opened. The model file itself is not in git. An earlier version was replaced before the test, when spare sites were added to the list below. After the test, training was run once more to confirm that it gives the identical file.
- `data/processed/url_dataset_v2.json` records sources, dates, checksums and counts. The URLs are not in git.

**Credits and terms**

- **PhreshPhish:** Dalton et al., [PhreshPhish: A Real-World, High-Quality, Large-Scale Phishing Website Dataset and Benchmark](https://arxiv.org/abs/2507.10854), 2025, from [Hugging Face](https://huggingface.co/datasets/phreshphish/phreshphish), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Its authors ask that it is used for anti-phishing research only. The rows were filtered, divided and measured here; the URLs are not republished.
- **[Phishing.Database](https://github.com/Phishing-Database/Phishing.Database):** MIT licence. The project says some entries may be subject to third-party terms. Only counts and scores are published here.
- **[Common Crawl](https://commoncrawl.org):** used under its [terms of use](https://commoncrawl.org/terms-of-use). Only counts, scores and site names are published here.

**Test set** (10,396 phishing, 18,199 legitimate; 95% intervals in brackets, in percent). Always guessing "legitimate" would score 63.6% accuracy.

| Metric | App, 0.40 | Balanced, 0.481 | Careful, 0.728 | Old recipe, 0.50 |
|--|--|--|--|--|
| Balanced accuracy | 77.0% (75.7–78.3) | 76.8% (75.4–78.1) | 72.3% (70.9–73.5) | 56.0% (54.6–57.3) |
| Accuracy | 78.9% (77.7–80.0) | 79.8% (78.6–80.9) | 78.7% (77.1–80.2) | 47.9% (46.2–49.5) |
| Precision | 71.4% (69.2–73.4) | 75.6% (73.6–77.4) | 87.2% (85.9–88.5) | 39.9% (37.7–42.2) |
| Recall (phishing caught) | 70.2% (67.6–72.6) | 65.8% (63.3–68.4) | 48.6% (45.9–51.3) | 86.0% (83.4–88.2) |
| False alarm rate | 16.1% (15.2–17.0) | 12.1% (11.5–12.9) | 4.1% (3.7–4.4) | 73.9% (72.6–75.2) |
| AUC-ROC | 86.6% (85.2–87.8) | 86.6% (85.2–87.8) | 86.6% (85.2–87.8) | 68.1% (65.8–70.2) |
| Legitimate, not warned (TN) | 15,275 | 15,992 | 17,461 | 4,755 |
| Legitimate, warned (FP) | 2,924 | 2,207 | 738 | 13,444 |
| Phishing, missed (FN) | 3,103 | 3,557 | 5,347 | 1,459 |
| Phishing, warned (TP) | 7,293 | 6,839 | 5,049 | 8,937 |

- *App* is the raw score from which the app, with version 2, no longer said LOW_RISK when only the URL was checked. *Balanced* and *careful* were chosen on the validation set; the app did not use them.
- *Old recipe* is the earlier method, trained again on the committed `url_features.csv` and measured on the same rows. Its URLs were not kept, so any overlap with the test set is unknown; overlap would help it.
- The test result is lower than the validation result (balanced accuracy 84.5% at the balanced threshold). The model caught 81% of the phishing URLs in the validation set and 66% in the test set. The loss is on `https` phishing: 76% against 56%. More phishing homepages start with `www.` in the test period, and the model misses most of those, but that explains only a small part. The rest is not explained; the test set is both newer and from other domains.
- **Homepages are hard to judge.** For URLs without a path, balanced accuracy at the app's cut-off is 68.2%, and 24.2% of legitimate ones are warned about.
- If only 1 in 100 scanned URLs were phishing, about 4 in 100 warnings at the app's cut-off would be right.

**Separate check** (20,000 phishing and 20,000 legitimate URLs from the two other sources, no domain from PhreshPhish)

| Metric | App, 0.40 | Balanced, 0.481 | Careful, 0.728 | Old recipe, 0.50 |
|--|--|--|--|--|
| Balanced accuracy | 80.6% (80.1–81.0) | 82.2% (81.7–82.6) | 83.5% (83.1–83.8) | 55.9% (55.5–56.3) |
| Accuracy | 80.6% (80.1–81.0) | 82.2% (81.7–82.6) | 83.5% (83.1–83.8) | 55.9% (55.4–56.5) |
| Precision | 74.8% (74.2–75.3) | 77.8% (77.2–78.3) | 85.7% (85.1–86.2) | 53.4% (52.8–53.9) |
| Recall (phishing caught) | 92.3% (91.9–92.7) | 90.1% (89.7–90.5) | 80.3% (79.8–80.9) | 93.4% (93.1–93.8) |
| False alarm rate | 31.1% (30.5–31.9) | 25.8% (25.1–26.5) | 13.4% (12.9–14.0) | 81.6% (81.0–82.2) |
| AUC-ROC | 91.0% (90.7–91.3) | 91.0% (90.7–91.3) | 91.0% (90.7–91.3) | 67.2% (66.5–67.7) |
| Legitimate, not warned (TN) | 13,770 | 14,845 | 17,321 | 3,684 |
| Legitimate, warned (FP) | 6,230 | 5,155 | 2,679 | 16,316 |
| Phishing, missed (FN) | 1,543 | 1,979 | 3,933 | 1,320 |
| Phishing, warned (TP) | 18,457 | 18,021 | 16,067 | 18,680 |

Phishing is easier to catch here for a reason that says little about the model: 75% of the phishing URLs use `http`, against 10% of the legitimate ones. On its `https` URLs alone, balanced accuracy at the app's cut-off is 74.1%. False alarms are about twice as common as in the test set. Common Crawl may also contain some bad pages.

**50 ordinary pages** (one random page from each of 50 known sites, 34 of them Nigerian)

| Model | Wrongly warned | 95% interval |
|--|--|--|
| App, 0.40 | 11 of 50 | 13–35% |
| Balanced | 8 of 50 | 8–29% |
| Careful | 0 of 50 | 0–7% |
| App, typed without `https://` | 11 of 50 | 13–35% |
| Old recipe | 35 of 50 | 56–81% |

All mistakes at the app's cut-off. Only the site is named, because a full page address can hold personal data:

| Group | Site | Scheme | Score |
|--|--|--|--|
| Nigerian bank | firstbanknigeria.com | https | 0.707 |
| Nigerian bank | fcmb.com | https | 0.422 |
| Nigerian bank | sterling.ng | https | 0.543 |
| Nigerian bank | providusbank.com | https | 0.515 |
| Nigerian university | futminna.edu.ng | http | 0.674 |
| Nigerian university | unn.edu.ng | https | 0.667 |
| Nigerian university | uniben.edu | https | 0.456 |
| Nigerian university | unilorin.edu.ng | https | 0.424 |
| Nigerian news | punchng.com | https | 0.700 |
| Nigerian news | nannews.ng | https | 0.651 |
| Other Nigerian | cbn.gov.ng | https | 0.650 |

- All 11 are Nigerian sites (of 34); none of the 16 other sites was warned about. The cause was not established.
- Common Crawl had no usable page of many large sites, such as BBC, The Guardian and Stack Overflow, so spare sites took their place. The last spare sites were added when the list ran out, before the model scored any of these pages. The list is in `scripts/build_url_dataset.py`.
- One page, on a university subdomain, looks from its address like injected spam. It was kept and was not warned about.

Every mistake of the test set and the separate check is written to `data/raw/url_v2/mistakes_*.csv` when the script runs. These files hold phishing addresses and are not in git.

**Shortcuts in the data**

The two classes were collected differently, which can teach a model the wrong thing. In the training set:

| Trait | Phishing | Legitimate |
|--|--|--|
| `https` | 75.4% | 99.2% |
| Starts with `www.` | 6.7% | 59.6% |
| Has a path | 49.2% | 91.2% |

- The best single feature, `www.`, reaches 76.4% balanced accuracy alone. `https`, `www.` and "has a path" together reach an AUC of 0.879 on the validation set; the model reaches 0.924.
- The model therefore does not see the query or `www.`, a missing scheme counts as `https`, and training rows are weighted so that having a path says nothing about the label (`extract_model_features`, `path_weights`).
- `http` still counts strongly: at the app's cut-off, 95 of 110 legitimate `http` URLs in the test set were warned about, and 1,955 of 2,095 in the separate check.

**The original record**

`data/processed/evaluation_results.txt` (2026-06-05) is kept unchanged. It reports 97.95% accuracy on 2,000 phishing and 100 legitimate URLs, where always guessing "phishing" scores 95.2%, and 9 of the 100 legitimate URLs were warned about. The legitimate URLs came from a list inside the training script. That number does not describe the present model and cannot be compared with the results above.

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

**10 hand-written samples — 7 of 10 correct (70%).** Three of the five legitimate samples were flagged as phishing. This is the original record, made with the earlier URL model. It ran the models directly with a 0.5 cut-off; it did not go through the API, WHOIS, DNS or the similarity check.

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

### L1 — The link model is only a weak signal

**Observed:** On new domains version 3.1 misses more than a third of phishing links at MEDIUM_RISK (it caught 65.6%, or 61.4% by plain count) and more than half at HIGH_RISK (it caught 40.6%). The target of 75% was not met (section 7).  
**Cause:** The model sees only the text of the link. It does not see the page or the age of the site, and phishing addresses change over time.  
**Next step:** Record website age and certificates on the day a link is collected, so that they can be tested fairly, and retrain regularly.

### L2 — Some kinds of genuine links are mostly flagged

**Observed:** At MEDIUM_RISK version 3.1 flags 96.1% of genuine short links, 83.9% of genuine customer sites on shared hosting, 42.6% of shared files and 43.1% of homepages on endings that phishing prefers.  
**Cause:** Not measured. The address shows little that separates genuine links of these kinds from phishing.  
**What the app does:** It says beside a warning that genuine short links, sites on shared hosting and shared files often get one too. It does not say so for unusual endings. With the link rules, which are in use now, a recognised short link is MEDIUM_RISK and the app says that it cannot tell where it goes. False alarms on shared hosting and unusual endings stay as they were (section 5.1).  
**Next step:** Add more genuine links of these kinds, and test on a new set.

### L3 — The false alarm rates hold only for links like those of the test

**Observed:** 4.1% and 0.6% false alarms are for a random sample of a web crawl. Other links give other rates (L2).  
**Also:** The rates are for one link. The highest score counts, so a message with several links has more chances of a false alarm.  
**Next step:** Check the false alarm rate on real use and set the cut-offs again when the model is retrained.

### L4 — No message model is approved

**Cause:** The email data failed the shortcut check, which had to be passed before training. Phishing and ordinary mail in it could be told apart by shape (punctuation, length, word shape) or by source alone, above the limit of 0.90 AUC. A model would learn these differences instead of phishing. Nine preparations were tried. Six stayed above the limit. Three went below it (0.87, 0.85 and 0.69), but only after made-up phishing was added and the text was cut to 60 plain words. They were not counted as a pass, because the training data has no real ordinary email, so for real mail the source and the label are the same thing, and because only one unseen real source holds both phishing and ordinary email, where two are needed (`data/processed/message_shortcut_check_v1.json`).  
**Effect:** No model was trained on this data for the app, and none is approved. The wording of messages is not checked; only their links and a few English rules are.  
**Next step:** Find real ordinary email with a clear licence that resembles the phishing in shape, repeat the shortcut check, and only then train and test.

### L5 — WHOIS and DNS slow down a URL scan

**Cause:** Both run during the request, at the same time, and the scan waits for them up to 4 s in total. The limit is a constant in `time_limit.py`; `REQUEST_TIMEOUT` is not used.  
**Also:** A WHOIS server that sends its answer very slowly keeps a thread busy after the scan has stopped waiting. At most 40 lookups run at once; above that, new ones are reported as failed at once.  
**Next step:** Run the lookups after the answer. Repeated domains are already cached while the app runs.

WHOIS and DNS results are shown to the user but do not change the score.

### L6 — Feedback is not proof, and corrections depend on a person

Anyone can answer about their own scans, and the answer may be wrong or a lie. So no answer changes a score or a level. An admin sees the counts and decides. That takes a person's time, and admins can be mistaken too:

- A site marked as reviewed can be hacked, sold or change its pages the next day, and its links still show as low risk until the review is ended or runs out after 90 days.
- A site is refused as reviewed if it is on one of our lists of places where anyone can put up a page. A place that is on none of the lists is not recognised, so the admin has to look. The same goes for a name that only resembles a company we don't list.
- Pages of a known place that are told apart in a way we don't know could share one path. "Known phishing" would then hold for all of them. The other way round, one page can have a second path that we do not know, such as `/u/0/` on Google, and the correction does not hold there.
- "Known phishing" for `site.example` holds for `www.site.example` too, and the other way round, but not for `shop.site.example` or any other name in front. Each of those is entered on its own. A review holds only for exactly the name that was entered. On places of many people `www` and `m` belong to the same page.
- A review reaches a link only if nothing in its text can name another site, as far as we can read it. A code, a number or a word can still stand for a destination that only the site knows, and an address can be hidden in a way we don't look for: enciphered, compressed, in a rarer code such as base58, or as a very short site name among other characters. In `ref`, `from`, `location` and `code`, plain words with one sign between them can be the name of a site without its dot: `evil-com` is refused, but `evil-de` is not, because `opt-in` and `paris-fr` look the same. Names spelled backwards (`moc-live`) and shortened number forms (`203-0-7025`) are not recognised there either. 32 hexadecimal digits can be an IPv6 address and cannot be told from an ordinary session id. A site that puts `https://` in front of the value of `email` would lead to the site of that email address. A site may also let somebody choose a word such as `orders` as a name, and `/user/orders` is then that person's page. In the path and in the `utm_` values we don't look for codes at all, so hex with dashes (`65-76-69`) is taken for plain numbers there. A page of the site can also send people on by itself, without anything in the link that says so. The link then shows as low risk although it leads elsewhere.
- The other way round, a review does not reach every honest link of the site. Of 10,000 random codes of each of 23 kinds with up to 100 characters, up to 2 in 100 were taken for a hidden address, depending on the kind, and of those with 200 characters about 3 in 100. Of about 91,000 made-up email addresses in 12 forms such as `first.last@example.org`, under 1 in 200 of each form were refused. For such links people see our own result.

One account or key counts once for a link. Only the site and the path count, so a link with a harmless page behind another `?` is the same report. Counts from before the update of 2026-12-29 cannot be put right: answers of accounts and scans that were deleted before it are still in them.

### L7 — Links in a message are judged by their text only

They get no WHOIS or DNS lookup and are not opened. Links in pictures and attachments are not seen. At most 300 links are scored. A link whose site name is longer than 253 characters is not scored, because no such site can exist and judging it would take seconds. It counts as not checked. Only if the link has another, possible site behind an @, the rule for words before an @ rates it. If any link has no score, the result is partial and at least `MEDIUM_RISK`.

### L8 — Statistics cover all users

`/stats` shows totals over all accounts and tokens. A user can see how many scans exist in total, but not whose they are or what they contain.

### L9 — Two copies of the Public Suffix List

The pages and the backend each have their own copy of the list, both from April 2025. Update them together: a test compares every rule. Domain endings created later are treated as unknown, and the last part then counts as the ending.

### L10 — A user can find out that something was already reported

`/report` returns the number of the report, and links that somebody reported before have a lower number than a new one. Somebody who answers, takes the answer back and answers again sees from the number whether anybody else stands behind the report. That shows neither who reported it nor how often. People who mark a scan as phishing or genuine see no counts.

### L11 — One person can have several accounts

Each address gets its own limits, and `ada+1@example.com` is another address than `ada@example.com`. Only the limits per IP address slow this down. The same person can then also count more than once for a link, so the counts that admins see are not proof of that many people.

### L12 — A waiting email is lost if the server stops

Emails, sign-ups and requests for a new email address are worked on right after the answer, in the server process. At an ordinary stop gunicorn gives this work up to 45 seconds to finish. If the process is killed in that moment, or the mail server takes longer, nothing arrives and the person has to ask again.

### L13 — The check against Google's list has never asked Google

It is off, and production refuses it. The client was tested only against a server on the same computer. Strict trimming means that some entries of Google for one exact page can't be found.

---

## 9. Security and Operation

### Accounts

- **Passwords** have 12 to 1,024 characters and are stored with scrypt (N=2^15, r=8, p=3). Common ones, and ones with the address or the product name in them, are refused.
- **Sessions** end after 7 days without use, and after 30 days in any case. The id changes at every sign-in and password change. The cookies are `HttpOnly` and `SameSite=Lax`; in production also `Secure`, with the `__Host-` prefix.
- **Forms** and `POST` requests with a session need a CSRF token, and an `Origin` header must name this site.
- **Email links** work once, for 1 hour, and a new one replaces the old. The code comes after a `#`, so it reaches no server log. Opening the link changes nothing; the button on the page does. Links start with `SITE_URL`, never with the `Host` header.
- **Confirming an address needs the password as well.** Somebody else may have signed up with it. The newest sign-up counts until the address is confirmed, and "Forgot password" works for the person who reads its mail; while signing up needs an invitation, only if one is reserved for the address (see "Invitations").
- **Answers do not tell whether an address has an account.** What differs happens after the answer.
- **Changing the email address** needs the current password twice: on the account page, and on the page that the link in the email to the new address opens. So a stranger who gets that email after a typing mistake cannot take the account. The answer to the form is always the same. If the new address already has a confirmed account, it gets a note instead of a link. An unconfirmed sign-up does not block a change; it is replaced. The old address gets a notice when the change is asked for, in every case, and another when it is done. No limit applies to these notices.
- **A finished change** ends every session except that of the browser that made it, and cancels every open link. API tokens keep working. If the address was taken meanwhile, nothing changes and the link just "doesn't work any more". Choosing a new password with "Forgot password" cancels a change that is still open. A password change on the account page cancels it too, but leaves an open reset link alone. Otherwise somebody who knows the password could use up the reset emails of an hour and make them useless. After a finished change the old address can no longer do that, and there is no link to undo it.
- **Limits and addresses.** The API limits and the limits for changing a password or an address count under the number of the account, not under its address. When an account gives up an address, by a change or by being deleted, a keyed hash of the address points to that count for 2 days. Whoever signs up with it in that time uses the same count: for good if the old account is gone, otherwise until the 2 days are over. All counts end within a day, so none of this gives a fresh allowance. Afterwards the row no longer counts, and the hourly clean-up deletes it (it runs only while pages are opened). Then nothing in the database leads from the old address to the account.
- **Limits:** 10 tries in 15 minutes for each address and 30 for each IP address at sign-in. A browser that has signed in to the account before has its own 10 tries, so a stranger cannot lock the owner out there. On a new device a stranger can still delay the owner: by using up the tries for the address and its 3 reset emails, for up to an hour at a time. Password changes and requests for a new email address: 10 an hour each for each account. Sign-up, reset and new confirmation: 10 an hour for each IP address. They are not refused by email address, because a stranger could then keep the owner out; instead, one address gets at most 3 emails an hour of each kind. IPv6 is counted by /64 network. Notices about a changed password, a new email address or a deleted account are always sent.
- **A password reset** ends every session and turns off all API tokens of the account.
- **Deleting an account** removes its scans, tokens, sessions, links, known browsers and address. Counters in the rate-limit store stay for up to a day, and the keyed hash of the address for 2 days, so that deleting and signing up again does not reset the limits. Backups and log files are not changed. On the server both are kept for 14 days, the backups encrypted, so a deleted account can stay in a backup for that long. The privacy page says so too; the server has to be set up to match it.

Accounts whose address is not confirmed within 7 days are deleted when the site is next used.

### Invitations

`SIGN_UP` says who may create an account: `invite` or `open`. Without the setting it is `invite` in production and `open` elsewhere, and any other value stops the start. Both apps read it, so give them the same value. What people can do without an account does not depend on it.

1. An admin makes an invitation on the admin site and gives its link, `SITE_URL/sign-up#CODE`, to one person. It is shown once and works for 7 days. The code comes after a `#`, so it reaches no server log, and the page takes it out of the address bar. Without JavaScript people paste the link or the code.
2. Signing up reserves it for the typed address for 24 hours, also if that address has an account already. Signing up again with the same address and the same invitation is fine and sends the email again, but the 24 hours still count from the first time. After a typing mistake in the address the invitation is tied to the wrong one for that time; the page says so.
3. Confirming the address uses it up, in the same transaction. "Forgot password" confirms an address too and also needs it. If several are reserved for one address, one is used. While `SIGN_UP` is `open`, confirming needs none but uses up a reserved one, so changing the setting back and forth does not give two accounts for one invitation.

- **One answer for every invitation that does not work**, whether it is unknown, used, cancelled, over or reserved for somebody else. It comes before anything looks at the address, so it tells nothing about accounts. Every try counts for the 10 sign-ups an hour of an IP address.
- **If no reservation is left at the confirmation,** because it is more than 24 hours old or an admin cancelled it, nothing changes (a link that was sent late in the 24 hours can outlive them): no confirmation, no new password, and the link in the email still works until its hour is over. The page says so, which only somebody with that email can see. The way on is to sign up again with the same address and an invitation that works, also the same one if it is not used, cancelled or over.
- **What somebody who knows the code can do.** They can hold the invitation by signing up with any address, again after every 24 hours, until its 7 days are over. While it is reserved they can also try addresses and see whether one is the address it is reserved for, within the 10 tries an hour. That says nothing about accounts. The way out of both: an admin cancels the invitation and makes another.
- **The mark of the address** is deleted when the invitation is used or cancelled. Otherwise it stops counting after 24 hours, and the next clean-up deletes it. A clean-up starts with a visit to a page of the public app, at most once an hour in each process, so without visitors the mark stays in the table.
- **People who are signed in** and open the link of an invitation go to `/check`, as from every sign-up page. The invitation stays as it is.
- **Accounts that were made while signing up was open** and are not confirmed yet need an invitation as well after the change to `invite`. Confirmed accounts notice nothing, also when they reset the password or change the address. A deleted account needs a new invitation to come back.
- **Whose it was** is not stored and not shown. The public app cannot write to the action log, so the use stands only in the row of the invitation.

### Admin site

`python admin/app.py` starts a second app on `http://127.0.0.1:5002` with cookies, keys, limits and a log file of its own. An account is no admin, and an admin has no account.

**Signing in** needs a name, a password of at least 16 characters and a 6-digit code from an authenticator app (TOTP, RFC 6238). Each code works once. One of 10 recovery codes can replace it, also once, but only to sign in. Every failure gives the same answer. There are 10 tries in 15 minutes for each network and for each name. Somebody who already has the password could still guess codes slowly, with even odds after about 240 days, so the overview says when the right password came with a wrong code 5 times or more. A session ends after 30 minutes without use and after 8 hours in any case.

**What admins see.** Numbers about the site, one account at a time by its whole email address, keys of organisations, and the sites and paths that people reported, with the number of answers of each kind. Never the links or messages that somebody checked, and no IP addresses, passwords or tokens. An account stays open for 10 minutes after a search.

**What admins can change.** They can pause an account or end the pause, sign it out everywhere, turn off a token, set its checks per minute (1 to 100) and per day (1 to 1,000), or delete it. They can also make, limit (up to 5,000 checks a day) and turn off keys, mark a report as reviewed, remove one, make and end corrections, and make and cancel invitations. Making a key, changing a limit, deleting an account, making or ending a correction, and making or cancelling an invitation need a fresh code. Five wrong ones in 15 minutes end the session.

**Reports.** Each reported site and path has one row, with how many people called it phishing and how many genuine. A row is marked as new until an admin has reviewed it, and again after a new answer. Removing one deletes both counts for that address. The people keep their scans and their answers there, but these count for nothing any more, unless they answer again.

**Corrections.** An admin can enter a site, or for phishing also a site with a path, of two kinds:

| | Known phishing | Reviewed, no phishing found |
|---|---|---|
| People see | `HIGH_RISK`, with the date and that a person decided it | `LOW_RISK`, with the date and that this does not prove it is safe |
| Holds for | the site a browser opens or a site behind an @, on every port, with and without `www`; the path and everything below it, however it is written | a link to exactly this name, with or without `www` as it was entered, on its usual port, checked without a message, that has no trick in it, names no other address and is not under a path where sites keep what visitors wrote or sent (`/users/`, `/uploads/`, `/forum/`) |
| Ends | when an admin ends it | after 90 days, or when an admin ends it |
| Refused for | a place of many people, or a company's own site, without the path of one page; pages of the service itself | IP addresses, short links, names that imitate a listed company (foreign letters, one letter that is different, its address in front, or its name with a word such as `login`), and every place we know where anyone can put up a page |

Addresses are entered in plain ASCII without `https://`, `?` or `#`. A name with foreign letters goes in as `xn--…`, so that a lookalike cannot pass for the real one. An @ is refused in the name of the site, but not in a path such as `medium.com/@name`. On a place of many people capitals in the path count, because `abc` and `ABC` can be the pages of two people. They do not count for names on services such as Facebook, GitHub and PayPal. The names that show the same pages (`www`, `m`) count as one there. Where every name in front is the site of one customer, as in `ada.netlify.app`, the name is enough and holds for that customer only. Where we know that only the part after the `?` tells the pages apart, as in `youtube.com/watch`, no correction is possible, because it would hold for every page there. The two kinds cannot hold for one site at the same time, and for this `site.example` and `www.site.example` are one site if it has one owner. Each of the two names can have a review of its own. If the database has older corrections for both names, phishing wins, then the newest. A correction changes only what is shown, also for older scans: scores, our own level and everything saved stay as they are. The address stands only in `site_corrections`, never in the action log or a log file.

**What may follow the `?` in a link that a review reaches.** Each name and value is decoded once. If anything is still coded then, if a name stands twice (capitals, `-` and `_` make no difference), or if there is any name or value that the table does not allow, the review does not hold.

| Name | Allowed value |
|---|---|
| `email`, `mail`, `e-mail`, `user_email`, `login_email`, `username`, `user_name` | one plain email address with nothing before its @ that is clearly another address, or plain words |
| names that send people somewhere, such as `next`, `return`, `redirect`, `url`, `to` and `callback` | only an address of the same site: a path that starts with one `/`, or `https://` and exactly this host. Its path and values must pass the same tests, and nothing in it may lead on |
| `ref`, `from`, `location`, `code` | plain words and numbers of up to 7 digits; for `code` also a short code such as `SPRING25` |
| `token`, `sid`, `session`, `sessionid`, `session_id`, `PHPSESSID`, `csrf`, `csrf_token`, `nonce`, `sig`, `signature`, `hash` | a code of at most 64 letters, digits, `-` and `_` |
| `gclid`, `fbclid`, `msclkid`, `gbraid`, `wbraid` | the same, at most 200 |
| `utm_source` and the other names of campaigns | words and short codes, at most 100 characters |
| all others, also `state`, `key` and `id` | plain words and numbers of up to 7 digits |

A code is refused if it could be, or has in it, an IPv4 address written as one number or with other signs for the dots (`203-0-113-9`). It is refused if it reads like an address, forwards or backwards: `https-evil-example`, `evil-dot-com`, `evil-2Eexample`, or `evil-de`. In a code with small and capital letters only the most usual endings count, as in `evil-com-3xYz`, and up to 64 characters also those with two small letters, as in `bit-ly-3xYz`. It is also refused if text or an address comes out when it is read as hex, base32 or base64, from any place in it, and up to four times in a row. The same tests hold for `ref`, `from`, `location` and `code`, but for plain words fewer endings count. They are milder for what stands before the @ of an email address, because a browser would open the site behind the @: `evil.com@` and `www.evil.de@` are refused, `ada.schmidt@` and `evil.de@` are not, although `schmidt` and `de` are endings of sites. Letters that look like a person's name are refused only if all of them together are the code of an address. `state` is no such code because sign-in pages often keep the next address in it, and `key` and `id` because they can name a file or page of somebody. `/user/settings` and a few more pages of the visitor's own account (`login`, `logout`, `register`, `password`, `orders`, `preferences`, `notifications`) are reached, but nothing below them.

**Paused accounts.** The person can sign in, see and delete their scans and delete the account, but not check, report or create a token. Tokens of the account get the answer of an unknown token. A check that is running when the pause begins is not saved. A pause does not stop the person from deleting the account and signing up again; the new account is not paused.

**The action log.** Every search and every change needs a reason and is saved in one transaction with its log entry: without the entry nothing changes. Failed tries to sign in are logged too, those with unknown names up to 500 a day. What the site itself writes there holds no email address, link, code or key. A reason is free text: one that looks like an address, a site, a link, a key or a recovery code, or that has the address of the account or a part of it in it, is refused, but no check finds everything. Nothing deletes old entries.

**Who can get around the log.** The site cannot change it, because the triggers refuse, and it answers `503` if they are missing, off or changed. That does not stop everybody:

- Whoever has the login of the database owner or of a superuser can switch the triggers off or drop the table. The app itself uses the owner's login, so this includes whoever can read `.env` or run code on the server.
- Whoever can edit the database files or a backup can change what is in them.
- Whoever changes something directly in the database, or runs the undo command below, leaves no entry.

**Managing admins** works only in Terminal, with `python scripts/admin_accounts.py` and `create`, `reset-password`, `reset-phone`, `turn-off` or `list`. The first admin needs no proof. For each later one an active admin enters their name, password and a fresh code. The other commands need no proof, so the log cannot say who ran them. If no active admin is left, the next one is made as the first was. Resets and turning off end all sessions of the admin.

**Settings.** In development the app makes two keys once and saves them in `.admin_keys.json`, readable only by its owner and ignored by Git. In production it refuses to start unless:

- all checks of the public app pass (see "Production start-up")
- `ADMIN_SECRET_KEY` and `ADMIN_CODE_KEY` have at least 32 characters, are no placeholders, and differ from each other and from `FLASK_SECRET_KEY`
- `ADMIN_SITE_URL` is an `https://` address with another host name than `SITE_URL`

The app then answers only to that host name. Set `ADMIN_TRUSTED_PROXY_COUNT` to the number of proxies in front of it. With 0 behind a proxy everybody has the same address, so ten wrong sign-ins by anybody lock out every admin for 15 minutes; the app warns about it in its log. If `ADMIN_CODE_KEY` is lost or changed, no code works any more, and every admin needs `reset-phone`.

**Advice for a real deployment.** Put the admin site behind a VPN, or let the proxy accept only a list of known addresses. That also keeps strangers from using up the sign-in tries of an admin whose name they know. Later, give the admin site a database login of its own that does not own `admin_log` and may only read and add entries there. Copy the log regularly to a place that the server cannot change.

**To set it up,** stop the public app, back up the database, run `python scripts/migrate_database.py`, then `python scripts/admin_accounts.py create`. `python scripts/migrate_database.py --undo-admin delete-admin-log` takes the database part back. It deletes every admin and the whole log, and paused accounts are active again. It also takes back the updates for feedback and for invitations, with everything described under "Updating an existing database". Accounts, scans, tokens and reports of phishing stay.

### When Redis or the database is down

Without the rate-limit store, only the landing page, About, Credits, the privacy page and the static files still open. Without the database, empty forms such as sign-in open too for people who are not signed in. Everything that signs in, checks, saves or sends answers `503` in both cases, and so does `/health`. These pages are then counted in the memory of each server process, with the same 60 a minute for each IP address. After a failure they wait a few seconds before they try the store or the database again, so that many page loads cannot tie up the server with waiting. A database that keeps the connection open but says nothing is given up after about 15 seconds at most, on every page: 12 for the answer and 3 for a new connection. While the database is down they are shown as if nobody were signed in. With several processes, each one counts for itself during that time.

### Tokens

Tokens are random (32 bytes) and shown once, on the account page or by `scripts/create_token.py`. Only the SHA-256 hash is stored, and tokens are not written to the log. A lost token cannot be recovered; issue a new one. Turn a token off on the account page. One without an account is turned off on the admin site.

### Production start-up

`FLASK_ENV` values other than `development` and `testing` count as production, also when `FLASK_ENV` is missing or empty. Development must be chosen explicitly, as `.env.example` does. Production refuses to start when:

- `FLASK_SECRET_KEY` is empty or one of a few known placeholder values, including the default, or has fewer than 32 characters
- `RATE_LIMIT_STORAGE_URI` is empty or in-memory (use a shared store such as Redis)
- `FLASK_DEBUG` is on
- `CORS_ALLOWED_ORIGINS` contains `*`
- `SITE_URL` is not an `https://` address, or `SMTP_HOST` or `MAIL_FROM` is missing
- `SIGN_UP` is something else than `invite` or `open` (missing means `invite`)
- `CONTACT_EMAIL` is missing or is not one plain email address. The pages show it as "Contact", so use one that you read. In development it may be empty, and the pages then show no contact

The error message names the setting but never shows the key. The app checks only the length, not whether the key is random, so create a random one.

`python backend/app.py` starts Flask's development server on `127.0.0.1`. For a real deployment use gunicorn, see below; it is in `requirements-server.txt`. The app does not redirect HTTP to HTTPS, so put it behind a proxy that does, because tokens are sent with every request.

In production, session cookies are marked `Secure`, and answers to HTTPS requests carry `Strict-Transport-Security: max-age=31556926`. Browsers then use only HTTPS for this host for a year, so make sure HTTPS works before you switch to production. Subdomains are not included. Behind a proxy, the header is sent only if the proxy sets `X-Forwarded-Proto: https`. Neither applies in development or testing.

Behind a proxy, set `TRUSTED_PROXY_COUNT` to the number of proxies you run. With the default 0, `X-Forwarded-For` is ignored and every client appears to have the proxy's address.

### gunicorn on a Linux server

```bash
pip install --require-hashes --no-deps --only-binary :all: -r requirements-server.txt
gunicorn -c deploy/gunicorn_web.py backend.wsgi:app
gunicorn -c deploy/gunicorn_admin.py admin.wsgi:app
```

Start both from the project folder. `--no-deps` leaves out a package for NVIDIA cards of over 300 MB, which xgboost asks for on Intel and AMD and the app does not use.

- **One process each.** The order of sign-ups and emails is only kept inside one process, and each further one would load the models once more. `TABBAS_THREADS` sets how many requests run at the same time: 8 for the public app and 2 for the admin site if it is not set.
- **A Unix socket each**, open for its owner and group only: `/run/tabbas-web/web.sock` and `/run/tabbas-admin/admin.sock`, or what `TABBAS_SOCKET` says, such as `unix:/run/other/web.sock`. These two variables belong in the environment of the service; they are not read from `.env`.
- **Addresses of visitors.** Over a Unix socket there is no address, so set `TRUSTED_PROXY_COUNT=1` and `ADMIN_TRUSTED_PROXY_COUNT=1`, and let the proxy set `X-Forwarded-For` and `X-Forwarded-Proto` itself. Without the header nothing breaks, but all visitors share one count.
- **Stopping.** gunicorn takes up to 60 seconds: first open requests end, then waiting emails get up to 45 seconds. Whatever stops the service has to wait longer than 60 seconds before it kills it.
- **Logs.** Neither gunicorn nor the app writes a line per request. With `LOG_TO_FILE=off` everything goes to the console, for a server that keeps it, and the project folder can be read-only. The app still needs a temporary folder that it can write to, because link model 3 is loaded from a checked copy there.
- **Is it ready?** `/api/v1/health` also answers with code 200 when the app fell back to link model 2.1 or left out the link rules. Its status is then `degraded`. A new version is right only if it says `status` `ok`, `link_model_version` `3.1` and `link_rules_version` `1.1`. Before the start `python scripts/check_models.py` checks the copied files, and after it `python scripts/check_health.py --socket /run/tabbas-web/web.sock` asks the app. Both end with 0 only if everything is right and take the versions from the approval records.
- **PostgreSQL and Redis** work over Unix sockets too: `DB_HOST=/var/run/postgresql` with an empty `DB_PASSWORD` for peer login, and `RATE_LIMIT_STORAGE_URI=redis+unix:///run/redis-web/redis.sock?db=0`.

### Versions that decide a score

The approval records name the versions of Python, idna, numpy, scikit-learn, tldextract and xgboost that the link model and the rules were checked with. With others the app starts, and warns in the log.

The records were made with Python 3.10.22 and moved to 3.11.18 on 2026-12-28, together with updates of Flask, flask-cors, dnspython, requests, python-dotenv and the packages for training. The five packages above kept their versions. Before that, 87,546 fixed links that are not sealed were scored in the old and in the new environment by the same functions that the app uses:

| Links | Number | Another final score | Another level |
|--|--|--|--|
| Training, validation and practice links of the project | 45,540 | 0 | 0 |
| Invented links: tricks with an @, IP addresses, odd names, foreign letters | 12,489 | 5, by at most 0.165 | 0 |
| 9,000 random characters that did not change, each in 3 places | 27,000 | 0 | 0 |
| All 839 characters that changed between Python 3.10 and 3.11, each in 3 places | 2,517 | 20, by at most 0.072 | 1 |

The links without a difference have the same raw outputs of versions 3.1 and 2.1, to the last bit, and the same rules and reasons. Every link with a difference contains one of the 839 characters. The table shows what the app answers. Version 2.1, which steps in only if version 3.1 cannot be used, differs for links with the same characters, there by up to 0.376.

The reason is the character table of Python itself: 3.10 has Unicode 13, 3.11 has Unicode 14 from 2021. 838 characters are new and one other changed. Only links with such a character can differ, for example because a new digit now counts as a digit. No package can prevent that, and the safe versions of dnspython and transformers need Python 3.11.

**Do not move to Python 3.12 without a new check.** It has Unicode 15 and adds up decimal numbers in another way. On the first version of the same set it changed 73 final scores and 3 levels.

### Updating an existing database

The app does not change existing tables. With an older database, the protected routes answer `503` until it is migrated.

1. Back up the database and stop the app.
2. Run `python scripts/migrate_database.py`.
3. Start the app again.

The script hashes existing tokens, so they keep working, with one exception: tokens that contain whitespace are no longer accepted. The script lists the consumer ids of these tokens; issue new ones with `scripts/create_token.py`. It also adds the new columns to `scan_records` (`consumer_id`, `reported_at` and `report_confirmed`). It switches off the fixed test token that was published in older source code; issue a new one if you used it. Older scans stay stored but have no owner, so the API does not show them. The changes are made together or not at all, and the script can be run again safely.

It also adds the tables for accounts and an empty column `user_id` to `scan_records` and `api_consumers`. Existing tokens and scans belong to no account and stay as they are.

For changing an email address it adds the columns `limit_key` and `limit_key_until` to `users` and `new_email` to `email_links`, and the table `given_up_addresses`. No existing value changes. The counts of the API limits start anew once with this update, because they move from the address to the number of the account. The version before it also works on the updated database. `python scripts/migrate_database.py --undo-email-change` removes these parts again, with any change that is still open, and keeps all accounts, scans and tokens.

For the admin site it adds `paused_at` and `checks_per_minute` to `users`, `contact_note` to `api_consumers`, and the tables `limit_hits`, `admins`, `admin_authenticators`, `admin_recovery_codes`, `admin_sessions` and `admin_log`. No existing value changes. The version before it also works on the updated database, but it does not know what a pause is: paused accounts can check again there. How to take this back is described under "Admin site".

For feedback, corrections and daily limits it adds the tables `genuine_reports` and `site_corrections`, `improve_count` and `reviewed_at` to `phishing_reports`, `feedback_link` and `feedback_may_improve` to `scan_records`, and `checks_per_day` to `users` and `api_consumers`. No existing value changes. It notes on older scans that were confirmed as phishing which report they counted for, so that deleting them takes them out of the count. They count as given without consent. The version before it also works on the updated database, but there deleted scans stay counted and corrections are not shown. Run the script again after using that version, so that the answers from that time can be taken back too.

`python scripts/migrate_database.py --undo-feedback delete-feedback` takes this back. It deletes the answers "genuine" from the counts, all corrections, the consents and the daily limits. Accounts, scans, tokens, admins and reports of phishing stay.

For invitations it adds the table `invitations` and changes nothing else. `python scripts/migrate_database.py --undo-invitations delete-invitations` removes it with all invitations and says how many there were. Accounts that were made with one stay. The version before it also works on the updated database, but there everybody can sign up.

For what to do about a result it adds the empty column `medium_because` to `scan_records` and changes nothing else. `python scripts/migrate_database.py --undo-guidance` removes it again, and every scan stays. The version before it also works on the updated database, and leaves the column empty.

For the check against Google's list it adds five tables that begin with `known_list_` and the empty column `google_check` to `users`, and changes nothing else. `python scripts/migrate_database.py --undo-known-lists delete-known-lists` removes them with everybody's choice and the count of this month. After another update everybody is asked again. The version before it also works on the updated database.

**To go back to a version without accounts,** first run `python scripts/migrate_database.py --undo-accounts delete-all-accounts`. It deletes every account with its scans and tokens, the admins with their log, all invitations, and what the update for feedback added. An older version would also start without that, but it would accept the tokens of accounts as ordinary tokens.

**Backups and PostgreSQL archives made before the migration still contain the old tokens in plain text.** Older log files can contain the last 8 characters of rejected tokens and the start of submitted messages. Delete or protect these files, and replace the old tokens if others could have read them.

### What is stored and logged

New reports hold the site and the path of a link and the counts; those of phishing also scores and the kinds of pressure. Scans are stored with the full URL, the first 1,000 characters of the message and the client's IP address. The answer about a scan and the consent are stored with it. Only the account or token that made them can read them; anyone with database access can read them all. Message text is not written to the log. A submitted URL is logged as a hostname only, reported addresses and corrections are not logged at all, and links found in a message are not logged at all. An unhandled error is logged by type and place only, but `FLASK_DEBUG` is for local use only: with it on, Flask shows or prints full error details, which can include submitted text.

While the check against Google's list is in use, the database also holds each person's choice, a scrambled form of the addresses on the list until Google's answer ends, and the number of calls of each account until the month ends. The log never holds an address that was sent, a scrambled value or the key. More in [known_lists.md](known_lists.md).

---

*Document end — Tabbas Technical Summary v1.0*
