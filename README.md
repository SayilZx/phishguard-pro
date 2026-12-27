# PhishGuard Pro

An AI-powered phishing detection system built as a final year project.

## Stack

| Layer | Technology |
|-------|-----------|
| Backend API | Python 3.10, Flask |
| URL Classifier | XGBoost |
| NLP Engine | DistilBERT (HuggingFace) |
| Semantic Search | Sentence Transformers |
| Community DB | PostgreSQL + SQLAlchemy |
| Frontend | HTML/CSS/JS (served by Flask) |

## Project Structure

```
phishing-detection/
├── backend/
│   ├── app.py                  # Flask application factory
│   ├── api/                    # REST API routes and request schemas
│   ├── url_extractor/          # URL feature extraction (WHOIS, DNS, lexical)
│   ├── nlp_engine/             # DistilBERT classifier + sentence encoder
│   ├── community_db/           # PostgreSQL connector, ORM models, queries
│   └── utils/                  # Shared logger and helper utilities
├── frontend/
│   ├── templates/              # Jinja2 HTML templates
│   └── static/                 # CSS, JS, images
├── models/                     # Saved trained model files
├── data/
│   ├── raw/                    # Original downloaded datasets
│   ├── processed/              # Cleaned / feature-engineered CSVs
│   └── embeddings/             # Pre-computed sentence embeddings
├── config/                     # App settings and DB configuration
├── scripts/                    # Training, evaluation, token and migration scripts
├── tests/                      # Automated tests
├── .env.example                # Environment variable template
├── requirements.txt
└── requirements-dev.txt        # Adds the test tools
```

## Setup

```bash
# 1. Clone and enter the project
cd phishing-detection

# 2. Create and activate a virtual environment (Python 3.10)
python3.10 -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
cp .env.example .env
# Edit .env with your database details and a secret key

# 5. Only if you have a database from an older version: back it up, then
#    (the script lists the ids of token owners who need a new token)
python scripts/migrate_database.py

# 6. Create an API token (shown once, so copy it)
python scripts/create_token.py --org "Your name"

# 7. Run the app
python backend/app.py
```

Open http://127.0.0.1:5000. On a Mac, AirPlay often uses port 5000 already; start the app with `FLASK_PORT=5001 python backend/app.py` and open http://127.0.0.1:5001 instead.

| Page | What it does |
|---|---|
| `/` | Landing page. Its link reader shows the real site in a link. It runs in the browser and sends nothing. |
| `/check` | Checks a link. Paste your token into the "API token" box; the page keeps it only for that browser tab. |
| `/history` | Your own scans. |
| `/result` | Every check behind the last result in that tab. |
| `/privacy` | What is stored and what is looked up outside the app. |

Checking messages is shown as "Coming soon" while no approved message model is loaded. **There is no approved message model, so "Message" and "Both" are off.** In the email data collected so far, phishing and ordinary mail can be told apart by shape and source alone, so a model trained on it could not be trusted (`data/processed/message_shortcut_check_v1.json`). Through the API, a message that is sent together with a link still gets its links and a few warning rules checked; the answer is marked as partial.

`.env.example` sets `FLASK_ENV=development`, so the copied `.env` works on your own computer. Keep that line: if `FLASK_ENV` is missing or empty, the app treats the machine as a production server and refuses to start with unsafe settings.

The PostgreSQL database named in `.env` must already exist. The tables are created for you.

The trained models are not in the repository. Create the URL model with the commands below. A message model is loaded only if the committed record `data/processed/message_model_v1.json` approves it and lists the checksum of every file; there is no such record now, and `scripts/train_message_model.py`, which would make the model, does not train while the data fails its shortcut check. It replaces the old `scripts/train_distilbert.py`, whose output is never approved for the app. Without a trained model, the check that needs it is reported as failed. If only one of two checks can run, the result is marked as partial. If no check can run, the scan answers `503` instead of guessing.

```bash
python scripts/build_url_dataset.py download   # public sources, about 350 MB on disk
python scripts/build_url_dataset.py pages
python scripts/build_url_dataset.py build
python scripts/train_xgboost.py check
python scripts/train_xgboost.py train
```

The app looks for the message model in `models/message_model_v1`. If your `.env` already has a line `DISTILBERT_MODEL_PATH`, that line overrides the default: remove or change it.

Training also writes `models/xgboost_url_classifier.details.json`. Keep it beside the model: without it this model is not used.

### Which link model is used

There are two link models. Version 2.1 is the one made by the commands above. Version 3 is used instead only if the committed record `data/processed/url_model_v3_approval.json` says `"approved": true` and lists the checksum of its details file and of both its model files. Without that record the app uses version 2.1.

- If version 3 is approved but a file is missing, damaged or not the approved one, the app writes an error to the log and uses version 2.1.
- The record also covers the code and the lists that decide a score, such as `link_signals.py` and `companies.json`. After any edit of them, even of a text shown to the user, version 3 needs a new approval. `python scripts/approve_link_model.py` writes the record; it approves only with `--approve`.
- To go back to version 2.1 yourself, set `LINK_MODEL=2.1` in `.env` and restart the app.
- One scan uses one model. If version 3 cannot score the link you entered, version 2.1 scores the whole scan.
- `GET /api/v1/health` shows the version in use (`link_model_version`) and whether an approved version 3 had to be left out (`link_model_fallback`). Each scan answer names its version in `model_versions.url`. The version is not saved, so the history cannot show it.
- If neither model can be used, the link check is unavailable.

The scripts treat every URL in the data as text and never open one. The list of phishing links changes over time, so a new download gives a slightly different separate check.

## API

All routes except `/api/v1/health` need a token:

```bash
curl -X POST http://127.0.0.1:5000/api/v1/scan \
  -H "Authorization: Bearer <your token>" \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example.com"}'
```

You can see and report only your own scans. Requests are rate limited per token. See [the technical summary](docs/technical_summary.md) for all routes, limits and error codes.

## Production

Set `FLASK_ENV=production`. This is also the default when `FLASK_ENV` is missing or empty; development must be chosen explicitly. In production the app refuses to start with a placeholder secret key, a key shorter than 32 characters, in-memory rate limits, debug mode or `CORS_ALLOWED_ORIGINS=*`. It cannot tell whether a long key is random, so create one with `python -c "import secrets; print(secrets.token_hex(32))"`.

Production also marks session cookies as secure and sends an HSTS header on HTTPS requests, which tells browsers to use only HTTPS for this host for a year. The app does not redirect HTTP to HTTPS; your proxy should do that.

Rate limits need a shared store such as Redis. Read [Security and Operation](docs/technical_summary.md#9-security-and-operation) first.

## Running the tests

The tests need a PostgreSQL database whose name ends in `_test`; they refuse to run on any other. They do not use the trained models or your `.env` file. The page tests need Google Chrome, which must already be installed.

```bash
pip install -r requirements-dev.txt
createdb phishguard_test
python -m pytest
```

By default they connect to `phishguard_test` on `127.0.0.1:5432` as your system user, without a password. Set environment variables to change that:

| Variable | Default |
|---|---|
| `TEST_DB_HOST` | `127.0.0.1` |
| `TEST_DB_PORT` | `5432` |
| `TEST_DB_USER` | your system user |
| `TEST_DB_PASSWORD` | empty |
| `TEST_DB_NAME` | `phishguard_test` (must end in `_test`) |

```bash
TEST_DB_HOST=127.0.0.1 TEST_DB_USER=tester TEST_DB_PASSWORD=your_password python -m pytest
```

The user must be allowed to create schemas in that database. One migration test also needs a PostgreSQL superuser.

## Test results and what they mean

Please read these results with care. The original figures for the email model and the samples are in [evaluation_results.txt](data/processed/evaluation_results.txt).

- **URL model (version 2.1): one weak signal, not a reliable detector.** It was tested once on 49,102 URLs from domains it had never seen:

  | Level | Phishing caught | Legitimate URLs wrongly flagged |
  |--|--|--|
  | MEDIUM_RISK or higher | 63.1% | 12.5% |
  | HIGH_RISK | 42.4% | 2.7% |

  It also warned about 8 of 72 ordinary Nigerian pages and 8 of 38 others. Most legitimate `http` pages are flagged. Correcting three features and retraining did not make this version better than version 2 overall; the lower false alarm rate comes from the new risk levels, which also catch less phishing. Details are in section 7 of the [technical summary](docs/technical_summary.md).
- **Email model: no meaningful accuracy score yet.** The recorded perfect score came from 100 built-in synthetic emails. The data has only 10 different sentences, and the same sentences were used for training. It says nothing about accuracy on real emails.
- **Ten hand-written samples (earlier models):** 7 of 10 were correct. Three of the five legitimate samples were flagged as phishing.

Do not rely on this project as your only protection against phishing.

## Modules

### URL Extractor
Scores the text of a URL with a trained link model and converts its output to the app's risk levels. Version 2.1 uses 23 features and XGBoost.

WHOIS and DNS details are looked up and shown, but do not change the score. Both lookups together get 4 seconds. One that is too slow, is refused or finds no record is shown as "Couldn't be checked", never as a good sign. Internal names and addresses are not looked up.

The result also lists what can be seen in the address in plain words, for example that a name looks like a known company's or that anyone can make a page there. These are facts and not proof: the model does not tell which of them mattered for the score.

### NLP Engine
DistilBERT classifies message text as phishing or legitimate, and Sentence Transformers compare a message with confirmed reports and with invented attack stories. Both load only with a committed approval record, and both are off at the moment. Nothing is downloaded when the app starts.

### Message checks
Rules that need no model: they find the links in a message (up to 300 are scored, from their text alone; they are never opened or looked up), compare what a link says with where it goes, compare each well-known company the message claims to come from with the links, and notice job messages that ask to download, install, paste or run something. Pages that anyone can make, such as Google Sites, never count as proof of a company. If a link could not be checked, the result is partial and at least `MEDIUM_RISK`. PhishGuard does not scan code or files. The rules are made for English, are not measured on real mail, and miss cases.

### Combined result
The highest score of the completed checks counts, so one dangerous result is never averaged away. Warnings can lift the result to `MEDIUM_RISK`, and nothing lowers it. A message with many links has more chances of a false alarm. "Low risk" does not prove that something is harmless.

### Community DB
PostgreSQL store for reported phishing URLs, each user's scan history and token hashes. The text of a reported message is not shared with other users.

## License
MIT. The photo, the font and the suffix list library have their own licences; see [CREDITS.md](CREDITS.md).
