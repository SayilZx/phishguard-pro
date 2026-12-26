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

Checking messages is shown as "Coming soon" until the email model is loaded.

`.env.example` sets `FLASK_ENV=development`, so the copied `.env` works on your own computer. Keep that line: if `FLASK_ENV` is missing or empty, the app treats the machine as a production server and refuses to start with unsafe settings.

The PostgreSQL database named in `.env` must already exist. The tables are created for you.

The trained models are not in the repository. Create the URL model with the commands below and the email model with `scripts/train_distilbert.py`. Without a trained model, the check that needs it is reported as failed. If only one of two checks can run, the result is marked as partial. If no check can run, the scan answers `503` instead of guessing.

```bash
python scripts/build_url_dataset.py download   # public sources, about 350 MB on disk
python scripts/build_url_dataset.py pages
python scripts/build_url_dataset.py build
python scripts/train_xgboost.py check
python scripts/train_xgboost.py train
```

Training also writes `models/xgboost_url_classifier.details.json`. Keep it beside the model: without it the URL check is unavailable.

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
Extracts 23 features from the text of a URL for the XGBoost classifier and converts its output to the app's risk levels. WHOIS and DNS details are looked up and shown, but do not change the score. Internal names and addresses are not looked up.

### NLP Engine
Fine-tuned DistilBERT model that classifies message text as phishing or legitimate. Sentence Transformers compare a message with known phishing messages, but only when the DistilBERT check has completed.

### Community DB
PostgreSQL store for reported phishing URLs, each user's scan history and token hashes. The text of a reported message is not shared with other users.

## License
MIT. The photo, the font and the suffix list library have their own licences; see [CREDITS.md](CREDITS.md).
