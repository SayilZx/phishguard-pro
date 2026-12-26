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

Open http://127.0.0.1:5000 and paste the token into the "API token" box. The page keeps it only for that browser tab.

The PostgreSQL database named in `.env` must already exist. The tables are created for you.

The trained models are not in the repository. Create them with `scripts/train_xgboost.py` and `scripts/train_distilbert.py`. Without a trained model, the check that needs it is reported as failed. If only one of two checks can run, the result is marked as partial. If no check can run, the scan answers `503` instead of guessing.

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

Set `FLASK_ENV=production`. The app then refuses to start with a known placeholder secret key, in-memory rate limits, debug mode or `CORS_ALLOWED_ORIGINS=*`. It does not detect short or weak keys, so set `FLASK_SECRET_KEY` to a long random value. Rate limits need a shared store such as Redis. Read [Security and Operation](docs/technical_summary.md#9-security-and-operation) first.

## Test results and what they mean

The original figures are in [evaluation_results.txt](data/processed/evaluation_results.txt). Please read them with care:

- **URL model:** tested on 2,000 phishing URLs and only 100 legitimate ones. It scored 97.95%, but always guessing "phishing" would score 95.2%. It wrongly flagged 9 of the 100 legitimate URLs.
- **Email model:** the recorded perfect score came from 100 built-in synthetic emails. The data has only 10 different sentences, and the same sentences were used for training. It says nothing about accuracy on real emails.
- **Ten hand-written samples:** 7 of 10 were correct. Three of the five legitimate samples were flagged as phishing.

Do not rely on this project as your only protection against phishing.

## Modules

### URL Extractor
Extracts 23 features from the text of a URL for the XGBoost classifier. WHOIS and DNS details are looked up and shown, but do not change the score. Internal names and addresses are not looked up.

### NLP Engine
Fine-tuned DistilBERT model that classifies message text as phishing or legitimate. Sentence Transformers compare a message with known phishing messages, but only when the DistilBERT check has completed.

### Community DB
PostgreSQL store for reported phishing URLs, each user's scan history and token hashes. The text of a reported message is not shared with other users.

## License
MIT
