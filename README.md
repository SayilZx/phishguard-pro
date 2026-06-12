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
├── scripts/                    # Training and evaluation scripts
├── tests/                      # Unit tests per module
├── .env.example                # Environment variable template
└── requirements.txt
```

## Setup

```bash
# 1. Clone and enter the project
cd phishing-detection

# 2. Activate virtual environment
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
cp .env.example .env
# Edit .env with your DB credentials and secret key

# 5. Run the app
python backend/app.py
```

## Modules

### URL Extractor
Extracts lexical, host-based, and WHOIS features from a URL for the XGBoost classifier.

### NLP Engine
Fine-tuned DistilBERT model that classifies email/page text as phishing or legitimate. Sentence Transformers are used for semantic similarity against known phishing templates.

### Community DB
PostgreSQL-backed store for crowd-reported phishing URLs, analyst feedback, and detection history.

## License
MIT
