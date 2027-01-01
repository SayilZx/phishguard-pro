# Tabbas

Tabbas checks links before you open them. Paste a link to see the real site it goes to, get a risk level and read what we noticed, in plain words. It never opens the link.

It misses some phishing links and warns about some genuine ones, so a low score does not prove that a link is safe. [What the tests showed](#test-results-and-what-they-mean) has the figures.

Built by Sayilnen Gerlong as a final year project. The project was formerly called PhishGuard Pro.

## Stack

| Layer | Technology |
|-------|-----------|
| Backend API | Python 3.11, Flask |
| URL Classifier | XGBoost and a model that reads the characters of the link |
| NLP Engine | DistilBERT (HuggingFace) |
| Semantic Search | Sentence Transformers |
| Community DB | PostgreSQL + SQLAlchemy |
| Frontend | HTML/CSS/JS (served by Flask) |

## Project Structure

```
phishguard-pro/
├── backend/
│   ├── app.py                  # Flask application factory
│   ├── accounts/               # Sign-up, sign-in, sessions, email, account pages
│   ├── api/                    # REST API routes and request schemas
│   ├── url_extractor/          # URL feature extraction (WHOIS, DNS, lexical)
│   ├── nlp_engine/             # DistilBERT classifier + sentence encoder
│   ├── community_db/           # PostgreSQL connector, ORM models, queries
│   └── utils/                  # Shared logger and helper utilities
├── admin/                      # The admin site, an app of its own
├── frontend/
│   ├── templates/              # Jinja2 HTML templates
│   └── static/                 # CSS, JS, images
├── models/                     # Saved trained model files
├── data/
│   ├── raw/                    # Original downloaded datasets
│   ├── processed/              # Cleaned / feature-engineered CSVs
│   └── embeddings/             # Pre-computed sentence embeddings
├── config/                     # App settings and DB configuration
│   └── product.py              # The product name, in one place
├── scripts/                    # Training, evaluation, token and migration scripts
├── deploy/                     # What a Linux server needs
├── tests/                      # Automated tests
├── .env.example                # Environment variable template
├── requirements.txt            # What the live app needs
├── requirements-training.txt   # Adds the packages for training and evaluation
├── requirements-dev.txt        # Adds the test tools
└── requirements-server.txt     # For a Linux server: the live app and gunicorn, with checksums
```

## Setup

You need Python 3.11 and a running PostgreSQL server. On a Mac, also the OpenMP library, which xgboost uses. With Homebrew:

```bash
brew install python@3.11 libomp postgresql@16
brew services start postgresql@16
export PATH="$(brew --prefix postgresql@16)/bin:$PATH"      # for createdb, in this terminal
```

Then:

```bash
# 1. Enter the folder of the project
cd phishguard-pro

# 2. Create and activate a virtual environment
python3.11 -m venv .venv311
source .venv311/bin/activate

# 3. Install what the app needs
pip install -r requirements.txt

# 4. Create an empty database
createdb phishguard

# 5. Configure the app
cp .env.example .env
# Edit .env: DB_USER, DB_PASSWORD and FLASK_SECRET_KEY.  With PostgreSQL from Homebrew,
# DB_USER is your user name on the Mac, and DB_PASSWORD stays empty.

# 6. Only if you have a database from an older version: back it up, then
#    (the script lists the ids of token owners who need a new token)
python scripts/migrate_database.py

# 7. Run the app, then create an account at /sign-up
python backend/app.py
```

**A fresh copy has no model files, because they are not in the repository.** The app starts and shows its pages, but every scan answers `503`, and the log says which file is missing. Copy the `models` folder from a computer that has it, or train version 2.1 with the commands below, and restart the app.

The app does not need the packages for training. Only these scripts work with `requirements.txt` alone: `create_token.py`, `migrate_database.py`, `seed_database.py`, `approve_link_model.py`, `approve_link_rules.py`, `measure_checks.py` and `fresh_test_sites.py`. For the others run `pip install -r requirements-training.txt`, best in a second environment.

Open http://127.0.0.1:5000. On a Mac, AirPlay often uses port 5000 already; start the app with `FLASK_PORT=5001 python backend/app.py` and open http://127.0.0.1:5001 instead.

| Page | What it does |
|---|---|
| `/` | Landing page. Its link reader shows the real site in a link. It runs in the browser and sends nothing. |
| `/sign-up`, `/sign-in` | Create an account, or sign in. |
| `/check` | Checks a link. For signed-in people, like the next two. |
| `/history` | Your own scans. |
| `/result` | Every check behind the last result in that tab. |
| `/account` | Email address, password, API tokens, delete all scans, delete the account. |
| `/privacy` | What is stored and what is looked up outside the app. |

**During development no email is sent.** Each one is saved as a file in `dev_emails/` in the project folder, which Git ignores. Open the newest file there to find the link that confirms your address.

Checking messages is shown as "Coming soon" while no approved message model is loaded. **There is no approved message model, so "Message" and "Both" are off.** In the email data collected so far, phishing and ordinary mail can be told apart by shape and source alone, so a model trained on it could not be trusted (`data/processed/message_shortcut_check_v1.json`). Through the API, a message that is sent together with a link still gets its links and a few warning rules checked; the answer is marked as partial.

`.env.example` sets `FLASK_ENV=development`, so the copied `.env` works on your own computer. Keep that line: if `FLASK_ENV` is missing or empty, the app treats the machine as a production server and refuses to start with unsafe settings.

The PostgreSQL database named in `.env` must already exist. The tables are created for you.

The trained models are not in the repository. Create the URL model with the commands below. A message model is loaded only if the committed record `data/processed/message_model_v1.json` approves it and lists the checksum of every file; there is no such record now, and `scripts/train_message_model.py`, which would make the model, does not train while the data fails its shortcut check. It replaces the old `scripts/train_distilbert.py`, whose output is never approved for the app. Without a trained model, the check that needs it is reported as failed. If only one of two checks can run, the result is marked as partial. If no check can run, the scan answers `503` instead of guessing.

```bash
pip install -r requirements-training.txt
python scripts/build_url_dataset.py download   # public sources, about 350 MB on disk
python scripts/build_url_dataset.py pages
python scripts/build_url_dataset.py build
python scripts/train_xgboost.py check
python scripts/train_xgboost.py train
```

The app looks for the message model in `models/message_model_v1`. If your `.env` already has a line `DISTILBERT_MODEL_PATH`, that line overrides the default: remove or change it.

Training also writes `models/xgboost_url_classifier.details.json`. Keep it beside the model: without it this model is not used.

### Which link model is used

The app uses **version 3.1**. The committed record `data/processed/url_model_v3_approval.json` approves it and lists the checksum of its details file and of both its model files. Version 2.1, made by the commands above, stays as the fallback.

The model files are not in the repository, so a fresh copy of the project has no version 3.1. Once version 2.1 is trained, the app uses that and writes an error about version 3.1 to the log. A model that you train yourself has other checksums and is not covered by the record. Test it before you approve it. These scripts made version 3.1; section 2 of the [technical summary](docs/technical_summary.md) says what each one does:

```bash
python scripts/build_url_dataset_v3.py --help
python scripts/train_url_model_v3.py --help
python scripts/approve_link_model.py --help
```

- If version 3 is approved but a file is missing, damaged or not the approved one, the app writes an error to the log and uses version 2.1.
- The record also covers the code and the lists that decide a score, such as `link_signals.py` and `companies.json`. After any edit of them, even of a text shown to the user, version 3 needs a new approval. `python scripts/approve_link_model.py` writes the record; it approves only with `--approve`.
- To go back to version 2.1 yourself, set `LINK_MODEL=2.1` in `.env` and restart the app.
- One scan uses one model. If version 3 cannot score the link you entered, version 2.1 scores the whole scan.
- `GET /api/v1/health` shows the version in use (`link_model_version`) and whether an approved version 3 had to be left out (`link_model_fallback`). Each scan answer names its version in `model_versions.url`. The version is not saved, so the history cannot show it.
- If neither model can be used, the link check is unavailable.

The scripts treat every URL in the data as text and never open one. The list of phishing links changes over time, so a new download gives a slightly different separate check.

### Rules for everyday links

Rules on top of the link model decide about five kinds of links. **They are in use with link model 3.1**, approved in `data/processed/link_rules_approval.json`. They passed their one test, on links that nothing had scored before, together with link model 3.1 (`data/processed/url_evaluation_link_rules.json`). The conditions were fixed beforehand in `data/processed/url_test_plan_everyday_2.json`. That plan has a second test, for link model 3.2, which has not been run. That was version 1.0. Version 1.1 adds the rule for text before an @. It passed a one-time test of its own on 2026-12-28 (`data/processed/url_evaluation_link_rules_1_1.json`): all 486 invented tricks reached their level, and none of 22,421 genuine and 20,544 other links got another result than with version 1.0.

| Kind of link | What the rules do |
|--|--|
| Short links such as `bit.ly/x` | Always `MEDIUM_RISK`, because nobody can see where they go |
| Clear imitations of a company we know, such as `micros0ft.com` | At least `MEDIUM_RISK` |
| Text before an @ in the site part, as in `paypal.com@example.net`, where the real site is `example.net` | At least `MEDIUM_RISK`, and `HIGH_RISK` if the text looks like a website or a known company. Disguised forms (`%40`, a backslash) and invisible text count too. An @ anywhere else, such as `tiktok.com/@name`, changes nothing |
| A proven site of a company we know | Never `HIGH_RISK` for how the link is written, unless it has anything unusual in it, such as another address, a code or words before an @, or others may have written the page |
| Places where anyone can make a page, such as `github.io` or Google Drive | Never vouched for. The rules can use limits of their own here, but validation gave no reason for any, so the usual ones apply |

The app also says when a link hides where it goes, who runs a shared place, and whose proven site an address is on. The API gives every reason that the pages show.

- The rules are used only if `data/processed/link_rules_approval.json` approves them, and only with the link model they were tested with. After any edit of the rules or their lists they stay off until `python scripts/approve_link_rules.py --approve --replace` writes a new record. The script refuses rules that did not pass their test.
- `LINK_RULES=off` turns them off, and link model 3.1 decides alone again. `LINK_RULES=preview` turns them on without an approval, to try them out; the app does not start with it in production.
- `GET /api/v1/health` shows the version in use (`link_rules_version`) and whether approved rules had to be left out (`link_rules_failed`).

### Moving an older copy from Python 3.10 to 3.11

Keep the old environment until you are happy with the new one. The database, `.env` and the models stay as they are.

```bash
# Stop the app first
python3.11 -m venv .venv311
source .venv311/bin/activate
pip install -r requirements.txt
python backend/app.py

# To go back: stop the app, then start it with the old environment (here in .venv)
deactivate
source .venv/bin/activate
python backend/app.py
```

The old environment has packages with known vulnerabilities, so use it only on your own computer. In it, the log warns that link model 3 and the link rules were approved with another version of Python.

**A few links can get another score than with Python 3.10.** Python 3.11 knows 838 more characters, which were added to Unicode in 2021, and changed one other. Only links with one of these characters can differ: in our check 5 of 12,489 invented links got another score, by at most 0.165, and none got another level. When every one of these 839 characters was tried in 3 places, 20 of 2,517 links got another score and 1 got another level. None of the 45,540 links from the project's own data changed at all. Section 9 of the [technical summary](docs/technical_summary.md#versions-that-decide-a-score) has the details.

## API

All routes except `/api/v1/health` need a token. Create one on your account page. `scripts/create_token.py` makes tokens without an account, and older ones keep working.

```bash
curl -X POST http://127.0.0.1:5000/api/v1/scan \
  -H "Authorization: Bearer <your token>" \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example.com"}'
```

**Changed:** `reasons` in the answer used to be empty for `LOW_RISK`. It now holds everything that the pages show, also for a low score, so use `verdict` to tell the level. `link_signs` has only what we noticed in the address, and `checks` has only why each check gave its level.

You can see only your own scans, and say only about those if the result was right: `POST /api/v1/report` takes `scan_id`, `answer` (`phishing`, `genuine` or `unsure`) and `may_improve`. If a person corrected the result of a site, `correction` in the answer says so, `verdict` follows it, and the scores and `own_verdict` stay those of our own check. Requests are rate limited per account, for the website and all its tokens together, or per token if it has no account. See [the technical summary](docs/technical_summary.md) for all routes, limits and error codes.

## The check against Google's list

Tabbas can also ask Google Web Risk whether a link is on its lists, for people who agree to it. This is **off**, and production refuses to switch it on until a separate service holds the key. No link has ever been sent to Google. To try the pages on your own computer, set `GOOGLE_WEB_RISK=stand-in` in `.env`: nothing is sent, and invented links such as `https://deceptive.example/login` get results that say "Test result, not from Google". The design, what would be sent and what is kept are in [docs/known_lists.md](docs/known_lists.md).

## The CERT Polska Warning List

Tabbas can also look for a link in its own copy of the CERT Polska Warning List. Nothing is sent to anyone for this. It is **off**, and switching it on is refused until there is a job that downloads the list. So far there are only invented entries, and their results say "Test result, not from CERT Polska". The link model was partly trained and tested on this list, so a match doesn't show how good the model is. Tabbas isn't connected with or endorsed by CERT Polska. How to try it, and the design, are in [docs/known_lists.md](docs/known_lists.md).

## Admin site

A separate app for the people who run Tabbas. The public site has no link to it and none of its pages. It shows numbers about the site, finds one account by its whole email address, and can pause, limit or delete it. It also looks after keys for organisations, shows what people said about links, can correct the result of a site, and makes invitations for signing up. Every search and every change goes into a log that the site can't edit. Admins never see there what people checked.

```bash
# 1. Stop the public app, back up the database, then update it
python scripts/migrate_database.py

# 2. Make the first admin.  You need an authenticator app on your phone
python scripts/admin_accounts.py create

# 3. Start the admin site beside the public app
python admin/app.py
```

Open http://127.0.0.1:5002 and sign in with the name, the password and a code from the app. Keep the 10 recovery codes on paper: they are shown once, and each one signs you in once without the phone.

| Problem | What to do |
|---|---|
| Lost password | `python scripts/admin_accounts.py reset-password` |
| Lost or new phone | `python scripts/admin_accounts.py reset-phone`. It also makes new recovery codes |
| Somebody should no longer be an admin | `python scripts/admin_accounts.py turn-off` |

On your own computer the keys of the admin site are made for you and saved in `.admin_keys.json`, which Git ignores. In production set `ADMIN_SECRET_KEY` and `ADMIN_CODE_KEY`, two different long random keys, and `ADMIN_SITE_URL`, an https address on another host than the public site. Set `ADMIN_TRUSTED_PROXY_COUNT` to the number of proxies in front of it, or strangers can lock out every admin. If `ADMIN_CODE_KEY` is lost, every admin needs `reset-phone`. Put the admin site behind your proxy and best also behind a VPN. The [technical summary](docs/technical_summary.md) has the details.

### Invitations

In production people need an invitation to sign up. Make one under "Invitations" on the admin site and send its link to one person: it is shown once and works for 7 days and one account. To let everybody sign up, set `SIGN_UP=open` for both apps and restart them. On your own computer it is `open` unless you set `SIGN_UP=invite`.

## Production

Set `FLASK_ENV=production`. This is also the default when `FLASK_ENV` is missing or empty; development must be chosen explicitly. In production the app refuses to start with a placeholder secret key, a key shorter than 32 characters, in-memory rate limits, debug mode, `CORS_ALLOWED_ORIGINS=*`, or without the https address of the site (`SITE_URL`), a mail server (`SMTP_HOST`, `MAIL_FROM`) and an address where people can reach you (`CONTACT_EMAIL`). The admin site needs these settings too. It cannot tell whether a long key is random, so create one with `python -c "import secrets; print(secrets.token_hex(32))"`.

Production also marks session cookies as secure and sends an HSTS header on HTTPS requests, which tells browsers to use only HTTPS for this host for a year. The app does not redirect HTTP to HTTPS; your proxy should do that.

On a Linux server gunicorn runs the two apps, each in one process behind a proxy on the same machine:

```bash
pip install --require-hashes --no-deps --only-binary :all: -r requirements-server.txt
gunicorn -c deploy/gunicorn_web.py backend.wsgi:app
gunicorn -c deploy/gunicorn_admin.py admin.wsgi:app
```

After a change of `requirements.txt`, make the server file again with `python scripts/lock_server_requirements.py`.

Rate limits need a shared store such as Redis. If it cannot be reached, only `/`, `/about`, `/privacy`, `/credits` and the static files still open. If the database cannot be reached, empty forms such as sign-in open too, but whatever signs in, checks, saves or sends answers `503`. Read [Security and Operation](docs/technical_summary.md#9-security-and-operation) first.

## Running the tests

The tests need a PostgreSQL database whose name ends in `_test`; they refuse to run on any other. They do not use your `.env` settings, and only a few use the trained models. Those are skipped if the files are missing. The page tests need Google Chrome, which must already be installed.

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

- **Link model (version 3.1): better than version 2.1, but still one weak signal.** Both versions were tested once, together, on 4,455 phishing and 5,600 genuine links from websites that neither had seen:

  | Level | Phishing caught: 3.1 | 2.1 | Genuine links wrongly flagged: 3.1 | 2.1 |
  |--|--|--|--|--|
  | MEDIUM_RISK or higher | 65.6% | 46.5% | 4.1% | 15.4% |
  | HIGH_RISK | 40.6% | 18.6% | 0.6% | 3.5% |

  Each rate is the mean of the rate for homepages and the rate for pages with a path. By the rule set before the test, version 3.1 replaces version 2.1. **It did not reach the target of 75% caught at MEDIUM_RISK.** It did meet both targets for false alarms (at most 5% and 1%).

  What to know before you rely on it:

  - **It misses more than a third of phishing links** (by plain count 1,719 of 4,455, or 39%). **"Low risk" never means safe.**
  - **Genuine sites on endings that phishing often uses, such as `.shop`, are often flagged.** At MEDIUM_RISK version 3.1 is worse here than version 2.1: 29.3% against 26.2%, and for homepages 43.1% against 28.2%. At HIGH_RISK it is 7.9% against 9.3%.
  - **A warning says little about some kinds of links**, because genuine ones get it too:

    | Genuine links wrongly flagged | MEDIUM_RISK or higher: 3.1 | 2.1 | HIGH_RISK: 3.1 | 2.1 |
    |--|--|--|--|--|
    | Short links | 96.1% | 99.3% | 87.0% | 98.3% |
    | Customer sites on shared hosting (homepages) | 83.9% | 90.1% | 43.5% | 43.0% |
    | Shared files | 42.6% | 49.5% | 24.4% | 38.9% |

  - Only 349 of the phishing links have a path, though they make up half of the caught rate.
  - The genuine links come from a web crawl. We assume that they are genuine; nobody checked them by hand.
  - A name that imitates a company can still score low. `micros0ft.com` does, although the app says that it looks like Microsoft.

  These figures cannot be compared with the earlier test of version 2.1 (63.1% caught and 12.5% false alarms at MEDIUM_RISK, on 49,102 links): the links are different. Details of both tests are in section 7 of the [technical summary](docs/technical_summary.md).
- **Email model: no meaningful accuracy score yet.** The recorded perfect score came from 100 built-in synthetic emails. The data has only 10 different sentences, and the same sentences were used for training. It says nothing about accuracy on real emails.
- **Ten hand-written samples (earlier models):** 7 of 10 were correct. Three of the five legitimate samples were flagged as phishing.

Do not rely on this project as your only protection against phishing.

## Modules

### URL Extractor
Scores the text of a URL with a trained link model and converts its output to the app's risk levels. Version 3.1 adds up two models: XGBoost on numbers about the link, and a model that reads groups of characters. Version 2.1 uses only XGBoost, on 23 features.

WHOIS and DNS details are looked up and shown, but do not change the score. The age of a website and its certificate history are not in the score either; section 7 of the technical summary says why. Both lookups together get 4 seconds. One that is too slow, is refused or finds no registration record is shown as "Couldn't be checked", never as a good sign. A missing mail or name server is shown as "Not found". Internal names and addresses are not looked up.

The result also lists what can be seen in the address in plain words, for example that a name looks like a known company's or that anyone can make a page there. These are facts and not proof: the model does not tell which of them mattered for the score. For short links, shared hosting and shared files the app adds that genuine ones often get a warning too. The lists of companies and shared places are not complete, and a name that is only one letter off a short company name is often missed.

### NLP Engine
DistilBERT classifies message text as phishing or legitimate, and Sentence Transformers compare a message with known phishing messages and with invented attack stories. Both load only with a committed approval record, and both are off at the moment. Nothing is downloaded when the app starts.

### Message checks
Rules that need no model: they find the links in a message (up to 300 are scored, from their text alone; they are never opened or looked up), compare what a link says with where it goes, compare each well-known company the message claims to come from with the links, and notice job messages that ask to download, install, paste or run something. Pages that anyone can make, such as Google Sites, never count as proof of a company. If a link could not be checked, the result is partial and at least `MEDIUM_RISK`. Tabbas does not scan code or files. The rules are made for English, are not measured on real mail, and miss cases.

### Combined result
The highest score of the completed checks counts, so one dangerous result is never averaged away. Warnings can lift the result to `MEDIUM_RISK`, and nothing lowers it. A message with many links has more chances of a false alarm. "Low risk" does not prove that something is harmless.

### Community DB
PostgreSQL store for links that people called phishing or genuine (only the site and the path, and how many people said so), corrections made by an admin, accounts, each user's scan history, and hashes of passwords, sessions and tokens. Of a reported message only the names of its warning signs are added to that list, never its text. What people say never changes a score by itself.

## License
MIT. The lists of links behind the link model have their own terms. The authors of PhreshPhish ask that it "should only be used for anti-phishing research". The terms of Common Crawl make the user cover its costs if a third party makes a claim about the use, and name training a model as such a use. See [CREDITS.md](CREDITS.md) and [`data/link_sources_v3.json`](data/link_sources_v3.json).

The photo, the font and the suffix list library have their own licences; see [CREDITS.md](CREDITS.md).
