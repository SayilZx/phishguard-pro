"""
scripts/seed_database.py
=========================
Database initialisation and seed data script for Tabbas.

Run from the project root AFTER setting up your .env file:
    source .venv311/bin/activate
    python scripts/seed_database.py

What this script does
----------------------
  1. Calls init_db() to CREATE TABLE IF NOT EXISTS for all ORM models.
  2. Inserts 20 sample PhishingReport rows covering all 4 attack types
     (URGENCY, IMPERSONATION, FEAR, REWARD_BAITING).
  3. Generates a 384-dim Sentence Transformer embedding for each sample
     and stores it in the message_embedding JSON column.
  4. Creates one development APIConsumer with a random token, printed once.
  5. Prints a formatted summary of everything inserted.

After running this script, the sentence encoder's similarity store is
pre-populated so the /api/v1/scan endpoint can perform similarity
matching even before any real scans have been submitted.

Safe to re-run
--------------
Each PhishingReport is inserted only if its URL is not already stored.
A stored sample without an embedding gets one if the encoder is available.
The APIConsumer is inserted only if the development consumer does not exist.
Its token cannot be shown again; use scripts/create_token.py for another one.
"""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.community_db.db_connector import init_db, get_db
from backend.community_db.queries import create_api_consumer, save_phishing_report
from backend.community_db.models import APIConsumer, PhishingReport
from backend.nlp_engine.sentence_encoder import SentenceEncoder
from backend.utils.logger import describe_exception, get_logger
from config.product import PRODUCT_NAME

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Sample phishing data — 20 entries covering all 4 cue types
# ---------------------------------------------------------------------------
# Each entry: (url, message_text, attack_types, confidence)

SEED_PHISHING: list[tuple] = [

    # ── URGENCY ──────────────────────────────────────────────────────────────
    (
        "http://paypal-account-suspended.tk/verify",
        "Your PayPal account has been suspended. You must verify your identity "
        "within 24 hours or your account will be permanently closed. "
        "Click here immediately to restore access.",
        ["URGENCY", "IMPERSONATION"], 0.97,
    ),
    (
        "http://secure-appleid-locked.com/unlock",
        "URGENT: Your Apple ID has been locked due to too many failed attempts. "
        "Act now to unlock your account before it expires tonight.",
        ["URGENCY", "FEAR"], 0.95,
    ),
    (
        "http://amazon-order-update.xyz/login",
        "Your Amazon account access will expire in 12 hours. "
        "Click here immediately to re-authenticate and avoid losing your purchase history.",
        ["URGENCY", "IMPERSONATION"], 0.93,
    ),
    (
        "http://netflix-billing-update.ml/payment",
        "Final notice: Your Netflix subscription will be cancelled tonight due to a "
        "billing issue. Update your payment details now to avoid interruption.",
        ["URGENCY"], 0.91,
    ),
    (
        "http://chase-bank-alert.info/secure",
        "Your Chase account is at risk! We detected unusual activity. "
        "You have 48 hours to confirm your identity or your account will be restricted.",
        ["URGENCY", "FEAR"], 0.96,
    ),

    # ── IMPERSONATION ────────────────────────────────────────────────────────
    (
        "http://paypa1-secure-login.com/webscr",
        "Dear PayPal customer, we noticed a recent login from an unrecognised device. "
        "Please sign in to confirm this was you and secure your account.",
        ["IMPERSONATION", "FEAR"], 0.94,
    ),
    (
        "http://microsoft-support-team.net/verify",
        "This is a message from the Microsoft Security Team. "
        "Your Windows licence has been flagged for unusual activity. "
        "Please call our toll-free number or visit the link to resolve this.",
        ["IMPERSONATION"], 0.89,
    ),
    (
        "http://google-account-recovery.ml/signin",
        "Google Account Team: We detected a sign-in attempt from Russia. "
        "If this was not you, click here to secure your account now.",
        ["IMPERSONATION", "FEAR"], 0.92,
    ),
    (
        "http://irs-tax-refund-2024.com/claim",
        "IRS TAX REFUND NOTICE: You are eligible for a $1,247 tax refund. "
        "Submit your banking details to receive your refund within 5 business days.",
        ["IMPERSONATION", "REWARD_BAITING"], 0.98,
    ),
    (
        "http://dhl-package-update.xyz/track",
        "DHL Express: Your package could not be delivered. "
        "A customs fee of £2.99 is outstanding. Pay now to release your parcel.",
        ["IMPERSONATION"], 0.88,
    ),

    # ── FEAR ────────────────────────────────────────────────────────────────
    (
        "http://security-breach-alert.tk/protect",
        "WARNING: Your email account has been compromised in a data breach. "
        "Your password and personal data may have been exposed. "
        "Click here immediately to change your credentials and protect yourself.",
        ["FEAR", "URGENCY"], 0.96,
    ),
    (
        "http://bank-fraud-department.ml/confirm",
        "FRAUD ALERT: An unauthorised transaction of £450 was attempted on your account. "
        "Please verify your identity immediately to prevent further illegal access.",
        ["FEAR", "URGENCY"], 0.97,
    ),
    (
        "http://legal-action-pending.com/respond",
        "You have outstanding debt that has been referred to our legal department. "
        "Failure to respond within 72 hours will result in court proceedings being initiated.",
        ["FEAR"], 0.90,
    ),
    (
        "http://account-compromised-alert.net/fix",
        "Your account credentials were found on the dark web. "
        "Hackers may already have access to your banking and social media accounts. "
        "Act now to secure all your accounts.",
        ["FEAR", "URGENCY"], 0.95,
    ),
    (
        "http://virus-detected-now.tk/remove",
        "CRITICAL ALERT: Our security scan detected 3 viruses on your device. "
        "Your personal data is at risk. Download our free removal tool immediately.",
        ["FEAR", "URGENCY"], 0.93,
    ),

    # ── REWARD_BAITING ───────────────────────────────────────────────────────
    (
        "http://lucky-winner-2024.com/claim",
        "Congratulations! You have been randomly selected as our monthly prize winner! "
        "You have won a £500 Amazon gift card. Click here to claim your reward before "
        "it expires in 24 hours.",
        ["REWARD_BAITING", "URGENCY"], 0.98,
    ),
    (
        "http://free-iphone-giveaway.tk/enter",
        "You are our 1,000,000th visitor! As a special reward, you have been selected "
        "to receive a free iPhone 15 Pro. Complete the short survey to claim yours now.",
        ["REWARD_BAITING"], 0.97,
    ),
    (
        "http://bitcoin-investment-returns.ml/join",
        "Exclusive investment opportunity: Our AI trading system generates 300% returns "
        "in 30 days with zero risk. Join now and receive a £100 bonus on your first deposit.",
        ["REWARD_BAITING"], 0.96,
    ),
    (
        "http://cashback-reward-centre.com/redeem",
        "Your loyalty points have reached the redemption threshold. "
        "You have £75 in unclaimed cashback rewards waiting. "
        "Log in now to transfer funds to your bank account.",
        ["REWARD_BAITING", "IMPERSONATION"], 0.91,
    ),
    (
        "http://survey-complete-prize.net/collect",
        "Thank you for completing our survey! As promised, your £250 reward "
        "is ready to be transferred. Enter your bank details below to receive payment.",
        ["REWARD_BAITING"], 0.94,
    ),
]

# ---------------------------------------------------------------------------
# Development API consumer
# ---------------------------------------------------------------------------
TEST_ORG_NAME = "PhishGuard Development Team"
TEST_EMAIL    = "dev@phishguard.local"


# ---------------------------------------------------------------------------
# Main seeding logic
# ---------------------------------------------------------------------------

def _embed(encoder: SentenceEncoder | None, message: str, idx: int) -> list[float] | None:
    """Embedding of a sample, or None if it cannot be computed."""
    if encoder is None or not encoder.is_loaded:
        return None
    try:
        vector = encoder.encode(message)
        return vector.tolist() if vector.any() else None   # all zeros = failure
    except Exception as exc:  # noqa: BLE001
        log.warning("Embedding failed for seed #%d: %s", idx, describe_exception(exc))
        return None


def seed(verbose: bool = True) -> None:
    """Run the full database seeding pipeline."""

    def _print(msg: str) -> None:
        if verbose:
            print(msg)

    _print("\n" + "━"*62)
    _print(f"  {PRODUCT_NAME} — Database Seed Script")
    _print("━"*62)

    # ── Step 1: Initialise schema ────────────────────────────────────────────
    _print("\n[1/4] Initialising database schema …")
    try:
        init_db()
        _print("  ✓ Tables created (or already exist).")
    except Exception as exc:
        _print(f"  ✗ init_db() failed: {describe_exception(exc)}")
        _print("  Check your database connection in .env and retry.")
        raise

    # ── Step 2: Load sentence encoder ────────────────────────────────────────
    _print("\n[2/4] Loading Sentence Transformer for embedding generation …")
    try:
        encoder = SentenceEncoder()
        if encoder.is_loaded:
            _print(f"  ✓ Encoder loaded: {encoder._model_name}  "
                   f"(dim={encoder.embedding_dim})")
        else:
            _print("  ⚠ Encoder not available — embeddings will be stored as None.")
    except Exception as exc:
        _print(f"  ⚠ Encoder load failed: {exc} — continuing without embeddings.")
        encoder = None

    # ── Step 3: Insert PhishingReport seed data ───────────────────────────────
    _print(f"\n[3/4] Inserting {len(SEED_PHISHING)} phishing report samples …")
    inserted = 0
    skipped  = 0
    embedded = 0

    with get_db() as session:
        for idx, (url, message, attack_types, confidence) in enumerate(SEED_PHISHING, 1):

            existing = session.query(PhishingReport).filter(PhishingReport.url == url).first()
            if existing:
                skipped += 1
                status = "already stored"
                # An earlier run may have had no encoder, or a user may have
                # reported the URL first without a message
                if existing.message_embedding is None:
                    existing.message_embedding = _embed(encoder, message, idx)
                    if existing.message_embedding is not None:
                        embedded += 1
                        status = "embedding added"
                _print(f"  [{idx:02d}] {status:30s} — {url[:50]}")
                continue

            embedding = _embed(encoder, message, idx)
            embedded += embedding is not None

            save_phishing_report(
                session,
                url               = url,
                message_text      = message,
                message_embedding = embedding,
                attack_types      = attack_types,
                url_score         = None,
                nlp_score         = None,
                combined_score    = confidence,
                confidence        = confidence,
                source            = "seed",
            )

            inserted += 1
            _print(f"  [{idx:02d}] {'inserted':30s} — {url[:50]}")

    _print(f"\n  ✓ PhishingReports: {inserted} inserted, {skipped} already existed.")

    # ── Step 4: Create test API consumer ─────────────────────────────────────
    _print("\n[4/4] Creating development API consumer …")
    token: str | None = None
    with get_db() as session:
        existing = (
            session.query(APIConsumer)
            .filter(APIConsumer.org_name == TEST_ORG_NAME, APIConsumer.email == TEST_EMAIL)
            .first()
        )
        if existing:
            consumer_id = existing.id
            _print(f"  ⚠ Already exists (id={consumer_id}). Its token cannot be shown again; "
                   "use scripts/create_token.py for a new one.")
        else:
            consumer, token = create_api_consumer(
                session, org_name=TEST_ORG_NAME, email=TEST_EMAIL,
            )
            consumer_id = consumer.id
            _print(f"  ✓ Development API consumer created (id={consumer_id}).")

    # ── Summary ───────────────────────────────────────────────────────────────
    _print("\n" + "━"*62)
    _print("  SEED SUMMARY")
    _print("━"*62)
    _print(f"  PhishingReports inserted : {inserted}")
    _print(f"  Already stored           : {skipped}")
    _print(f"  APIConsumer ID           : {consumer_id}")
    _print("")
    _print("  Attack type coverage:")

    type_counts: dict[str, int] = {}
    for _, _, types, _ in SEED_PHISHING:
        for t in types:
            type_counts[t] = type_counts.get(t, 0) + 1
    for t, count in sorted(type_counts.items()):
        _print(f"    {t:<20} {count} samples")

    _print(f"\n  Message embeddings stored: {embedded}")
    _print("")
    if token is not None:
        # Always shown, even with verbose=False: this is the only opportunity
        print("  Development API token (copy it now; it is not shown again):")
        print(f"  {token}")
        _print("")
    _print("  To test the API:")
    _print('  curl -X POST http://localhost:5000/api/v1/scan \\')
    _print('    -H "Content-Type: application/json" \\')
    _print('    -H "Authorization: Bearer <your token>" \\')
    _print('    -d \'{"url": "http://paypal-account-suspended.tk/verify"}\'')
    _print("━"*62 + "\n")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    seed(verbose=True)
