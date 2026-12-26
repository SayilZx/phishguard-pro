"""Unit tests of the text cleaning and of the message classifier without a model."""

import pytest


# --- Preprocessor ------------------------------------------------------------

@pytest.mark.parametrize("raw, cleaned", [
    ("<b>Click &amp; verify</b> your account!", "Click & verify your account!"),
    ("<p>One</p><p>Two</p>", "One Two"),
    ("before<script>var x = 'hidden';</script>after", "before after"),
    ("<style>p { color: red }</style>text", "text"),
    ("a<!-- hidden -->b", "a b"),
    ("pay\u200bpal", "paypal"),                 # zero-width space
    ("\ufeffhello\u202e", "hello"),             # byte order mark, direction override
    ("one\t two\r\n\n three ", "one two three"),
    ("cafe\u0301", "caf\u00e9"),                # composed form
    ("a\x07b", "ab"),
    ("&nbsp;", ""),
    ("", ""),
    (None, ""),
])
def test_clean_text(raw, cleaned):
    from backend.nlp_engine.preprocessor import clean_text

    assert clean_text(raw) == cleaned


def test_clean_text_lowercase_option():
    from backend.nlp_engine.preprocessor import clean_text

    assert clean_text("PayPal NOW", lowercase=True) == "paypal now"
    assert clean_text("PayPal NOW") == "PayPal NOW"


@pytest.mark.parametrize("text, urls", [
    ("Go to http://evil.example/verify and www.safe.example.",
     ["http://evil.example/verify", "www.safe.example"]),
    ("(see https://a.example/x)", ["https://a.example/x"]),
    ("http://a.example http://a.example", ["http://a.example"]),
    ("no links here", []),
    ("", []),
])
def test_extract_urls_from_text(text, urls):
    from backend.nlp_engine.preprocessor import extract_urls_from_text

    assert extract_urls_from_text(text) == urls


class WordTokenizer:
    """One token per word."""

    def __call__(self, text, max_length, **options):
        return {"input_ids": text.split()[:max_length]}

    def decode(self, tokens, **options):
        return " ".join(tokens)


def test_truncate_to_token_limit():
    from backend.nlp_engine.preprocessor import truncate_to_token_limit

    text = "one two three four"
    assert truncate_to_token_limit(text, WordTokenizer(), max_tokens=2) == "one two"
    assert truncate_to_token_limit(text, WordTokenizer(), max_tokens=10) == text
    assert truncate_to_token_limit("", WordTokenizer()) == ""


def test_truncate_still_shortens_when_the_tokenizer_fails():
    from backend.nlp_engine.preprocessor import truncate_to_token_limit

    def broken(*args, **kwargs):
        raise RuntimeError("tokenizer failed")

    result = truncate_to_token_limit("word " * 5000, broken, max_tokens=10)
    assert 0 < len(result) < 1000


def test_is_english():
    from backend.nlp_engine.preprocessor import is_english

    assert is_english("Please click here to verify the account that you have with us")[0] is True
    assert is_english("Veuillez confirmer votre compte bancaire imm\u00e9diatement s'il vous pla\u00eet")[0] is False
    assert is_english("")[0] is False


# --- Classifier without a trained model (torch is a stand-in) ----------------

@pytest.fixture(scope="module")
def classifier():
    from backend.nlp_engine.distilbert_classifier import DistilBertClassifier

    return DistilBertClassifier()


def test_r7_classifier_admits_that_it_only_counts_keywords(classifier):
    assert classifier.is_loaded is False
    assert classifier.mode == "keyword_baseline"
    assert classifier.predict("Hello there")["mode"] == "keyword_baseline"
    assert classifier.predict_with_cues("Hello there")["mode"] == "keyword_baseline"


def test_keyword_score_rises_with_suspicious_words(classifier):
    calm = classifier.predict("See you at lunch tomorrow")
    pushy = classifier.predict(
        "Urgent: verify your PayPal password immediately or your account is suspended")
    assert calm["label"] == "legitimate" and pushy["label"] == "phishing"
    assert 0 <= calm["probability"] < 0.5 <= pushy["probability"] <= 1


@pytest.mark.parametrize("text, cues", [
    ("Your account will be suspended today", {"URGENCY", "FEAR"}),
    ("A message from PayPal", {"IMPERSONATION"}),
    ("Congratulations, you have won a prize", {"REWARD_BAITING"}),
    ("See you at lunch", set()),
    ("A pineapple on the table", set()),        # contains "apple", but not as a word
])
def test_cue_detection(classifier, text, cues):
    result = classifier.predict_with_cues(text)
    assert {cue for cue, found in result["cues"].items() if found} == cues
    assert {cue for cue, words in result["cue_keywords_found"].items() if words} == cues


def test_empty_text_is_not_reported_as_analysed(classifier):
    assert classifier.predict_with_cues("<b></b>")["mode"] != "neural"


def test_r7_neural_model_that_fails_is_not_reported_as_neural(classifier, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("model failed")

    monkeypatch.setattr(classifier, "_mode", "neural")
    monkeypatch.setattr(classifier, "_model", broken)
    monkeypatch.setattr(classifier, "_tokenizer", broken)
    assert classifier.predict_with_cues("Please verify your account")["mode"] != "neural"


# --- Sentence encoder --------------------------------------------------------

class CountingModel:
    """Encodes a text as its counts of the letters a and b."""

    def encode(self, text, **options):
        import numpy as np

        vector = np.zeros(384, dtype=np.float32)
        vector[0], vector[1] = text.count("a"), text.count("b")
        return vector


@pytest.fixture
def encoder():
    from backend.nlp_engine.sentence_encoder import SentenceEncoder

    encoder = SentenceEncoder()
    assert encoder.is_loaded is False
    encoder._model = CountingModel()
    return encoder


def test_similarity_to_stored_threats(encoder):
    store = [{"embedding": encoder.encode("a"), "text": "", "meta": {"id": 1}},
             {"embedding": encoder.encode("b"), "text": "", "meta": {"id": 2}}]
    same = encoder.is_known_threat("bbb", store)
    assert same["is_threat"] is True
    assert same["similarity"] == pytest.approx(1.0, abs=1e-4)
    assert same["best_match_meta"]["id"] == 2
    halfway = encoder.is_known_threat("ab", store)      # 45 degrees from both
    assert halfway["is_threat"] is False
    assert halfway["similarity"] == pytest.approx(0.7071, abs=1e-3)


def test_encoder_without_a_model_gives_a_zero_vector():
    from backend.nlp_engine.sentence_encoder import SentenceEncoder

    vector = SentenceEncoder().encode("hello")
    assert vector.shape == (384,) and not vector.any()
