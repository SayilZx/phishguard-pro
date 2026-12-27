"""
backend/link_rules/names.py
===========================
Tells whether the name of a site is a clear imitation of a listed company.  Text only.

    foreign   letters of another alphabet:      a Cyrillic "paypal", also as xn--
    front     the company's address in front:   paypal.com.evil.example
    swap      digits or letters that look alike: micros0ft, rnicrosoft, net-flix
    typo      one letter off:                   faceboook, payapl
    pressed   the name with a pressing word:    paypal-login, securenetflix

link_signals.py looks for the same things and more, as an input of the link model.  It
may be wrong now and then, because the model weighs it.  A rule decides alone, so this
one is stricter, and it leaves doubtful names out:

  * the exact name with another ending (company.xx) may be a national site,
  * the name with an ordinary word (facebookmarketing) may be a partner or a fan,
  * a name that is also a word or a short code (Chase, Visa, Wise) counts only with a
    digit for a letter, with .com behind it in front of another site, or beside nothing
    but words that ask for a sign-in or money.  A few that everybody knows as companies
    (Amazon, Gmail, Outlook) count beside words such as "support" too,
  * one wrong letter counts only for names of six letters or more (with five, only a
    letter typed twice or two swapped), not if the result is a
    word or another firm, and not if it changes the first letter of a short name.

The company lists are companies.json and companies_more.json.  An address that either of
them names, confirmed or not, is never an imitation.
"""

from __future__ import annotations

import json
import re
import unicodedata
from pathlib import Path
from typing import Iterator, NamedTuple, Optional

from backend.url_extractor.feature_extractor import _SUFFIXES, _is_ip_address
from backend.url_extractor.link_signals import (
    COMPANIES_PATH, NEAR_WORDS, _MILD, _NOT_NAMES, _ORDINARY, _PRESSING, _WORDS_FOR_KIND, Lookalike, Parts,
    _in_letters, _latin_shape, _one_letter_off, _only_pressing, _plain, _script, _site_and_labels, _tokens,
)

FOLDER = Path(__file__).resolve().parent
COMPANIES_MORE_PATH = FOLDER / "companies_more.json"

# Beside a name that is also a word, only these count
_ASKING = frozenset("""
    login logon signin secure security verify verified verification verif confirm confirmation account
    accounts password unlock suspended billing restore recovery recover webmail authenticate authentication
    validate validation refund redelivery blocked limited wallet
""".split())
# Names of companies_more.json that are also words, places or people.  Short ones count as words anyway.
_WORDS_TOO = frozenset("""
    archive access union fidelity sterling polaris keystone unity titan coronation providus jaiz lotus carbon branch
    opera indeed reddit pinterest signal discord square shopify notion canva target costco nintendo playstation
    roblox trello airtel vodafone orange etisalat interswitch remita selar konga jiji bolt indrive quora medium
    tumblr patreon twitch snapchat yahoo wordpress cloudflare oracle nvidia hermes emirates qantas expedia
""".split()) - {
    # made-up words, which nobody uses for anything else
    "pinterest", "shopify", "nintendo", "playstation", "roblox", "vodafone", "etisalat", "interswitch", "snapchat",
    "patreon", "tumblr", "wordpress", "cloudflare", "providus", "expedia", "nvidia", "reddit", "airtel", "canva",
    "trello", "costco", "remita", "konga", "selar", "quora", "yahoo", "indrive"}

# Words that companies write like a code: LINE, SEEK
_WORDS_AS_CODES = frozenset("line seek tim ing sap elta strato".split())
# Beside a code these ask for money too.  Beside a word they are common: target-rewards
_ASKING_CODES = _ASKING | frozenset("payment payments reward rewards claim".split())

# Names that are also words, but long and particular enough for one wrong letter
_PARTICULAR = frozenset("amazon santander telegram".split())
# Genuine firms, words and places one letter away from a company name
_NEAR = NEAR_WORDS | frozenset("""
    ausport gramex fairbnb bfinance citicbank combank commtank lacoste laposta lapost acebook quirkbooks salesforge
    rejolut shope shoper shopex shopie shoppy klasna inkedin playstack postel westpaw westpack westpak wallart
    nestflix youtuber citbank citizbank citygroup tiktak ticktock telegramm telegrama amazones amazonka walmark
    klarner googie goodle paypad payplan dropbop dropbix spotifier linkedins revoluta barcleys masterclass
    mastercars masterchef metamark samsons instagramer thelegram gihub toktok iclout
    delivery deliver password passwords discount discounts discovercars getdigital swissport interest netteller
    flipart postgroup cloudflareaccess verizonconnect reddithelp
""".split())
# Beside a distinctive name these words are as common on genuine sites
_HARMLESS = frozenset("center centre care team desk".split())
# Codes and places that nobody else uses together with a word such as "tracking" or "support"
# Listed as words or short, but made up or used for one company only: any pressing word beside them counts
_BRANDS = frozenset("""
    1xbet absa adyen agoda amazon badoo baidu bunq bybit cashapp dstv etoro etsy evri fastmail fcmb figma gcash glovo
    gmail gojek gtco hulu huobi ikea ionos itau jumia kedco konga kuda lemfi lidl lyft mailru monzo multichoice naver
    nnpc nzpost opay opensea oppo optus paytm quora rolex santander selar shein singpost skype sncf sparkasse stanbic
    telegram telus tesco udemy usaa usps viber vimeo waec xbox xero yahoo zelle ziggo zoho
""".split())
# Ordinary words or common short names, but best known as companies.  Every other word beside them has to press
_LIKE_DISTINCTIVE = _PARTICULAR | _BRANDS | {"dhl", "apple", "outlook", "messenger", "zoom", "steam", "discord", "uber"}
# Small capitals, which a reader takes for the letter
_SMALL_CAPITALS = str.maketrans("ᴀʙᴄᴅᴇɢʜɪᴊᴋʟᴍɴᴏᴘʀᴛᴜᴠᴡʏᴢ", "abcdeghijklmnoprtuvwyz")
_DIGIT_LOOKS = {"0": "o", "1": "li", "2": "z", "3": "e", "4": "a", "5": "s", "6": "gb", "7": "t", "8": "b", "9": "gq"}
_MORE_SHAPES = str.maketrans("сɛєпшь", "ceenwb")      # beside those in link_signals.py
_LETTER_LOOKS = {"l": "i", "i": "l"}
_NEAR_KEYS = {letter: near for letter, near in zip(
    "qwertyuiopasdfghjklzxcvbnm",
    ("wa", "qeas", "wrsd", "etdf", "ryfg", "tugh", "yihj", "uojk", "ipkl", "ol", "qwsz", "wedaxz", "erfscx", "rtgdvc",
     "tyhfbv", "yugjnb", "uihkmn", "iojlm", "opk", "asx", "zsdc", "xdfv", "cfgb", "vghn", "bhjm", "njk"))}
_VOWELS = frozenset("aeiouy")
_LIKE_LETTERS = tuple(map(set, ("ce", "uv", "nm", "gq", "sz", "ck", "bd", "bp", "dt")))
_LETTER_PAIRS = {"rn": "m", "vv": "w", "cl": "d"}
_COMMON_ENDS = ("group", "online", "cloud", "net")          # of names
_COMMON_ENDINGS = frozenset("com net org co".split())
_MIDDLES = frozenset("com gov org co edu net ac".split())            # cbn.gov.ng, x.co.uk


class Names(NamedTuple):
    strong: dict[str, str]          # name as in a link -> company
    ordinary: dict[str, str]        # names that are also words or short codes
    added: set[str]                 # strong names that only companies_more.json has
    codes: set[str]                 # ordinary names that are short codes, such as MTN
    own_letters: set[str]           # how the companies write their names: "itaú"
    several_words: set[str]         # names that their owners may write with a hyphen
    one_letter_off: dict[str, str]  # wrong spelling -> name
    loosely: dict[str, str]         # any other wrong letter, which counts beside a pressing word only
    listed: dict[str, set[str]]     # every address, confirmed or not -> companies
    confirmed: dict[str, list[str]] # confirmed address -> companies, the one it is named after first


def read_companies(path: Path) -> list[dict]:
    """The companies of a list, none if there is no such file."""
    return json.loads(path.read_text(encoding="utf-8"))["companies"] if path.is_file() else []


def _letters_of(name: str) -> str:
    """The letters of a name with their accents: ``Crédit Agricole`` -> ``créditagricole``."""
    return "".join(ch for ch in unicodedata.normalize("NFC", name.lower()) if ch.isalnum())


def _spoken(company: dict) -> tuple[str, ...]:
    return (company["name"].removesuffix(".com"), *company.get("also", ()))


def _agrees(label: str, spoken: list[str]) -> Optional[str]:
    """
    How the name in an address agrees with a spoken name of the company, or None.

    ``whole``  the spoken name is in it, with more than a letter or two: airtelbusiness
    ``start``  it is the start of the spoken name: hangseng of Hang Seng Bank

    "customs" of the Nigeria Customs Service and "etesco" are neither.  Many others use such names.
    """
    if label in spoken or any(len(name) >= 4 and name in label and len(label) >= len(name) + 3 for name in spoken):
        return "whole"
    return "start" if any(name.startswith(label) for name in spoken) else None


def load_names() -> Names:
    strong, ordinary, listed, confirmed, several_words = {}, {}, {}, {}, {"walmart", "canalplus"}
    added, codes, own_letters = set(), set(), set()
    first = read_companies(COMPANIES_PATH)
    everyone = [*first, *read_companies(COMPANIES_MORE_PATH)]
    all_spoken = {_plain(name) for company in everyone for name in _spoken(company)}
    for number, company in enumerate(everyone):
        is_new = number >= len(first)
        domains = [*company["domains"], *company.get("unconfirmed", ())]
        for domain in domains:
            listed.setdefault(domain, set()).add(company["name"])
        for domain in company["domains"]:
            confirmed.setdefault(domain, []).append(company["name"])
        spoken = _spoken(company)
        names = [_plain(name) for name in spoken]
        codes |= {_plain(name) for name in spoken if re.fullmatch(r"[A-Z]{3,6}|[A-Z]{2,4}[a-z]{1,2}", name)}
        own_letters |= {_letters_of(name) for name in spoken}
        several_words |= {_plain(name) for name in [*spoken, *domains] if re.search(r"[ &-]", name)}
        labels = [_SUFFIXES.extract_str(domain).domain for domain in domains]
        labels = [_plain(label) for label in labels if label not in _NOT_NAMES and len(label) >= 5]
        starts: set[str] = set()
        if is_new:
            # companies.json is short, and its addresses are brands too: hotmail, skype.  The long list is not like that
            said = [*names, *(_plain(name.replace("&", " and ")) for name in spoken)]
            starts = {label for label in labels if _agrees(label, said) == "start"} - all_spoken
            labels = [label for label in labels if _agrees(label, said)]
        names += labels
        for position, name in enumerate(names):
            if len(name) < 3 or name in _NOT_NAMES:
                continue
            is_word = (name in _ORDINARY or (position == 0 and company.get("exact_case"))
                       or (is_new and (len(name) < 6 or name in _WORDS_TOO or name in starts)))
            if is_new and not is_word and name not in strong:
                added.add(name)
            (ordinary if is_word else strong).setdefault(name, company["name"])
    for domain, companies in confirmed.items():
        companies.sort(key=lambda company: _plain(company) not in _plain(domain))
    for name in ordinary:
        strong.pop(name, None)
    return Names(strong, ordinary, added, (codes & ordinary.keys()) - _WORDS_AS_CODES, own_letters, several_words, *wrong_spellings(strong, ordinary, added), listed, confirmed)


def _letter_twice(name: str) -> set[str]:
    """``ebaay``.  Not the last letter: ``airtell`` is another name."""
    return {name[:at] + name[at] + name[at:] for at in range(len(name) - 1)} - {name}


def _is_near_key(letter: str, others: str) -> bool:
    return any(letter == other or letter in _NEAR_KEYS.get(other, "") for other in others)


def _wrong_spellings_of(name: str, is_added: bool) -> set[str]:
    slips = _letter_twice(name) if len(name) >= 4 else set()
    if len(name) < 5:
        return slips
    slips |= {name[:at] + name[at + 1] + name[at] + name[at + 2:] for at in range(len(name) - 1)} - {name}
    if is_added and 7 <= len(name) < 9:
        slips |= {name[:at] + name[at + 1:] for at in range(1, len(name) - 1)}
    if len(name) == 5 or (is_added and len(name) < 9) or (name.endswith("bank") and len(name) < 8):
        return slips
    common = next((end for end in _COMMON_ENDS if name.endswith(end)), None) if len(name) < 10 else None
    found = set(slips)
    for spelling in _one_letter_off(name) - slips:
        # A long name with any wrong letter is hardly a name of its own
        if len(spelling) > len(name) and len(name) < 9:
            at = next((at for at, (one, other) in enumerate(zip(spelling, name)) if one != other), len(name))
            # A finger that hit two keys.  "nextflix" and "amazone" are names of their own
            if at == len(name) or not _is_near_key(spelling[at], name[max(at - 1, 0):at + 1]):
                continue
        if len(spelling) == len(name) and len(name) < 9:
            seen, meant = next((one, other) for one, other in zip(spelling, name) if one != other)
            # "coincase" and "metatask" are names of their own too
            if not (_is_near_key(seen, meant) or {seen, meant} <= _VOWELS or {seen, meant} in _LIKE_LETTERS):
                continue
        if spelling[0] != name[0] and len(name) <= 7:
            continue
        if not (common and spelling.endswith(common)):
            found.add(spelling)
    return found


def wrong_spellings(strong: dict[str, str], ordinary: dict[str, str], added: set[str]
                    ) -> tuple[dict[str, str], dict[str, str]]:
    """
    Wrong spellings of the names, each with the name: clear ones, and those that need a
    pressing word beside them.  Of the clear ones:

    One letter missing or, in names of nine letters or more, any letter wrong or added.
    In shorter ones only a letter near the right key or like it.  Names of five letters, short
    bank names and short names of companies_more.json are too close to words and to genuine
    names (ubank, tcbank, regione), so of them only slips count: a letter typed twice or two
    swapped, and for the last kind a letter left out.  Of ordinary words only a letter typed
    twice.  Also left out: names that end in the same common word (glsgroup, qcloud), and
    another first letter in a short name (lithub, potify).
    """
    wrong, loosely = {}, {}
    known = strong.keys() | ordinary.keys() | _NEAR
    for name in [*strong, *(_PARTICULAR & ordinary.keys())]:
        for spelling in _wrong_spellings_of(name, name in added):
            if spelling not in known:
                wrong.setdefault(spelling, name)
        if len(name) >= (7 if name in added else 6):
            for spelling in _one_letter_off(name) - known:
                if spelling[0] == name[0]:
                    loosely.setdefault(spelling, name)
    for name in ordinary:
        if len(name) >= 7:
            for spelling in _letter_twice(name) - known:
                wrong.setdefault(spelling, name)
    return wrong, loosely


NAMES = load_names()
_BY_LENGTH: dict[int, list[str]] = {}
for _name in (*NAMES.strong, *NAMES.ordinary):
    if len(_name) >= 4:
        _BY_LENGTH.setdefault(len(_name), []).append(_name)


def _ends_of(host: str) -> Iterator[str]:
    labels = host.split(".")
    return (".".join(labels[start:]) for start in range(len(labels)))


def listed_owners(host: str) -> set[str]:
    """The listed companies that a host belongs to, confirmed or not."""
    return set().union(*(NAMES.listed.get(end, ()) for end in _ends_of(host)))


def proven_owner(host: str) -> Optional[tuple[list[str], str]]:
    """``(companies, their address)`` if the host is under a confirmed address of a listed company."""
    return next(((NAMES.confirmed[end], end) for end in _ends_of(host) if end in NAMES.confirmed), None)


def company_of(name: str) -> str:
    return NAMES.strong.get(name) or NAMES.ordinary[name]


# ---------------------------------------------------------------------------
# One word
# ---------------------------------------------------------------------------

def _same_look(word: str) -> Optional[str]:
    """The company name that ``word`` looks like, if characters were swapped."""
    spellings = {word, *(word.replace(pair, one) for pair, one in _LETTER_PAIRS.items())}
    spellings |= {word[:at] + "cl" + word[at + 1:] for at, letter in enumerate(word) if letter == "d"}     # bardays
    for spelling in spellings:
        for name in _BY_LENGTH.get(len(spelling), ()):
            if spelling == name:
                if name != word and len(name) >= 6 and (
                        name in NAMES.strong or name in _PARTICULAR or len(name) >= 8):
                    return name                                             # rnicrosoft
                continue
            # Without a digit only distinctive names count: "appie" is a word, "lnstagram" is not
            letters_too = len(name) >= (6 if name in NAMES.strong and name not in NAMES.added else 7)
            if (letters_too or any(ch.isdigit() for ch in spelling)) and all(
                    seen == meant or meant in _DIGIT_LOOKS.get(seen, "")
                    or (letters_too and _LETTER_LOOKS.get(seen) == meant) for seen, meant in zip(spelling, name)):
                return name                                                 # micros0ft, app1e, lnstagram
    return None


def _imitates(word: str) -> Optional[tuple[str, str]]:
    """``(kind, name)`` if one word is a wrong spelling of a company name."""
    if len(word) < 4 or word in NAMES.strong or word in NAMES.ordinary or word in _NEAR:
        return None
    if name := _same_look(word):
        return "swap", name
    name = NAMES.one_letter_off.get(word)
    return ("typo", name) if name else None


_PRESSING_GLUED = tuple(word for word in _PRESSING if len(word) >= 3 and word not in _HARMLESS)
_PRESSING_LONG = tuple(word for word in _PRESSING if len(word) >= 5)


def _without_pressing(token: str, asks: bool = False) -> Iterator[tuple[str, str]]:
    """``(rest, pressing word)`` for words written together: ``paypallogin``."""
    if asks and len(token) > 6 and token.endswith("id"):
        yield token[:-2], "id"              # "appleid" beside "support"
    for word in _PRESSING_GLUED:
        if len(token) > len(word) + 3:
            # "accountwise" is a word with an ending, "wiseaccount" is not
            if token.startswith(word) and token != word + "wise":
                yield token[len(word):], word
            if token.endswith(word):
                yield token[:-len(word)], word


# ---------------------------------------------------------------------------
# One label of a host
# ---------------------------------------------------------------------------

def _pressed_together(tokens: list[str]) -> Optional[str]:
    """A name of several words beside a pressing word: ``wells-fargo-login``, ``pay-pal-login``."""
    for start in range(len(tokens)):
        for end in range(start + 2, min(start + 5, len(tokens)) + 1):
            name, rest = "".join(tokens[start:end]), [*tokens[:start], *tokens[end:]]
            if len(name) >= 6 and name in NAMES.strong and any(
                    _only_pressing(word) and not word.isdigit() and word not in _HARMLESS for word in rest):
                return name
            if len(name) >= 6 and name in NAMES.ordinary and all(map(_only_pressing, rest)) and _ASKING.intersection(rest):
                return name
    return None


def _without_limited(label: str) -> str:
    """
    ``shop-limited`` and ``shoplimited`` -> ``shop``: the usual end of a company's full name.
    Beside another pressing word it stays: ``shop-account-limited``.
    """
    start = label.removesuffix("limited").rstrip("-_")
    if start == label or len(start) < 3 or any(
            token in _PRESSING or token.startswith(_PRESSING_LONG) or token.endswith(_PRESSING_LONG)
            for token in _tokens(start)):
        return label
    return start


def _look_at_label(label: str, others: list[str]) -> Optional[tuple[str, str]]:
    """
    Args:
        others: Words of the other labels, which can hold the pressing word.
    """
    label = _without_limited(label)
    if label in _NEAR:
        return None
    tokens = _tokens(label)
    asks = any(_only_pressing(token) and not token.isdigit() and token not in _MILD for token in tokens)
    glued = [(rest, word) for token in tokens if token not in NAMES.strong for rest, word in _without_pressing(token, asks)]
    glued += [(rest, word) for once, _ in glued for rest, word in _without_pressing(once)]
    joined = "".join(token for token in tokens if not _only_pressing(token))
    together = [joined] if all(len(token) > 1 for token in tokens) else []      # "l-cloud" is not "icloud"
    for word in dict.fromkeys([*tokens, *(rest for rest, word in glued if len(word) > 3), *together]):
        # "faceb00k2" and "paypa1-24": try the word without digits at its end too
        for form in dict.fromkeys([word, word.rstrip("0123456789")]):
            # "ntt-west" is not "natwest"
            if (found := _imitates(form)) and (found[0] == "swap" or word != joined or joined in tokens):
                return found
            if asks and form in _NEAR and form not in NAMES.ordinary and (name := _same_look(form)):
                return "swap", name                                             # linkedln-login
            if asks and form in NAMES.loosely:
                return "typo", NAMES.loosely[form]                              # coincase-login
    if name := _pressed_together(tokens):
        return "pressed", name

    # login.company.xx may be a national site, so words of other labels need more beside the name
    asked = [word for word in others if word in _ASKING] if len(tokens) > 1 else []
    for token in tokens:
        name = token.strip("0123456789") if token not in NAMES.strong else token
        rest = [word for word in tokens if word != token]
        pressing = [word for word in rest if _only_pressing(word) and not word.isdigit() and word not in _HARMLESS]
        if name in NAMES.strong and (asked or pressing):
            return "pressed", name
        if name in _BRANDS and name in NAMES.ordinary and any(word not in _MILD and word != "connect" for word in pressing):
            return "pressed", name
        words = _PRESSING - _MILD - {"connect"} if name in _LIKE_DISTINCTIVE else (
            _ASKING_CODES if name in NAMES.codes else _ASKING)
        if name in NAMES.ordinary and words.intersection(rest) and (
                all(map(_only_pressing, rest)) or (name in NAMES.codes and len(name) >= 4)):
            return "pressed", name
    for name, word in glued:
        name = name if name in NAMES.strong else name.strip("0123456789")
        # "fidelitybankonline" may be a bank of that name
        if name in NAMES.strong and not (name.endswith("bank") and word in _MILD):
            return "pressed", name
        if name in NAMES.ordinary and ((len(name) >= 4 and word in _ASKING) or (len(name) >= 5 and asks)):
            return "pressed", name
    # A name cut by a hyphen: pay-pal.  Not "capital-one", which its owner may write so.
    if len(joined) >= 6 and joined in NAMES.strong and joined not in tokens and joined not in NAMES.several_words:
        return "swap", joined
    return None


def _address_in_front(labels: list[str]) -> Optional[str]:
    """A whole company address before the real name: ``paypal.com.evil.example``, ``paypal-com.evil.example``."""
    words, text = [word for label in labels for word in _tokens(label)], ".".join(labels)
    for parts in (labels, words):
        for start in range(len(parts)):
            # cbn-gov-ng: three parts of a listed address are no coincidence
            if parts is words and ".".join(parts[start:start + 3]) in NAMES.listed and len(parts) > start + 2 and (
                    parts[start + 1] in _MIDDLES):
                return min(NAMES.listed[".".join(parts[start:start + 3])])
            # A short one only with its dots: "fb.com.evil.example"
            if (len(parts[start]) < 3 and parts is words) or (parts is words and parts[start] not in NAMES.strong
                                         and not (parts[start] in _LIKE_DISTINCTIVE and parts[start + 1:start + 2] == ["com"])
                                         and not re.search(rf"(?:^|[.-]){parts[start]}\.", text)):
                continue                    # "office-com" may be anyone's, "usps.com-parcel" is not
            for end in range(start + 2, min(start + 4, len(parts)) + 1):
                address = ".".join(parts[start:end])
                if address in NAMES.listed and (address != "gov.uk" or parts is labels):
                    return min(NAMES.listed[address])
            # "telegram.com.evil.example": the dots make an address of any name
            if parts is labels and parts[start] in NAMES.ordinary and len(parts[start]) >= 3 and (
                    parts[start + 1:start + 2] == ["com"] and len(parts) > start + 2):
                return company_of(parts[start])
            if parts[start] in NAMES.strong and parts[start + 1:start + 2] and parts[start + 1] in _COMMON_ENDINGS:
                return company_of(parts[start])
    for name, following in zip(labels, labels[1:]):
        if name in NAMES.strong and re.match(r"(?:uk|us|de|fr|it|es|nl|ca|au|in|br|ng)-", following):
            return company_of(name)         # paypal.uk-account.example
    return None


def _in_foreign_letters(label: str) -> Optional[str]:
    letters = _in_letters(label)
    seen = "-".join(filter(None, (_latin_shape(token.translate(_SMALL_CAPITALS).translate(_MORE_SHAPES)) for token in _tokens(letters))))
    name = seen if seen in NAMES.strong or seen in NAMES.ordinary else None
    if name and _letters_of(letters) in NAMES.own_letters:
        return None                         # "itaú", but not "paypál"
    has_other_alphabet = any(ch.isalpha() and _script(ch) != "LATIN" for ch in letters)
    if name:
        # "visà" is a word with an accent
        return name if len(name) >= 4 and (
            has_other_alphabet or name in NAMES.strong or name in _LIKE_DISTINCTIVE
            or any(ord(ch) in _SMALL_CAPITALS for ch in letters)) else None
    found = _look_at_label(seen, [])
    return found[1] if found else None


# ---------------------------------------------------------------------------
# A whole link
# ---------------------------------------------------------------------------

def lookalike(parts: Parts, may_be_anyones: bool) -> Optional[Lookalike]:
    """
    The company that the name of a site clearly imitates, or None.

    Args:
        may_be_anyones: True in a place where anyone can make a page.  There the part in
                        front is the name that somebody chose.
    """
    host = parts.host
    owned_by = listed_owners(host)
    if _is_ip_address(host) or (owned_by and not may_be_anyones) or host.endswith(".translate.goog"):
        return None
    _, labels = _site_and_labels(host, may_be_anyones)
    if labels and labels[0] == "www":
        labels = labels[1:]
    if not labels:
        return None
    registered = _SUFFIXES.extract_str(host)
    real_site = registered.top_domain_under_public_suffix or ".".join(host.split(".")[-2:])

    def result(kind: str, company: str, label: str) -> Optional[Lookalike]:
        if company in owned_by:             # onedrive.live.com is Microsoft's
            return None
        in_front = label != real_site.split(".")[0]
        return Lookalike(kind, company, _WORDS_FOR_KIND[kind].format(
            company=company, site=real_site,
            part=f"The part in front of the real site ({real_site})" if in_front else "The site name"))

    for label in reversed(labels):
        if label.startswith("xn--") and (name := _in_foreign_letters(label)):
            return result("foreign", company_of(name), label)
    labels = ["" if label.startswith("xn--") else label for label in labels]
    if company := _address_in_front(labels):
        return result("front", company, labels[0])
    *in_front, name = labels
    if found := _look_at_label(name, [token for label in in_front for token in _tokens(label)]):
        return result(found[0], company_of(found[1]), name)
    # paypal.secure-login.example: the registered name only asks, so the name in front is the bait
    asking = _tokens(name)
    if in_front and all(map(_only_pressing, asking)) and (len(asking) > 1 or _ASKING.intersection(asking)):
        for label in in_front:
            if label in NAMES.strong or (
                    label in NAMES.ordinary and len(label) >= 4 and not may_be_anyones):
                return result("pressed", company_of(label), label)
    if may_be_anyones and name in NAMES.strong and len(name) >= 5:
        found = result("exact", company_of(name), name)
        return found and found._replace(reason=(
            f"The part in front of {real_site} is the name {found.company}. Anyone can pick a name there, "
            f"so it may not be from {found.company}."))
    for label in reversed(in_front):
        if found := _look_at_label(label, []):
            return result(found[0], company_of(found[1]), label)
    return None
