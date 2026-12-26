"""
R10 (pages), R11 (dependencies and .env.example) and R12 (documentation).

The R10 tests are static: they read the HTML and JavaScript as text and do not
run it in a browser.  They show that the right code is there, not that it works;
tests/test_pages.py runs the pages in a real browser.
"""

import ast
import hashlib
import re
import sys

import pytest

from tests.conftest import PROJECT_ROOT, tracked_files
from tests.test_config import settings_variables

JS = PROJECT_ROOT / "frontend" / "static" / "js"


def script_code():
    """All page scripts, without comments."""
    code = "\n".join(path.read_text(encoding="utf-8") for path in sorted(JS.glob("*.js")))
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)
    return re.sub(r"(?m)(^|\s)//.*$", "", code)


# --- R10: pages (static checks) ----------------------------------------------

@pytest.mark.parametrize("page", ["/check", "/history", "/result"])
def test_r10_every_page_that_uses_the_api_has_one_token_box(client, page):
    """Static check of the HTML that the server sends."""
    html = client.get(page).get_data(as_text=True)
    assert html.count('id="token-form"') == 1
    assert html.count('id="token-input"') == 1
    assert re.search(r"<label[^>]*for=\"token-input\"", html)


def test_r10_token_is_kept_in_session_storage_only():
    """Static check of the scripts."""
    code = script_code()
    key = re.search(r"(\w+)\s*=\s*['\"]phishguard_api_token['\"]", code).group(1)
    assert re.search(rf"sessionStorage\.setItem\(\s*{key}\b", code)
    assert re.search(rf"sessionStorage\.getItem\(\s*{key}\b", code)
    for call in re.findall(r"localStorage[^;\n]*", code):
        assert "token" not in call.lower() and key not in call, call
    assert "document.cookie" not in code


def test_r10_token_is_sent_in_the_authorization_header():
    """Static check of the scripts."""
    code = script_code()
    assert re.search(r"Authorization.{0,10}=\s*`Bearer \$\{", code)
    assert not re.search(r"[?&](api_)?token=", code)


@pytest.mark.parametrize("status, wording", [("401", r"token"), ("429", r"too many|limit|wait")])
def test_r10_401_and_429_have_their_own_message(status, wording):
    """Static check: the text shown for the status mentions the reason."""
    code = script_code()
    match = re.search(rf"status\s*===\s*{status}\)\s*\{{(.*?)\n  \}}", code, re.DOTALL)
    assert match, f"no branch for {status}"
    assert re.search(wording, " ".join(re.findall(r"['`]([^'`]+)['`]", match.group(1))), re.I)


def function_body(name):
    """Source of a top-level function; they end with a brace in the first column."""
    match = re.search(rf"^(?:async )?function {name}\(.*?^\}}", script_code(), re.S | re.M)
    assert match, f"function {name} not found"
    return match.group(0)


def test_scripts_never_build_html_from_text():
    """Static check.  Text is added as text nodes, so nothing needs escaping."""
    code = script_code()
    for unsafe in (r"innerHTML", r"outerHTML", r"insertAdjacentHTML", r"document\.write", r"\beval\(",
                   r"new Function", r"DOMParser", r"createContextualFragment", r"srcdoc", r"javascript:",
                   r"setAttribute\(\s*['\"](?:on|href|src|style)", r"set(?:Timeout|Interval)\(\s*['\"`]"):
        assert not re.search(unsafe, code), unsafe


def test_r10_new_token_clears_the_old_result_and_reloads():
    """Static check of the order of the statements; no browser is involved."""
    body = function_body("initTokenBox")
    changed = re.search(r"if \(token !== PhishAPI\.getToken\(\)\) \{(.*?)\n    \}", body, re.S)
    assert changed, "no branch for a different token"
    steps = ["removeItem('phishguard_last_result')", "setToken(token)", "location.reload()"]
    positions = [changed.group(1).find(step) for step in steps]
    assert -1 not in positions and positions == sorted(positions)

    clear = body[body.index("token-clear"):]
    for step in ("clearToken()", "removeItem('phishguard_last_result')", "location.reload()"):
        assert step in clear


def test_r10_result_of_the_previous_token_is_dropped():
    """
    Static check: after the answer arrives, the token is compared before the
    result is stored or shown.
    """
    body = function_body("submitScan")
    remembered = re.search(r"const (\w+) = PhishAPI\.getToken\(\)", body)
    assert remembered and remembered.start() < body.index("await PhishAPI.scan")
    answer = body[body.index("await PhishAPI.scan"):]
    check = re.search(rf"if \(PhishAPI\.getToken\(\) !== {remembered.group(1)}\) return", answer)
    assert check
    assert check.start() < answer.index("renderResultCard")
    assert check.start() < answer.index("setItem('phishguard_last_result'")


def test_r10_failure_for_the_previous_token_is_dropped():
    """Static check: the catch branch compares the token before it shows anything."""
    body = function_body("submitScan")
    name = re.search(r"const (\w+) = PhishAPI\.getToken\(\)", body).group(1)
    failure = re.search(r"\n  \} catch \(err\) \{(.*?)\n  \}", body, re.S).group(1)
    first_statement = failure.strip().splitlines()[0]
    assert re.match(rf"if \(PhishAPI\.getToken\(\) !== {name}\) return\b", first_statement)
    assert "handleAuthError" in failure and "showProblem" in failure


@pytest.mark.parametrize("function", ["badgesOf", "renderResultCard", "renderResultPage"])
def test_r7_pages_mark_partial_results(function):
    """Static check: the function looks at the "partial" field."""
    assert re.search(r"\.partial\s*\?", function_body(function))


def test_r5_pages_cope_with_a_blank_country():
    """Static check: a page either does not show the country or has a fallback."""
    for line in script_code().splitlines():
        if "country" in line.lower():
            assert "||" in line or "?" in line, line


# --- R11: dependencies -------------------------------------------------------

# Import name -> name on PyPI, where they differ
PACKAGE_NAMES = {
    "dns": "dnspython", "dotenv": "python-dotenv", "sklearn": "scikit-learn",
    "whois": "python-whois", "psycopg2": "psycopg2-binary", "PIL": "pillow", "yaml": "pyyaml",
    "bs4": "beautifulsoup4",
}


def normalise(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def requirement_lines(name):
    lines = (PROJECT_ROOT / name).read_text(encoding="utf-8").splitlines()
    return [line.split("#")[0].strip() for line in lines if line.split("#")[0].strip()]


def imported_packages():
    local = {"backend", "config", "scripts", "tests"}
    found = {}
    for path in tracked_files(".py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and not node.level:
                names = [node.module]
            else:
                continue
            for name in names:
                top = name.split(".")[0]
                if top not in sys.stdlib_module_names and top not in local:
                    found.setdefault(normalise(PACKAGE_NAMES.get(top, top)), path)
    return found


def test_r11_every_requirement_has_an_exact_version():
    for name in ("requirements.txt", "requirements-dev.txt"):
        for line in requirement_lines(name):
            if not line.startswith("-r "):
                assert re.fullmatch(r"[A-Za-z0-9._\[\]-]+==[0-9][0-9A-Za-z.+]*", line), line


def test_r11_every_imported_package_is_in_requirements():
    pinned = {normalise(re.split(r"[=\[]", line)[0]) for line in requirement_lines("requirements.txt")}
    imported = imported_packages()
    assert {"flask", "sqlalchemy"} <= set(imported)       # the scan itself works
    missing = {package: str(path) for package, path in imported.items() if package not in pinned}
    assert missing == {}
    # Needed without an import: the database driver and the shared counter store
    assert {"psycopg2-binary", "redis"} <= pinned


def example_variables():
    text = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    return dict(re.findall(r"(?m)^#?\s?([A-Z][A-Z0-9_]+)=(.*)$", text))


def test_r11_env_example_covers_every_setting():
    assert settings_variables() - set(example_variables()) == set()


def test_r11_env_example_holds_only_placeholders(make_app):
    values = example_variables()
    assert re.search(r"your|change|example|^$", values["DB_PASSWORD"])
    for name, value in values.items():
        assert not re.search(r"[0-9a-fA-F]{24,}|[A-Za-z0-9_-]{40,}", value), name
    # The example key must not be usable in production
    with pytest.raises(RuntimeError, match="FLASK_SECRET_KEY"):
        make_app(FLASK_ENV="production", RATE_LIMIT_STORAGE_URI="redis://127.0.0.1:1/0",
                 FLASK_SECRET_KEY=values["FLASK_SECRET_KEY"])


def test_env_example_chooses_development():
    """Without it the copied file would count as production and refuse to start."""
    assert example_variables()["FLASK_ENV"] == "development"


def test_readme_explains_the_test_database():
    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    for name in ("TEST_DB_HOST", "TEST_DB_PORT", "TEST_DB_USER", "TEST_DB_PASSWORD", "TEST_DB_NAME",
                 "requirements-dev.txt", "python -m pytest"):
        assert name in readme, name


# --- R12: documentation ------------------------------------------------------

def test_r12_no_claim_of_100_percent_accuracy():
    """"100%" may appear in CSS or in an explanation, but not as a score."""
    claim = re.compile(r"\b100(?:\.0+)?\s*(?:%|per\s?cent)", re.IGNORECASE)
    metric = re.compile(r"accura|precision|recall|\bf1\b|detect|correct|score", re.IGNORECASE)
    for path in tracked_files(".md", ".html", ".js"):
        text = path.read_text(encoding="utf-8")
        for paragraph in re.split(r"\n\s*\n", text):
            for sentence in re.split(r"(?<=[.!?])\s|\n[-*|#]", paragraph):
                assert not (claim.search(sentence) and metric.search(sentence)), f"{path}: {sentence}"


def test_r12_original_evaluation_results_are_unchanged():
    """SHA-256 of the file in commit fe66fe0."""
    data = (PROJECT_ROOT / "data" / "processed" / "evaluation_results.txt").read_bytes()
    assert hashlib.sha256(data).hexdigest() == (
        "cfd29dadbd3f1d93060db1e8cbede766b42ceae923307a0459fee9770664fcf3")
