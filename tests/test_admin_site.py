"""The admin site is an app of its own: start, settings, keys, host names, headers and errors."""

import ast
import http.client
import json
import os
import re
import socket
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.admin_help import ADMIN_PASSWORD, REASON, entries
from tests.conftest import PROJECT_ROOT, TEST_ENV, run_sql
from tests.test_config import SAFE_PRODUCTION
from tests.test_frontend_and_docs import example_variables

SAFE_ADMIN = {**SAFE_PRODUCTION, "ADMIN_SECRET_KEY": "8b1f0c6d2e9a4753b6f1d8c0e2a79431",
              "ADMIN_CODE_KEY": "c4e07a9b1d5f4e2896a3b7d0f8126c5e", "ADMIN_SITE_URL": "https://admin.example.org"}


# --- Apart from the public app -------------------------------------------------------------

APART = """
import logging, sys
logging.getLogger("phishguard").addHandler(logging.NullHandler())
from backend.app import create_app
app = create_app()
import backend.accounts.jobs, backend.api.routes
assert not [name for name in sys.modules if name.split(".")[0] in ("admin", "segno")], "admin was imported"
client = app.test_client()
rules = {rule.rule for rule in app.url_map.iter_rules()}
for path in ("/users", "/keys", "/keys/1", "/reports", "/reports/1", "/log", "/account/pause", "/admin"):
    assert path not in rules
    for answer in (client.get(path), client.post(path)):
        assert answer.status_code == 404, (path, answer.status_code)
print("APART")
"""


def test_the_public_app_loads_nothing_of_the_admin_site(database_schema):
    done = subprocess.run([sys.executable, "-c", APART], cwd=PROJECT_ROOT, env=dict(os.environ),
                          capture_output=True, text=True, timeout=60)
    assert "APART" in done.stdout, done.stderr[-2000:]


def test_nothing_in_the_backend_names_the_admin_package():
    """Static check, also for imports inside functions."""
    for folder in ("backend", "config"):
        for path in (PROJECT_ROOT / folder).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                names = ([alias.name for alias in node.names] if isinstance(node, ast.Import)
                         else [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
                assert not [name for name in names if name.split(".")[0] == "admin"], path


def test_a_user_session_is_useless_on_the_admin_site_and_the_reverse(admin, account, client):
    fresh = admin.other_browser()
    for name in ("tabbas_admin_session", "__Host-tabbas_admin_session", "tabbas_session"):
        fresh.client.set_cookie(name, account.session_id, domain="127.0.0.1")
    assert fresh.get("/users").headers["Location"].startswith("/sign-in")
    for name in ("tabbas_session", "tabbas_admin_session"):
        client.set_cookie(name, admin.session_id)
    assert client.get("/api/v1/history").status_code == 401
    assert client.get("/account").status_code == 302


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_it_starts_as_a_program_on_this_computer_only(admin_app):
    """The real start, with FLASK_DEBUG on: it must not reach the admin site."""
    port = free_port()
    code = ("import logging, runpy; logging.getLogger('phishguard').addHandler(logging.NullHandler());"
            "runpy.run_path('admin/app.py', run_name='__main__')")
    process = subprocess.Popen([sys.executable, "-c", code], cwd=PROJECT_ROOT, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL,
                               env={**os.environ, "ADMIN_PORT": str(port), "FLASK_DEBUG": "true"})
    try:
        for _ in range(100):
            try:
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                connection.request("GET", "/sign-in")
                break
            except OSError:
                time.sleep(0.1)
        answer = connection.getresponse()
        assert answer.status == 200 and b"Admin sign-in" in answer.read()
        connection.request("GET", "/?__debugger__=yes&cmd=resource&f=style.css")
        assert connection.getresponse().status == 303
        others = [info[4][0] for info in socket.getaddrinfo(None, port, socket.AF_INET, socket.SOCK_STREAM)]
        assert others == ["127.0.0.1"]
    finally:
        process.kill()
        process.wait()


def test_debug_mode_cannot_be_turned_on(admin_app):
    admin_app.debug = True
    assert admin_app.debug is False and not admin_app.secret_key
    source = (PROJECT_ROOT / "admin" / "app.py").read_text(encoding="utf-8")
    assert 'host="127.0.0.1"' in source and "debug=False" in source


def test_the_log_file_is_its_own(tmp_path):
    code = ("import sys; from pathlib import Path; import admin.log_file as f; f.LOG_FILE = Path(sys.argv[1]);"
            "f.set_up(); from backend.utils.logger import get_logger, _root_logger;"
            "get_logger('x').error('hello'); print([getattr(h, 'baseFilename', '') for h in _root_logger.handlers])")
    done = subprocess.run([sys.executable, "-c", code, str(tmp_path / "admin.log")], cwd=PROJECT_ROOT,
                          env=dict(os.environ), capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    assert "app.log" not in done.stdout and "hello" in (tmp_path / "admin.log").read_text()
    for name in ("admin/app.py", "scripts/admin_accounts.py"):
        text = (PROJECT_ROOT / name).read_text(encoding="utf-8")
        assert text.index("set_up(") < text.index("\nfrom backend"), name


# --- Settings --------------------------------------------------------------------------------

@pytest.fixture
def start(app, monkeypatch):
    """Start the admin app with these variables."""
    from admin.app import create_app
    from admin.settings import AdminSettings, admin_settings
    from config.settings import Settings, settings

    def build(**environment):
        for name, value in environment.items():
            monkeypatch.setenv(name, value)
        for shared, fresh in ((settings, Settings()), (admin_settings, AdminSettings())):
            for name, value in vars(fresh).items():
                monkeypatch.setattr(shared, name, value)
        return create_app()
    return build


UNSAFE = {
    "no_form_key": {"ADMIN_SECRET_KEY": ""},
    "no_code_key": {"ADMIN_CODE_KEY": ""},
    "short_form_key": {"ADMIN_SECRET_KEY": "8b1f0c6d2e9a4753b6f1d8c0e2a7943"},
    "short_code_key": {"ADMIN_CODE_KEY": "c4e07a9b1d5f4e2896a3b7d0f8126c5" + " " * 9},
    "placeholder": {"ADMIN_SECRET_KEY": "dev-secret-change-in-production", "ADMIN_CODE_KEY": "change-me"},
    "one_letter": {"ADMIN_CODE_KEY": "a" * 64},
    "same_keys": {"ADMIN_CODE_KEY": SAFE_ADMIN["ADMIN_SECRET_KEY"]},
    "form_key_of_the_public_app": {"ADMIN_SECRET_KEY": SAFE_ADMIN["FLASK_SECRET_KEY"]},
    "code_key_of_the_public_app": {"ADMIN_CODE_KEY": SAFE_ADMIN["FLASK_SECRET_KEY"]},
    "no_address": {"ADMIN_SITE_URL": ""},
    "http": {"ADMIN_SITE_URL": "http://admin.example.org"},
    "path": {"ADMIN_SITE_URL": "https://admin.example.org/admin"},
    "user_name": {"ADMIN_SITE_URL": "https://a@admin.example.org"},
    "bad_port": {"ADMIN_SITE_URL": "https://admin.example.org:99999"},
    "host_of_the_public_site": {"ADMIN_SITE_URL": "https://tabbas.example.com"},
    "same_host_other_port": {"ADMIN_SITE_URL": "https://TABBAS.example.com:8443"},
    "same_host_with_a_dot": {"ADMIN_SITE_URL": "https://tabbas.example.com."},
    "memory": {"RATE_LIMIT_STORAGE_URI": "memory://"},
    "debug": {"FLASK_DEBUG": "true"},
    "public_key": {"FLASK_SECRET_KEY": "short"},
    "no_mail_server": {"SMTP_HOST": ""},
    "proxies": {"ADMIN_TRUSTED_PROXY_COUNT": "-1"},
    "port_of_the_public_app": {"ADMIN_PORT": "5000"},
}


@pytest.mark.parametrize("environment", ["production", "", "developement"])
@pytest.mark.parametrize("change", UNSAFE.values(), ids=UNSAFE.keys())
def test_production_refuses_unsafe_settings(start, logs, environment, change):
    with pytest.raises(RuntimeError) as refusal:
        start(**{**SAFE_ADMIN, **change, "FLASK_ENV": environment})
    shown = str(refusal.value) + logs.text
    for name in ("ADMIN_SECRET_KEY", "ADMIN_CODE_KEY", "FLASK_SECRET_KEY"):
        assert SAFE_ADMIN[name] not in shown and SAFE_ADMIN[name][:12] not in shown


def test_production_starts_with_safe_settings_and_never_prints_a_key(start):
    from admin.settings import AdminSettings

    assert start(**SAFE_ADMIN).debug is False
    assert SAFE_ADMIN["ADMIN_SECRET_KEY"] not in repr(AdminSettings())
    assert SAFE_ADMIN["ADMIN_CODE_KEY"] not in repr(AdminSettings())


@pytest.mark.parametrize("count", ["0", "1"])
def test_production_warns_when_everybody_has_one_address(start, logs, count):
    start(**SAFE_ADMIN, ADMIN_TRUSTED_PROXY_COUNT=count)
    assert ("lock out every admin" in logs.text) is (count == "0")


def admin_variables():
    text = (PROJECT_ROOT / "admin" / "settings.py").read_text(encoding="utf-8")
    return set(re.findall(r'_env\("(\w+)"', text))


def test_settings_are_documented_and_set_by_the_tests():
    names = admin_variables()
    assert names == {"ADMIN_PORT", "ADMIN_SECRET_KEY", "ADMIN_CODE_KEY", "ADMIN_SITE_URL", "ADMIN_TRUSTED_PROXY_COUNT"}
    assert names <= set(TEST_ENV) and names <= set(example_variables())
    # The public app does not know them
    assert "ADMIN_" not in (PROJECT_ROOT / "config" / "settings.py").read_text(encoding="utf-8")


# --- Keys of a computer for development ----------------------------------------------------------

@pytest.fixture
def no_keys(monkeypatch, tmp_path):
    from admin import settings as module

    monkeypatch.setattr(module, "KEYS_FILE", tmp_path / ".admin_keys.json")
    for name in module.KEY_NAMES:
        monkeypatch.setattr(module.admin_settings, name, "")
    return module


def test_keys_are_made_once_and_only_for_the_owner(no_keys):
    with ThreadPoolExecutor(8) as pool:
        made = set(pool.map(lambda _: (no_keys.admin_settings.form_key, no_keys.admin_settings.code_key), range(24)))
    [(form_key, code_key)] = made
    assert form_key != code_key and min(len(form_key), len(code_key)) >= 32
    assert stat.S_IMODE(no_keys.KEYS_FILE.stat().st_mode) == 0o600
    assert [path.name for path in no_keys.KEYS_FILE.parent.iterdir()] == [".admin_keys.json"]


@pytest.mark.parametrize("content", ["", "{", "[]", "{}", '{"ADMIN_SECRET_KEY": "x", "ADMIN_CODE_KEY": "y"}'])
def test_a_broken_key_file_is_reported_and_never_replaced(no_keys, content):
    no_keys.KEYS_FILE.write_text(content)
    with pytest.raises(RuntimeError, match="cannot be used"):
        _ = no_keys.admin_settings.code_key
    assert no_keys.KEYS_FILE.read_text() == content


def test_the_key_file_is_never_used_in_production(no_keys, monkeypatch):
    from config.settings import settings

    monkeypatch.setattr(settings, "FLASK_ENV", "production")
    with pytest.raises(RuntimeError, match="must be set"):
        _ = no_keys.admin_settings.code_key
    assert not no_keys.KEYS_FILE.exists()


def test_git_ignores_the_key_file():
    done = subprocess.run(["git", "check-ignore", ".admin_keys.json", ".admin_keys.json.0011"], cwd=PROJECT_ROOT,
                          capture_output=True, text=True)
    assert len(done.stdout.split()) == 2


# --- Host names ----------------------------------------------------------------------------------

@pytest.mark.parametrize("host", ["evil.example", "localhost", "127.0.0.1", "127.0.0.1:5000", "localhost.evil.example:5002",
                                  "0.0.0.0:5002", "[::1]:5002", "127.0.0.1:5002@evil.example", "127.1:5002", ""])
def test_other_host_names_are_refused_first(admin, host):
    for path in ("/sign-in", "/", "/static/css/admin.css", "/nothing"):
        answer = admin.client.get(path, headers={"Host": host})
        assert (answer.status_code, answer.mimetype) == (400, "text/plain"), path
        assert "Set-Cookie" not in answer.headers and "Content-Security-Policy" in answer.headers


@pytest.mark.parametrize("host", ["127.0.0.1:5002", "localhost:5002", "LOCALHOST:5002"])
def test_own_host_names_work(admin_app, host):
    assert admin_app.test_client().get("/sign-in", headers={"Host": host}).status_code == 200


def test_production_answers_only_to_its_address(start, monkeypatch):
    application = start(**SAFE_ADMIN)
    client = application.test_client()
    for host, status in (("admin.example.org", 200), ("admin.example.org:443", 200), ("tabbas.example.com", 400),
                         ("127.0.0.1:5002", 400), ("localhost:5002", 400), ("admin.example.org:80", 400)):
        assert client.get("/sign-in", headers={"Host": host}).status_code == status, host
    answer = application.test_client().get("/sign-in", headers={"Host": "admin.example.org"})
    assert int(re.search(r"max-age=(\d+)", answer.headers["Strict-Transport-Security"]).group(1)) >= 15_552_000
    cookie = answer.headers["Set-Cookie"]
    assert cookie.startswith("__Host-tabbas_admin_form=") and "Secure" in cookie and "Path=/" in cookie
    assert "Domain" not in cookie


# --- Headers and error pages ------------------------------------------------------------------------

def headers_are_safe(answer, is_static=False):
    headers = answer.headers
    assert headers["Content-Security-Policy"] == (
        "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'")
    assert headers["X-Frame-Options"] == "DENY" and headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "same-origin"
    assert headers["Cross-Origin-Opener-Policy"] == headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert headers["X-Robots-Tag"] == "noindex, nofollow, noarchive" and "camera=()" in headers["Permissions-Policy"]
    assert headers["Cache-Control"] == ("no-cache" if is_static else "no-store")


def test_every_answer_has_the_headers(admin):
    for path, status in (("/", 200), ("/users", 200), ("/keys", 200), ("/reports", 200), ("/log", 200),
                         ("/account", 303), ("/nothing", 404), ("/keys/99", 404), ("/static/nothing.css", 404)):
        answer = admin.get(path)
        assert answer.status_code == status, path
        headers_are_safe(answer)
    headers_are_safe(admin.get("/static/css/admin.css"), is_static=True)
    headers_are_safe(admin.other_browser().get("/"))


def test_error_pages_are_pages(admin, monkeypatch):
    from admin import lookups

    token = admin.csrf
    big = admin.raw_post("/users", {"csrf_token": token, "email": "a" * 70_000})
    wrong_method = admin.client.delete("/users", base_url=admin.host)
    assert "GET" in wrong_method.headers["Allow"]
    monkeypatch.setattr(lookups, "reports", lambda *_: 1 / 0)
    for answer, status in ((big, 413), (wrong_method, 405), (admin.get("/nothing"), 404),
                           (admin.raw_post("/users", {}), 400), (admin.get("/reports"), 500),
                           (admin.raw_post("/users", {"csrf_token": token}, headers={"Origin": "null"}), 403)):
        assert (answer.status_code, answer.mimetype) == (status, "text/html"), status
        assert "Traceback" not in answer.text and "ZeroDivisionError" not in answer.text
        headers_are_safe(answer)


def test_an_error_page_that_fails_is_plain_text(admin, monkeypatch):
    import admin.app as module

    monkeypatch.setattr(module, "problem", lambda *_: 1 / 0)
    answer = admin.get("/nothing")
    assert (answer.status_code, answer.mimetype) == (404, "text/plain")


@pytest.mark.parametrize("path", ["/", "/users", "/account", "/keys", "/reports", "/log", "/sign-in"])
def test_database_down_is_503(admin, broken_database, path):
    broken_database()
    assert admin.get(path).status_code == (503)


def test_pages_have_no_scripts():
    for path in (PROJECT_ROOT / "admin").rglob("*.html"):
        assert not re.search(r"<script|\son\w+=|javascript:|\|\s*safe|autoescape|Markup", path.read_text(encoding="utf-8")), path
    assert not list((PROJECT_ROOT / "admin").rglob("*.js"))


# --- Health of the public site ---------------------------------------------------------------------------

GOOD = {"status": "ok", "database": True, "link_model_version": "3.1", "link_model_fallback": False,
        "link_rules_version": None, "link_rules_failed": False}


@pytest.fixture
def public_site(monkeypatch):
    """public_site(status, body): a web server that gives this answer.  Returns the paths it was asked for."""
    from config.settings import settings

    servers = []

    def serve(status, body, headers=()):
        from werkzeug.serving import make_server
        from werkzeug.wrappers import Response

        asked = []

        def application(environ, start_response):
            asked.append(environ["PATH_INFO"])
            return Response(body, status, headers=list(headers))(environ, start_response)

        server = make_server("127.0.0.1", 0, application, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        monkeypatch.setattr(settings, "SITE_URL", f"http://127.0.0.1:{server.server_port}")
        return asked

    yield serve
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("status, changes", [(200, {}), (503, {"status": "error", "database": False})])
def test_health_is_read_also_when_something_is_wrong(public_site, monkeypatch, status, changes):
    from admin.health import read_health

    monkeypatch.setenv("http_proxy", "http://192.0.2.1:3128")
    asked = public_site(status, json.dumps({**GOOD, **changes}))
    assert read_health() == {"reachable": True, **GOOD, **changes}
    assert asked == ["/api/v1/health"]


@pytest.mark.parametrize("status, body", [
    (200, "<html>"), (200, "[]"), (200, "null"), (200, "{}"), (404, json.dumps(GOOD)), (200, "[" * 9000),
    (200, json.dumps({**GOOD, "status": "<b>"})), (200, json.dumps({**GOOD, "status": ["ok"]})),
    (200, json.dumps({**GOOD, "database": "yes"})), (200, json.dumps({**GOOD, "link_model_version": 3})),
    (200, json.dumps({**GOOD, "link_model_version": "x" * 500})), (200, json.dumps({**GOOD, "more": "x" * 20_000}))])
def test_a_strange_health_answer_is_no_answer(admin, public_site, status, body):
    from admin.health import read_health

    public_site(status, body)
    assert read_health()["reachable"] is False
    assert admin.get("/").status_code == 200


def test_health_that_comes_in_drops_is_given_up(monkeypatch):
    from admin import health
    from config.settings import settings

    monkeypatch.setattr(health, "TIMEOUT_SECONDS", 0.5)
    with socket.create_server(("127.0.0.1", 0)) as server:
        def drip():
            connection, _ = server.accept()
            with connection:
                connection.sendall(b"HTTP/1.1 200 OK\r\n")
                for number in range(15):
                    time.sleep(0.2)
                    connection.sendall(b"X-%d: x\r\n" % number)

        thread = threading.Thread(target=drip, daemon=True)
        thread.start()
        monkeypatch.setattr(settings, "SITE_URL", f"http://127.0.0.1:{server.getsockname()[1]}")
        begin = time.monotonic()
        assert health.read_health()["reachable"] is False and time.monotonic() - begin < 1.5
        thread.join(10)


def test_the_overview_tells_when_somebody_has_a_password(admin):
    add = "INSERT INTO admin_log (action, admin_id, detail) VALUES ('sign-in-failed', :id, 'right password, wrong code')"
    for _ in range(4):
        run_sql(add, id=admin.id)
    assert "right password of an admin" not in admin.get("/").text
    admin.other_browser().sign_in(admin.wrong_code())
    assert "with a wrong code 5 times" in admin.get("/").text


def test_the_log_says_what_came_from_terminal(admin):
    run_sql("INSERT INTO admin_log (action, detail) VALUES ('admin-phone', 'in Terminal')")
    assert "Terminal</td>" in admin.get("/log").text


def test_health_follows_no_redirect(public_site):
    from admin.health import read_health

    asked = public_site(302, "", [("Location", "/elsewhere")])
    assert read_health()["reachable"] is False and asked == ["/api/v1/health"]


# --- Text from outside -----------------------------------------------------------------------------------

def test_the_filter_shows_what_cannot_be_seen():
    from admin.text import visible

    assert visible("Ada Müller 日本 👍 -_.") == "Ada Müller 日本 👍 -_."
    assert visible("a\u202eb\u200bc\x00\n\u00a0\u3164\ufe0f") == (
        "a[U+202E]b[U+200B]c[U+0000][U+000A][U+00A0][U+3164][U+FE0F]")
    assert visible(None) == "" and visible(5) == "5"
    assert type(visible("<b>")) is str and visible("<b>") == "<b>"


HARMFUL = "<script>alert(1)</script>\"'>\u202e{{7*7}}"


def test_harmful_text_is_only_text_everywhere(admin, new_account):
    account = new_account("ada+<b>@example.com".replace("<b>", "b"))
    token = account.new_token("x").id
    run_sql("UPDATE api_consumers SET org_name = :text WHERE id = :id", text=HARMFUL, id=token)
    run_sql("INSERT INTO api_consumers (token_hash, org_name, contact_note, is_active, total_requests)"
            " VALUES ('x', :text, :text, TRUE, 0)", text=HARMFUL)
    run_sql("INSERT INTO phishing_reports (url, attack_types, confidence, report_count, source)"
            " VALUES (:url, '[]', 0.9, 1, 'community')", url=f"http://bad.example/{HARMFUL}")
    run_sql("INSERT INTO admin_log (action, reason, detail) VALUES ('search', :text, :text)", text=HARMFUL)
    run_sql("UPDATE admins SET name = :name", name=HARMFUL)
    admin.open("ada+b@example.com")
    [key] = run_sql("SELECT id FROM api_consumers WHERE token_hash = 'x'")
    [report] = run_sql("SELECT id FROM phishing_reports")
    pages = [admin.get(path) for path in ("/", "/users", "/account", "/keys", f"/keys/{key['id']}", "/reports",
                                          f"/reports/{report['id']}", "/log")]
    pages.append(admin.post("/users", email=HARMFUL, reason=HARMFUL))
    pages.append(admin.other_browser().sign_in(name=HARMFUL))
    for page in pages:
        assert page.status_code in (200, 401, 422), page.request.path
        assert "<script" not in page.text and "\u202e" not in re.sub(r'value="[^"]*"', "", page.text)
    assert "{{7*7}}" in pages[3].text           # shown, not worked out
    assert "[U+202E]" in pages[2].text and "[U+202E]" in pages[3].text


def test_page_numbers_have_bounds(admin):
    for number in ("0", "-5", "x", "9" * 30, "9" * 5000, "1e9", "٣"):
        for path in ("/log", "/keys", "/reports"):
            assert admin.get(f"{path}?page={number}").status_code == 200
    run_sql("INSERT INTO admin_log (action, detail) SELECT 'search', 'number ' || n FROM generate_series(1, 60) n")
    first, second = admin.get("/log").text, admin.get("/log?page=2").text
    assert "number 60" in first and "page=2" in first and "number 5<" not in first
    assert "number 5<" in second and "page=3" not in second


# --- Nothing private on a page or in the logs -----------------------------------------------------------

SECRET = "Zk8vQ3"


def test_no_private_data_on_any_page_or_in_the_logs(admin, account, logs, capfd):
    from admin.models import AdminBase

    account.scan(f"http://{SECRET}.example/{SECRET}?a={SECRET}", message=f"{SECRET} please pay now")
    raw = account.new_token().token
    run_sql("INSERT INTO phishing_reports (url, message_text, attack_types, confidence, report_count, source)"
            " VALUES (:url, :text, '[]', 0.9123, 1, 'seed')", text=SECRET,
            url=f"http://{SECRET}:{SECRET}@bad.example/login?user={SECRET}#{SECRET}")
    logs.lines.clear()
    admin.post("/sign-out")
    admin.signed_in()
    admin.open(reason="The person wrote a letter")
    [report] = run_sql("SELECT id FROM phishing_reports")
    pages = [admin.get(path).text for path in ("/", "/account", "/users", "/keys", "/reports",
                                               f"/reports/{report['id']}", "/log")]
    key_page = admin.post("/keys", name="Kiwi Ltd", contact_note="Room Kiwi", reason=REASON, code=admin.code())
    new_key = re.search(r'id="new-key-value"[^>]*>([\w-]+)<', key_page.text).group(1)
    pages.append(admin.other_browser().sign_in(name="Nobody Kiwi", password="kiwi-password", code="123456").text)
    failed = admin.post("/account/delete", account=account.id, reason=REASON, sure="yes", code=admin.wrong_code())
    pages.append(failed.text)
    everything = "\n".join(pages)
    assert "bad.example/login" in everything
    [user] = run_sql("SELECT password_hash FROM users")
    hashes = [row["token_hash"] for row in run_sql("SELECT token_hash FROM api_consumers")]
    [admin_row] = run_sql("SELECT password_hash FROM admins")
    [phone] = run_sql("SELECT secret_encrypted FROM admin_authenticators")
    private = [SECRET, raw, user["password_hash"], *hashes, admin_row["password_hash"], phone["secret_encrypted"],
               account.session_id, ADMIN_PASSWORD, "kiwi-password", new_key, "0.9123", *admin.recovery_codes]
    for value in private:
        assert value not in everything, value[:4]
    printed = capfd.readouterr()
    written = logs.text + printed.out + printed.err
    logged = str([run_sql(f"SELECT * FROM {table.name}") for table in AdminBase.metadata.sorted_tables])
    for value in (*[value for value in private if value not in hashes], "ada@example.com", "wrote a letter", "Kiwi",
                  "Nobody", REASON, admin.session_id):
        assert value not in written, value[:4]
    for value in (raw, SECRET, new_key, "ada@example.com", "Nobody", "kiwi-password", admin.session_id,
                  ADMIN_PASSWORD, *admin.recovery_codes, admin.secret.hex()):
        assert value not in logged
    assert "198.51.100" not in str(entries())


def test_pages_ask_only_for_named_columns(admin, account, monkeypatch):
    """What must never be read for a page is not even in the queries."""
    from sqlalchemy import event
    from backend.community_db.db_connector import engine

    account.scan()
    account.new_token()
    admin.open()
    asked = []

    def note(conn, cursor, statement, *_):
        asked.append(statement)

    event.listen(engine, "before_cursor_execute", note)
    try:
        for path in ("/", "/account", "/users", "/keys", "/reports", "/log"):
            assert admin.get(path).status_code == 200
    finally:
        event.remove(engine, "before_cursor_execute", note)
    text = "\n".join(asked)
    for column in ("password_hash", "token_hash", "ip_address", "url_scanned", "message_scanned", "message_text",
                   "user_sessions", "email_links", "known_browsers", "secret_encrypted", "url_score", "nlp_score"):
        assert column not in text, column
